from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient

from app.api.v1.endpoints import analyzers
from app.db.dependencies import get_db
from app.main import app
from app.schemas.investigation import PhoneReputation
from app.services.analysis import phone_analyzer
from app.services.analysis.message_analyzer import analyze_message
from app.services.analysis.phone_analyzer import PhoneNumberError, analyze_phone


VALID = "+1 416-979-2011"


def codes(report):
    return {finding.code for finding in report.assessment.findings}


def test_valid_unreported_number_is_unrated_not_safe():
    report = analyze_phone(VALID)

    assert report.rated is False
    assert report.analysis.check.valid
    assert report.analysis.check.region == "CA"
    assert report.analysis.check.reputation.status == "unavailable"
    assert "Not enough information" in report.assessment.summary
    assert report.analysis.check.number == "+1 ••• ••• 2011"


def test_invalid_and_premium_numbers_are_flagged():
    assert "INVALID_PHONE_NUMBER" in codes(analyze_phone("+1 123 456 7890"))
    assert "PREMIUM_RATE_NUMBER" in codes(analyze_phone("1-900-555-1234"))


def test_call_description_adds_intent_findings():
    report = analyze_phone(
        VALID,
        claimed_organization="CRA",
        call_description="They said pay with bitcoin now or I will be arrested.",
    )

    assert {
        "UNTRACEABLE_PAYMENT",
        "ACCOUNT_OR_LEGAL_THREAT",
        "UNVERIFIED_AUTHORITY_CLAIM",
    } <= codes(report)
    assert report.rated


def test_reported_number_from_a_provider(monkeypatch):
    monkeypatch.setattr(
        phone_analyzer,
        "lookup_reputation",
        lambda number: PhoneReputation(
            provider="Test", status="listed", message="Reported."
        ),
    )

    report = analyze_phone(VALID)

    assert "REPORTED_PHONE_NUMBER" in codes(report)
    assert report.intelligence.status == "listed"


@pytest.mark.parametrize("value", ["hello", "123", "+1 416 <script>", "9" * 30])
def test_unreadable_input_is_rejected(value):
    with pytest.raises(PhoneNumberError):
        analyze_phone(value)


def test_message_checks_extracted_numbers():
    report = analyze_message("Your account is locked. Call 123-456-7890 now.")

    assert report.analysis.phone_checks[0].valid is False
    assert "INVALID_PHONE_NUMBER" in codes(report)


def test_reference_number_without_a_request_is_not_evidence():
    report = analyze_message("Your order reference is 123-456-7890.")

    assert report.assessment.findings == []


def test_endpoint_saves_unrated_and_masked(monkeypatch):
    saved = {}

    def fake_create(db, **kwargs):
        saved.update(kwargs)
        return SimpleNamespace(
            id=3,
            target=kwargs["target"],
            normalized_url=None,
            scan_type="phone",
            status="completed",
            risk_score=None,
            risk_level=None,
            summary=kwargs["risk_assessment"].summary,
            scan_result=kwargs["scan_result"],
            created_at=datetime.now(timezone.utc),
        )

    monkeypatch.setattr(analyzers, "create_investigation", fake_create)
    monkeypatch.setattr(
        analyzers, "generate_investigation_explanation_task", lambda *args: None
    )
    app.dependency_overrides[get_db] = lambda: MagicMock()

    try:
        with TestClient(app) as client:
            ok = client.post("/api/v1/scans/phone", json={"number": VALID})
            bad = client.post("/api/v1/scans/phone", json={"number": "abc"})
    finally:
        app.dependency_overrides.pop(get_db, None)

    assert (ok.status_code, bad.status_code) == (200, 422)
    assert saved["rated"] is False
    assert "9792011" not in str(saved["scan_result"]) + saved["target"]


@pytest.mark.parametrize(
    "description",
    [
        "Says they are my family and need money urgently",
        "He needs $2000 for bail right now, don't tell anyone",
        "They asked me to send $500 by e-transfer today",
    ],
)
def test_family_caller_asking_for_money_is_flagged(description):
    report = analyze_phone(
        VALID, claimed_organization="Family", call_description=description
    )

    assert "FAMILY_EMERGENCY_REQUEST" in codes(report)


def test_family_claim_alone_is_unrated_and_says_why():
    report = analyze_phone(
        VALID,
        claimed_organization="Family",
        call_description="Says they are my family",
    )

    assert report.rated is False
    assert "not evidence by itself" in report.assessment.summary


def test_ordinary_family_message_is_not_an_emergency():
    report = analyze_message("Mom can you send me $20 for lunch when you can")

    assert "FAMILY_EMERGENCY_REQUEST" not in codes(report)


def test_fido_licence_and_ipad_call_is_critical():
    report = analyze_phone(
        VALID,
        claimed_organization="Fido",
        call_description=(
            "they want me to provide Drivers Licence and hence i will get "
            "new ipad"
        ),
    )

    assert {"IDENTITY_DOCUMENT_REQUEST", "FREE_DEVICE_OFFER"} <= codes(report)
    assert report.assessment.level == "critical"


def test_provider_discount_call_is_moderate():
    report = analyze_phone(
        VALID,
        claimed_organization="Fido Winning customer back team",
        call_description="they wanted me to use Fido line with much cheaper rate",
    )

    assert "UNSOLICITED_PLAN_OFFER" in codes(report)
    assert report.assessment.level == "moderate"


def test_rogers_device_return_call_is_flagged():
    report = analyze_phone(
        VALID,
        claimed_organization="rogers",
        call_description="There was a mistake, please return the iPad today",
    )

    assert "DEVICE_RETURN_REQUEST" in codes(report)


@pytest.mark.parametrize(
    "text",
    [
        "Rogers: your bill is ready. We will never ask for your driver's licence.",
        "I left my passport at home, see you soon.",
        "Telus: save with our discount plans this month.",
    ],
)
def test_ordinary_messages_are_not_flagged_as_telecom_scams(text):
    assert analyze_message(text).assessment.findings == []
