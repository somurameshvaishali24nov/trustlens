from datetime import datetime, timezone
from email.message import EmailMessage
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient

from app.api.v1.endpoints import analyzers
from app.db.dependencies import get_db
from app.main import app
from app.schemas.threat_intelligence import ThreatIntelResult
from app.schemas.url_scan import DomainAnalysis, URLScanResult
from app.services.analysis import sender_checks, url_analysis
from app.services.analysis.email_analyzer import analyze_email
from app.services.analysis.email_parser import parse_eml, parse_pasted
from app.services.scanner.url_validator import validate_url


NOT_LISTED = ThreatIntelResult(provider="URLhaus", status="not_listed", message="m")


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def fake_scan(url):
        hostname = validate_url(url).hostname
        return URLScanResult(
            original_url=url,
            normalized_url=url,
            hostname=hostname,
            domain_analysis=DomainAnalysis(
                hostname=hostname, records={"A": ["93.184.216.34"]}, errors={}
            ),
        )

    monkeypatch.setattr(url_analysis, "scan_url", fake_scan)
    monkeypatch.setattr(url_analysis, "check_urlhaus", lambda url: NOT_LISTED)
    monkeypatch.setattr(sender_checks, "check_urlhaus_host", lambda host: NOT_LISTED)
    monkeypatch.setattr(
        sender_checks,
        "analyze_domain",
        lambda host: {"records": {"MX": ["10 mx"]}, "errors": {}},
    )
    monkeypatch.setattr(sender_checks, "_published_record", lambda *a: "present")


def build(sender, subject, text="", html=None, headers=(), attachment=None):
    message = EmailMessage()
    message["From"] = sender
    message["Subject"] = subject

    for name, value in headers:
        message[name] = value

    message.set_content(text or "See below.")

    if html:
        message.add_alternative(html, subtype="html")

    if attachment:
        message.add_attachment(
            b"MZ-not-run", maintype="application", subtype="octet-stream",
            filename=attachment,
        )

    return parse_eml(message.as_bytes())


def codes(report):
    return {finding.code for finding in report.assessment.findings}


def test_phishing_email_combines_sender_links_and_authentication():
    report = analyze_email(build(
        "PayPal Security <alert@paypa1-secure.example.com>",
        "Your account is suspended",
        html=(
            "<p>Your account is suspended. Verify your account now:</p>"
            '<a href="http://login.evil.example.net/x?u=priya">'
            "https://www.paypal.com/verify</a>"
        ),
        headers=[
            ("Authentication-Results", "mx.test; spf=fail; dmarc=fail"),
            ("Reply-To", "help@another.example.org"),
        ],
    ))

    assert {
        "SENDER_NAME_ADDRESS_MISMATCH",
        "EMAIL_AUTHENTICATION_FAILED",
        "LINK_TEXT_MISMATCH",
        "ACCOUNT_OR_LEGAL_THREAT",
        "REPLY_TO_MISMATCH",
    } <= codes(report)
    assert report.assessment.level == "critical"
    assert [link.hostname for link in report.analysis.links] == [
        "login.evil.example.net"
    ]
    assert "?" not in report.analysis.links[0].url


@pytest.mark.parametrize(
    "name, expected",
    [
        ("invoice.pdf.exe", "DECEPTIVE_ATTACHMENT_NAME"),
        ("setup.js", "EXECUTABLE_ATTACHMENT"),
        ("statement.xlsm", "MACRO_ATTACHMENT"),
        ("secure.html", "WEB_PAGE_ATTACHMENT"),
    ],
)
def test_attachment_metadata(name, expected):
    report = analyze_email(build("a@vendor.example.com", "File", attachment=name))

    assert expected in codes(report)
    assert report.analysis.attachments[0].size == 10


def test_payment_redirection():
    report = analyze_email(build(
        "Accounts <billing@vendor.example.com>",
        "Invoice 1182",
        "Our banking details have changed. Please send the payment to the new "
        "account.",
    ))

    assert "BANK_DETAIL_CHANGE" in codes(report)


@pytest.mark.parametrize(
    "sender, subject, text",
    [
        ("Netflix <info@netflix.com>", "New shows", "Here is what is new this week."),
        ("Sam <sam@gmail.com>", "Lunch", "Are we still on for Friday?"),
        ("RBC <alerts@rbc.com>", "Statement ready",
         "Your statement is ready. We will never ask for your password."),
        ("Shop <orders@shop.example.com>", "Your invoice",
         "Thanks for your order. Invoice 55 is attached and paid in full."),
    ],
)
def test_ordinary_emails_have_no_findings(sender, subject, text):
    assert analyze_email(build(sender, subject, text)).assessment.findings == []


def test_missing_authentication_is_reported_as_unavailable():
    report = analyze_email(parse_pasted("Hello there"))

    assert report.analysis.authentication.available is False
    assert report.analysis.sender.domain is None


def test_pasted_source_and_pasted_body_are_both_read():
    source = parse_pasted("From: A <a@b.example.com>\nSubject: Hi\n\nBody")
    body = parse_pasted("Just the text", sender="CRA <x@y.example.com>")

    assert (source.sender_address, source.subject) == ("a@b.example.com", "Hi")
    assert body.sender_address == "x@y.example.com"
    assert "SENDER_NAME_ADDRESS_MISMATCH" in codes(analyze_email(body))


def test_broken_input_does_not_crash():
    report = analyze_email(parse_eml(
        b"From: <<bad\x00\nContent-Type: text/plain; charset=nonsense\n\n\xff\xfe"
    ))

    assert "MALFORMED_SENDER" in codes(report)


def test_dns_failure_is_not_evidence(monkeypatch):
    monkeypatch.setattr(
        sender_checks,
        "analyze_domain",
        lambda host: {"records": {}, "errors": {"MX": "DNS lookup failed."}},
    )

    report = analyze_email(build("a@vendor.example.com", "Hi", "Hello"))

    assert "SENDER_DOMAIN_NO_RECORDS" not in codes(report)


def test_upload_stores_no_email_content(monkeypatch):
    saved = {}

    def fake_create(db, **kwargs):
        saved.update(kwargs)
        return SimpleNamespace(
            id=9,
            target=kwargs["target"],
            normalized_url=None,
            scan_type=kwargs["scan_type"],
            status="completed",
            risk_score=kwargs["risk_assessment"].score,
            risk_level=kwargs["risk_assessment"].level,
            summary=kwargs["risk_assessment"].summary,
            scan_result=kwargs["scan_result"],
            created_at=datetime.now(timezone.utc),
        )

    monkeypatch.setattr(analyzers, "create_investigation", fake_create)
    monkeypatch.setattr(
        analyzers, "generate_investigation_explanation_task", lambda *args: None
    )
    app.dependency_overrides[get_db] = lambda: MagicMock()

    message = EmailMessage()
    message["From"] = "Priya Secret <priya.secret@vendor.example.com>"
    message["Subject"] = "Subject-secret"
    message.set_content("Body-secret, pay the fee now")
    message.add_attachment(
        b"x", maintype="application", subtype="pdf",
        filename="priya-secret.pdf",
    )

    try:
        with TestClient(app) as client:
            ok = client.post(
                "/api/v1/scans/email/upload",
                files={"file": ("mail.eml", message.as_bytes())},
            )
            wrong = client.post(
                "/api/v1/scans/email/upload", files={"file": ("a.txt", b"x")}
            )
            huge = client.post(
                "/api/v1/scans/email/upload",
                files={"file": ("a.eml", b"x" * (10 * 1024 * 1024 + 1))},
            )
            blank = client.post("/api/v1/scans/email", json={"content": " "})
    finally:
        app.dependency_overrides.pop(get_db, None)

    assert ok.status_code == 200
    assert (wrong.status_code, huge.status_code, blank.status_code) == (415, 413, 422)
    stored = (str(saved["scan_result"]) + saved["target"]).lower()
    assert "secret" not in stored
    assert saved["scan_type"] == "email"


def test_domain_listing_is_shown_but_not_scored(monkeypatch):
    monkeypatch.setattr(
        sender_checks,
        "check_urlhaus_host",
        lambda host: ThreatIntelResult(
            provider="URLhaus", status="listed", message="m"
        ),
    )

    report = analyze_email(build("a@vendor.example.com", "Hi", "Hello"))

    assert report.analysis.sender.domain_reputation == "listed"
    assert report.assessment.score == 0


def test_urgent_promotion_is_not_a_brand_mismatch():
    report = analyze_email(build(
        "Shop <news@shop.example.com>", "Sale ends today",
        "Last chance! Pay with PayPal or card. https://shop.example.com/sale",
    ))

    assert codes(report) == {"URGENT_LANGUAGE"}


def test_direct_deposit_change_is_detected():
    report = analyze_email(build(
        "HR <hr@vendor.example.com>", "Payroll",
        "Please update your direct deposit information using the form.",
    ))

    assert "BANK_DETAIL_CHANGE" in codes(report)
