
from unittest.mock import MagicMock, call

import pytest

from app.schemas.ai_explanation import AIExplanation
from app.schemas.risk import RiskAssessment, RiskFinding
from app.schemas.threat_intelligence import ThreatIntelResult
from app.schemas.url_scan import DomainAnalysis, URLScanResult
from app.services.ai import background_tasks


@pytest.fixture
def mock_db():
    return MagicMock()


@pytest.fixture
def scan_result():
    return URLScanResult(
        original_url="http://example.com",
        normalized_url="http://example.com/",
        hostname="example.com",
        domain_analysis=DomainAnalysis(
            hostname="example.com",
            records={
                "A": ["93.184.216.34"],
                "AAAA": [],
                "MX": [],
                "NS": [],
                "TXT": [],
            },
            errors={},
        ),
    )


@pytest.fixture
def risk_assessment():
    return RiskAssessment(
        score=15,
        level="low",
        findings=[
            RiskFinding(
                code="HTTP_NOT_HTTPS",
                title="Unencrypted HTTP connection",
                description=(
                    "The URL uses HTTP instead of HTTPS. "
                    "Data exchanged with the website may not be encrypted."
                ),
                severity="medium",
                points=15,
            )
        ],
        summary="Found 1 risk indicator(s). The URL received a score of 15/100.",
    )


@pytest.fixture
def threat_intelligence():
    return ThreatIntelResult(
        provider="URLhaus",
        status="not_listed",
        message="The URL was not found in URLhaus.",
    )


@pytest.fixture
def completed_explanation():
    return AIExplanation(
        status="completed",
        model="llama3.2:1b",
        explanation="The URL uses HTTP, which means its connection is not encrypted.",
        key_observations=[
            "The URL uses HTTP instead of HTTPS."
        ],
        recommended_actions=[
            "Prefer the HTTPS version of the website."
        ],
        limitations=[
            "A URL not listed in threat intelligence is not guaranteed to be safe."
        ],
        finding_codes=["HTTP_NOT_HTTPS"],
    )


def test_background_task_saves_successful_ai_explanation(
    monkeypatch,
    mock_db,
    scan_result,
    risk_assessment,
    threat_intelligence,
    completed_explanation,
):
    monkeypatch.setattr(
        background_tasks,
        "SessionLocal",
        MagicMock(return_value=mock_db),
    )

    mock_explain = MagicMock(return_value=completed_explanation)
    mock_update = MagicMock()

    monkeypatch.setattr(
        background_tasks,
        "explain_url_scan",
        mock_explain,
    )
    monkeypatch.setattr(
        background_tasks,
        "update_scan_ai_explanation",
        mock_update,
    )

    original_assessment = risk_assessment.model_dump()

    background_tasks.generate_ai_explanation_task(
        scan_id=100,
        scan_result=scan_result,
        assessment=risk_assessment,
        intelligence=threat_intelligence,
    )

    mock_explain.assert_called_once_with(
        scan_result,
        risk_assessment,
        threat_intelligence,
    )

    mock_update.assert_called_once_with(
        db=mock_db,
        scan_id=100,
        ai_explanation=completed_explanation,
    )

    assert risk_assessment.model_dump() == original_assessment
    mock_db.close.assert_called_once()
    mock_db.rollback.assert_not_called()


def test_background_task_saves_fallback_when_ai_generation_fails(
    monkeypatch,
    mock_db,
    scan_result,
    risk_assessment,
    threat_intelligence,
):
    monkeypatch.setattr(
        background_tasks,
        "SessionLocal",
        MagicMock(return_value=mock_db),
    )

    mock_explain = MagicMock(
        side_effect=RuntimeError("Simulated AI failure")
    )
    mock_update = MagicMock()

    monkeypatch.setattr(
        background_tasks,
        "explain_url_scan",
        mock_explain,
    )
    monkeypatch.setattr(
        background_tasks,
        "update_scan_ai_explanation",
        mock_update,
    )

    background_tasks.generate_ai_explanation_task(
        scan_id=101,
        scan_result=scan_result,
        assessment=risk_assessment,
        intelligence=threat_intelligence,
    )

    mock_explain.assert_called_once()

    mock_update.assert_called_once()

    fallback = mock_update.call_args.kwargs["ai_explanation"]

    assert fallback.status == "unavailable"
    assert fallback.model is None
    assert "deterministic risk assessment remains available" in (
        fallback.explanation
    )
    assert mock_db.rollback.call_count == 1
    mock_db.close.assert_called_once()


def test_background_task_retries_persisting_fallback_after_update_failure(
    monkeypatch,
    mock_db,
    scan_result,
    risk_assessment,
    threat_intelligence,
    completed_explanation,
):
    monkeypatch.setattr(
        background_tasks,
        "SessionLocal",
        MagicMock(return_value=mock_db),
    )

    mock_explain = MagicMock(return_value=completed_explanation)

    mock_update = MagicMock(
        side_effect=[
            RuntimeError("Simulated database update failure"),
            None,
        ]
    )

    monkeypatch.setattr(
        background_tasks,
        "explain_url_scan",
        mock_explain,
    )
    monkeypatch.setattr(
        background_tasks,
        "update_scan_ai_explanation",
        mock_update,
    )

    background_tasks.generate_ai_explanation_task(
        scan_id=102,
        scan_result=scan_result,
        assessment=risk_assessment,
        intelligence=threat_intelligence,
    )

    assert mock_update.call_count == 2

    first_attempt = mock_update.call_args_list[0].kwargs["ai_explanation"]
    fallback = mock_update.call_args_list[1].kwargs["ai_explanation"]

    assert first_attempt.status == "completed"
    assert fallback.status == "unavailable"

    mock_db.rollback.assert_called_once()
    mock_db.close.assert_called_once()


def test_background_task_closes_database_session_when_session_creation_fails(
    monkeypatch,
    scan_result,
    risk_assessment,
    threat_intelligence,
):
    mock_session_factory = MagicMock(
        side_effect=RuntimeError("Simulated database connection failure")
    )

    mock_update = MagicMock()

    monkeypatch.setattr(
        background_tasks,
        "SessionLocal",
        mock_session_factory,
    )
    monkeypatch.setattr(
        background_tasks,
        "update_scan_ai_explanation",
        mock_update,
    )

    # The task handles the exception internally.
    background_tasks.generate_ai_explanation_task(
        scan_id=103,
        scan_result=scan_result,
        assessment=risk_assessment,
        intelligence=threat_intelligence,
    )

    mock_session_factory.assert_called_once()
    mock_update.assert_not_called()
