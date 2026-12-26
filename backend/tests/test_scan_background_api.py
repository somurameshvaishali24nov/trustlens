
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.db.dependencies import get_db
from app.api.v1.endpoints import scans as scans_endpoint
from app.schemas.risk import RiskAssessment, RiskFinding
from app.schemas.threat_intelligence import ThreatIntelResult
from app.schemas.url_scan import DomainAnalysis, URLScanResult


@pytest.fixture
def client():
    mock_db = MagicMock()
    app.dependency_overrides[get_db] = lambda: mock_db

    with TestClient(app) as test_client:
        yield test_client

    app.dependency_overrides.pop(get_db, None)


def test_create_scan_saves_scan_before_scheduling_ai_task(
    client,
    monkeypatch,
):
    events = []

    scan_result = URLScanResult(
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

    risk_assessment = RiskAssessment(
        score=15,
        level="low",
        findings=[
            RiskFinding(
                code="HTTP_NOT_HTTPS",
                title="Unencrypted HTTP connection",
                description="The URL uses HTTP instead of HTTPS.",
                severity="medium",
                points=15,
            )
        ],
        summary="Found 1 risk indicator(s).",
    )

    threat_intelligence = ThreatIntelResult(
        provider="URLhaus",
        status="not_listed",
        message="The URL was not found in URLhaus.",
    )

    saved_scan = SimpleNamespace(
        id=200,
        target="http://example.com",
        normalized_url="http://example.com/",
        scan_type="url",
        status="completed",
        risk_score=15,
        risk_level="low",
        summary="Found 1 risk indicator(s).",
        scan_result={
            "ai_explanation": {
                "status": "pending",
                "model": None,
                "explanation": "AI explanation is being generated.",
                "key_observations": [],
                "recommended_actions": [],
                "limitations": [],
                "finding_codes": [],
            }
        },
        created_at=datetime.now(timezone.utc),
    )

    def mock_create_scan(**kwargs):
        events.append("saved")

        assert kwargs["scan_result"] == scan_result
        assert kwargs["risk_assessment"] == risk_assessment
        assert kwargs["threat_intelligence"] == threat_intelligence
        assert kwargs["ai_explanation"].status == "pending"

        return saved_scan

    def mock_background_task(*args):
        events.append("scheduled")

    monkeypatch.setattr(
        scans_endpoint,
        "scan_url",
        lambda target: scan_result,
    )

    monkeypatch.setattr(
        scans_endpoint,
        "assess_url_risk",
        lambda result: risk_assessment,
    )

    monkeypatch.setattr(
        scans_endpoint,
        "check_urlhaus",
        lambda url: threat_intelligence,
    )

    monkeypatch.setattr(
        scans_endpoint,
        "apply_threat_intelligence",
        lambda assessment, intelligence: assessment,
    )

    monkeypatch.setattr(
        scans_endpoint,
        "create_scan",
        mock_create_scan,
    )

    background_task_mock = MagicMock(
        side_effect=mock_background_task
    )

    monkeypatch.setattr(
        scans_endpoint,
        "generate_ai_explanation_task",
        background_task_mock,
    )

    response = client.post(
        "/api/v1/scans/",
        json={
            "target": "http://example.com",
            "scan_type": "url",
        },
    )

    assert response.status_code == 200

    response_data = response.json()

    assert response_data["id"] == 200
    assert response_data["target"] == "http://example.com"
    assert response_data["risk_score"] == 15
    assert response_data["risk_level"] == "low"

    assert (
        response_data["scan_result"]["ai_explanation"]["status"]
        == "pending"
    )

    assert events == ["saved", "scheduled"]

    background_task_mock.assert_called_once_with(
        200,
        scan_result,
        risk_assessment,
        threat_intelligence,
    )


def test_message_scan_is_rejected_when_not_supported(client):
    response = client.post(
        "/api/v1/scans/",
        json={
            "target": "Suspicious message content",
            "scan_type": "message",
        },
    )

    assert response.status_code == 400
    assert response.json()["detail"] == (
        "Only URL scanning is currently supported."
    )
