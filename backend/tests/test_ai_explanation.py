from app.schemas.threat_intelligence import ThreatIntelResult
from app.schemas.url_scan import DomainAnalysis, URLScanResult
from app.schemas.risk import RiskAssessment, RiskFinding
import json

from app.services.ai import explanation_service



def sample_scan():
    return URLScanResult(
        original_url="https://example.com",
        normalized_url="https://example.com/",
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


def sample_ip_scan():
    return URLScanResult(
        original_url="https://192.168.1.10",
        normalized_url="https://192.168.1.10/",
        hostname="192.168.1.10",
        domain_analysis=DomainAnalysis(
            hostname="192.168.1.10",
            records={
                "A": [],
                "AAAA": [],
                "MX": [],
                "NS": [],
                "TXT": [],
            },
            errors={},
        ),
    )


def assessment_with_findings():
    return RiskAssessment(
        score=20,
        level="moderate",
        summary="Risk indicator detected.",
        findings=[
            RiskFinding(
                code="IP_ADDRESS_HOST",
                title="URL uses an IP address",
                description="The hostname is an IP address.",
                severity="medium",
                points=20,
            )
        ],
    )


def sample_assessment():
    return RiskAssessment(
        score=0,
        level="low",
        findings=[],
        summary="No configured risk indicators were detected.",
    )


def sample_intelligence():
    return ThreatIntelResult(
        provider="URLhaus",
        status="not_listed",
        message="No match found.",
    )


def test_skips_ai_when_no_findings(monkeypatch):
    def mock_generate_chat_response(**kwargs):
        raise AssertionError("Ollama should not be called.")

    monkeypatch.setattr(
        explanation_service,
        "generate_chat_response",
        mock_generate_chat_response,
    )

    result = explanation_service.explain_url_scan(
        sample_ip_scan(),
        sample_assessment(),
        sample_intelligence(),
    )

    assert result.status == "skipped"
    assert result.model is None
    assert result.finding_codes == []
    assert "cannot be guaranteed" in result.explanation


def test_handles_invalid_ai_response(monkeypatch):
    def mock_generate_chat_response(**kwargs):
        return "This is not valid JSON"

    monkeypatch.setattr(
        explanation_service,
        "generate_chat_response",
        mock_generate_chat_response,
    )

    result = explanation_service.explain_url_scan(
        sample_ip_scan(),
        assessment_with_findings(),
        sample_intelligence(),
    )

    assert result.status == "unavailable"
    assert result.explanation


def test_ai_failure_does_not_change_risk_assessment(monkeypatch):
    assessment = assessment_with_findings()

    original_score = assessment.score
    original_level = assessment.level
    original_findings = assessment.findings.copy()

    def mock_generate_chat_response(**kwargs):
        raise explanation_service.OllamaError("Unavailable")

    monkeypatch.setattr(
        explanation_service,
        "generate_chat_response",
        mock_generate_chat_response,
    )

    result = explanation_service.explain_url_scan(
        sample_ip_scan(),
        assessment,
        sample_intelligence(),
    )

    assert result.status == "unavailable"

    # AI failure must not modify the deterministic assessment.
    assert assessment.score == original_score
    assert assessment.level == original_level
    assert assessment.findings == original_findings



def test_generates_valid_ai_explanation(monkeypatch):
    def mock_generate_chat_response(**kwargs):
        return json.dumps({
            "explanation": (
                "The URL uses an IP address instead of a domain name, "
                "which is a configured risk indicator."
            )
        })

    monkeypatch.setattr(
        explanation_service,
        "generate_chat_response",
        mock_generate_chat_response,
    )

    result = explanation_service.explain_url_scan(
        sample_ip_scan(),
        assessment_with_findings(),
        sample_intelligence(),
    )

    assert result.status == "completed"
    assert result.explanation
    assert result.key_observations
    assert result.potential_implications
    assert result.recommended_actions
    assert result.limitations
    assert "IP_ADDRESS_HOST" in result.finding_codes



def test_rejects_ai_response_with_unknown_finding_code(monkeypatch):
    def mock_generate_chat_response(**kwargs):
        return json.dumps({
            "explanation": "The URL contains a suspicious indicator.",
            "key_observations": [
                "A potential security concern was detected."
            ],
            "potential_implications": [],
            "recommended_actions": [
                "Verify the destination."
            ],
            "limitations": [],
            "finding_codes": [
                "IP_ADDRESS_HOST",
                "INVENTED_MALICIOUS_DOMAIN",
            ],
        })

    monkeypatch.setattr(
        explanation_service,
        "generate_chat_response",
        mock_generate_chat_response,
    )

    assessment = assessment_with_findings()
    original_score = assessment.score

    result = explanation_service.explain_url_scan(
        sample_ip_scan(),
        assessment,
        sample_intelligence(),
    )

    assert result.status == "unavailable"
    assert result.finding_codes == ["IP_ADDRESS_HOST"]
    assert assessment.score == original_score


def test_rejects_ai_response_with_invalid_field_types(monkeypatch):
    def mock_generate_chat_response(**kwargs):
        return json.dumps({
            "explanation": "The URL uses an IP address.",
            "key_observations": "The hostname is an IP address.",
            "recommended_actions": [],
            "limitations": [],
            "finding_codes": ["IP_ADDRESS_HOST"],
        })

    monkeypatch.setattr(
        explanation_service,
        "generate_chat_response",
        mock_generate_chat_response,
    )

    result = explanation_service.explain_url_scan(
        sample_ip_scan(),
        assessment_with_findings(),
        sample_intelligence(),
    )

    assert result.status == "unavailable"
    assert result.finding_codes == ["IP_ADDRESS_HOST"]


def test_rejects_ai_response_with_invalid_field_types(monkeypatch):
    """
    Verify that the AI explanation service rejects responses
    containing fields with invalid data types.
    """

    def mock_generate_chat_response(**kwargs):
        return json.dumps({
            "explanation": "The URL uses an IP address.",
            "key_observations": "The hostname is an IP address.",
            "recommended_actions": [],
            "limitations": [],
            "finding_codes": ["URL_CONTAINS_IP"],
        })

    monkeypatch.setattr(
        explanation_service,
        "generate_chat_response",
        mock_generate_chat_response,
    )

    assessment = assessment_with_findings()

    result = explanation_service.explain_url_scan(
        sample_ip_scan(),
        assessment,
        sample_intelligence(),
    )

    assert result.status == "unavailable"
    assert result.finding_codes == ["IP_ADDRESS_HOST"]
    assert result.model == explanation_service.settings.OLLAMA_MODEL

    # The deterministic assessment must remain unchanged.
    assert assessment.score == 20
    assert assessment.level == "moderate"
    assert assessment.findings[0].code == "IP_ADDRESS_HOST"



def test_rejects_ai_response_with_unexpected_fields(monkeypatch):
    def mock_generate_chat_response(**kwargs):
        return json.dumps({
            "explanation": "The URL uses an IP address.",
            "key_observations": [
                "The hostname is an IP address."
            ],
            "potential_implications": [],
            "recommended_actions": [],
            "limitations": [],
            "risk_score": 100,
        })

    monkeypatch.setattr(
        explanation_service,
        "generate_chat_response",
        mock_generate_chat_response,
    )

    assessment = assessment_with_findings()
    original_score = assessment.score
    original_level = assessment.level

    result = explanation_service.explain_url_scan(
        sample_ip_scan(),
        assessment,
        sample_intelligence(),
    )

    assert result.status == "unavailable"
    assert result.finding_codes == ["IP_ADDRESS_HOST"]
    assert assessment.score == original_score
    assert assessment.level == original_level



def test_rejects_ai_response_with_contradictory_risk_level():
    from app.services.ai.explanation_validator import (
        validate_risk_level_consistency,
    )

    assessment = RiskAssessment(
        score=15,
        level="low",
        findings=[],
        summary="One low-level risk indicator detected.",
    )

    response = {
        "explanation": (
            "The URL has a medium level of risk."
        ),
        "key_observations": [],
        "potential_implications": [],
        "recommended_actions": [],
        "limitations": [],
    }

    try:
        validate_risk_level_consistency(
            response,
            assessment,
        )
    except ValueError:
        pass
    else:
        raise AssertionError(
            "Contradictory risk classification was accepted."
        )


def test_accepts_ai_response_without_risk_classification():
    from app.services.ai.explanation_validator import (
        validate_risk_level_consistency,
    )

    assessment = RiskAssessment(
        score=15,
        level="low",
        findings=[],
        summary="One low-level risk indicator detected.",
    )

    response = {
        "explanation": (
            "The URL uses HTTP instead of HTTPS."
        ),
        "key_observations": [
            "The connection uses HTTP."
        ],
        "potential_implications": [
            "Data transmitted over the connection may be exposed."
        ],
        "recommended_actions": [
            "Use HTTPS."
        ],
        "limitations": [],
    }

    validate_risk_level_consistency(
        response,
        assessment,
    )



def test_requests_schema_constrained_output(monkeypatch):
    captured = {}

    def mock_generate_chat_response(**kwargs):
        captured.update(kwargs)
        return json.dumps({"explanation": "The URL uses an IP address."})

    monkeypatch.setattr(
        explanation_service,
        "generate_chat_response",
        mock_generate_chat_response,
    )

    explanation_service.explain_url_scan(
        sample_ip_scan(),
        assessment_with_findings(),
        sample_intelligence(),
    )

    schema = captured["response_format"]
    assert schema["required"] == ["explanation"]
    assert schema["additionalProperties"] is False


def test_threat_intelligence_caveat_survives_multiple_findings(monkeypatch):
    from app.services.ai import explanation_service

    def fail(**kwargs):
        raise explanation_service.OllamaError("offline")

    monkeypatch.setattr(explanation_service, "generate_chat_response", fail)

    finding = dict(description="d", severity="low", points=10, title="t")
    assessment = RiskAssessment(
        score=20,
        level="moderate",
        summary="s",
        findings=[
            RiskFinding(code="HTTP_NOT_HTTPS", **finding),
            RiskFinding(code="URL_SHORTENER", **finding),
        ],
    )
    result = explanation_service.explain_url_scan(
        URLScanResult(
            original_url="http://bit.ly/x",
            normalized_url="http://bit.ly/x",
            hostname="bit.ly",
            domain_analysis=DomainAnalysis(
                hostname="bit.ly", records={}, errors={}
            ),
        ),
        assessment,
        ThreatIntelResult(provider="URLhaus", status="unavailable", message="m"),
    )

    assert "could not be completed" in result.limitations[0]
