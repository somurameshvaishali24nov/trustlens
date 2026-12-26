
from app.schemas.risk import RiskAssessment
from app.schemas.threat_intelligence import ThreatIntelResult
from app.services.risk_engine.url_risk import apply_threat_intelligence


def make_assessment(score: int = 10) -> RiskAssessment:
    level = (
        "critical" if score >= 70
        else "high" if score >= 40
        else "moderate" if score >= 20
        else "low"
    )

    return RiskAssessment(
        score=score,
        level=level,
        findings=[],
        summary="Initial URL risk assessment.",
    )


def test_listed_url_increases_risk_score():
    assessment = make_assessment(10)

    intelligence = ThreatIntelResult(
        provider="URLhaus",
        status="listed",
        threat="malware_download",
        message="URL is listed.",
    )

    result = apply_threat_intelligence(
        assessment,
        intelligence,
    )

    assert result.score == 80
    assert result.level == "critical"
    assert any(
        finding.code == "URLHAUS_MALICIOUS_URL"
        for finding in result.findings
    )


def test_score_is_capped_at_100():
    assessment = make_assessment(50)

    intelligence = ThreatIntelResult(
        provider="URLhaus",
        status="listed",
        threat="malware_download",
        message="URL is listed.",
    )

    result = apply_threat_intelligence(
        assessment,
        intelligence,
    )

    assert result.score == 100
    assert result.level == "critical"


def test_not_listed_does_not_change_risk():
    assessment = make_assessment(25)

    intelligence = ThreatIntelResult(
        provider="URLhaus",
        status="not_listed",
        message="No match found.",
    )

    result = apply_threat_intelligence(
        assessment,
        intelligence,
    )

    assert result.score == assessment.score
    assert result.level == assessment.level
    assert result.findings == assessment.findings


def test_unavailable_does_not_change_risk():
    assessment = make_assessment(15)

    intelligence = ThreatIntelResult(
        provider="URLhaus",
        status="unavailable",
        message="Service unavailable.",
    )

    result = apply_threat_intelligence(
        assessment,
        intelligence,
    )

    assert result.score == assessment.score
    assert result.level == assessment.level
