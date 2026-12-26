
from app.schemas.risk import RiskAssessment, RiskFinding
from app.services.ai.response_validator import validate_finding_codes


def create_assessment() -> RiskAssessment:
    return RiskAssessment(
        score=40,
        level="high",
        summary="Suspicious URL indicators detected.",
        findings=[
            RiskFinding(
                code="URL_CONTAINS_IP",
                title="URL uses an IP address",
                description="The hostname is an IP address.",
                severity="medium",
                points=20,
            ),
            RiskFinding(
                code="URL_OBFUSCATION",
                title="URL contains obfuscation",
                description="The URL contains suspicious encoding.",
                severity="medium",
                points=20,
            ),
        ],
    )


def test_accepts_valid_finding_codes():
    assessment = create_assessment()

    result = validate_finding_codes(
        ["URL_CONTAINS_IP"],
        assessment,
    )

    assert result is True


def test_accepts_multiple_valid_finding_codes():
    assessment = create_assessment()

    result = validate_finding_codes(
        ["URL_CONTAINS_IP", "URL_OBFUSCATION"],
        assessment,
    )

    assert result is True


def test_rejects_unknown_finding_codes():
    assessment = create_assessment()

    result = validate_finding_codes(
        ["URL_CONTAINS_IP", "PHISHING_CONFIRMED"],
        assessment,
    )

    assert result is False


def test_rejects_duplicate_finding_codes():
    assessment = create_assessment()

    result = validate_finding_codes(
        ["URL_CONTAINS_IP", "URL_CONTAINS_IP"],
        assessment,
    )

    assert result is False


def test_accepts_empty_codes_when_no_findings_exist():
    assessment = RiskAssessment(
        score=0,
        level="low",
        summary="No configured risk indicators detected.",
        findings=[],
    )

    result = validate_finding_codes([], assessment)

    assert result is True


def test_rejects_unknown_code_when_no_findings_exist():
    assessment = RiskAssessment(
        score=0,
        level="low",
        summary="No configured risk indicators detected.",
        findings=[],
    )

    result = validate_finding_codes(
        ["PHISHING_CONFIRMED"],
        assessment,
    )

    assert result is False
