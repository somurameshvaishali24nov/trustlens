
from app.schemas.risk import RiskAssessment


def validate_finding_codes(
    reported_codes: list[str],
    assessment: RiskAssessment,
) -> bool:
    """
    Validate that every finding code returned by the AI
    exists in the deterministic risk assessment.
    """

    if not isinstance(reported_codes, list):
        return False

    if not all(
        isinstance(code, str) and code.strip()
        for code in reported_codes
    ):
        return False

    allowed_codes = {
        finding.code
        for finding in assessment.findings
    }

    # Reject unknown finding codes.
    if not set(reported_codes).issubset(allowed_codes):
        return False

    # Reject duplicate finding codes.
    if len(reported_codes) != len(set(reported_codes)):
        return False

    return True
