
import pytest

from app.schemas.risk import RiskAssessment, RiskFinding
from app.services.ai.finding_validator import validate_finding_claims


def create_assessment():
    return RiskAssessment(
        score=45,
        level="high",
        findings=[
            RiskFinding(
                code="HTTP_NOT_HTTPS",
                title="Unencrypted HTTP connection",
                description="The URL uses HTTP.",
                severity="medium",
                points=15,
            ),
            RiskFinding(
                code="IP_ADDRESS_HOST",
                title="URL uses an IP address",
                description="The URL uses a raw IP address.",
                severity="medium",
                points=20,
            ),
            RiskFinding(
                code="SUSPICIOUS_URL_KEYWORDS",
                title="Potentially sensitive URL keywords",
                description="The URL contains sensitive keywords.",
                severity="low",
                points=10,
            ),
        ],
        summary="Found 3 risk indicators.",
    )


def test_accepts_supported_multiple_finding_explanation():
    assessment = create_assessment()

    explanation_data = {
        "explanation": (
            "The URL uses an unencrypted connection, an IP address "
            "instead of a domain name, and contains potentially "
            "sensitive keywords."
        ),
        "key_observations": [
            "The URL uses HTTP instead of HTTPS.",
            "The URL uses a raw IP address instead of a domain name.",
        ],
        "potential_implications": [
            "Data exchanged over HTTP may not be encrypted."
        ],
        "recommended_actions": [
            "Verify the destination independently before interacting with it."
        ],
        "limitations": [
            "An IP address is not inherently malicious."
        ],
    }

    validate_finding_claims(explanation_data, assessment)


def test_rejects_unsupported_claim_with_multiple_findings():
    assessment = create_assessment()

    explanation_data = {
        "explanation": "The website is compromised.",
        "key_observations": [],
        "potential_implications": [],
        "recommended_actions": [],
        "limitations": [],
    }

    with pytest.raises(ValueError):
        validate_finding_claims(explanation_data, assessment)


def test_rejects_placeholder_with_multiple_findings():
    assessment = create_assessment()

    explanation_data = {
        "explanation": "The scan found several indicators.",
        "key_observations": [
            "An observation directly supported by the evidence."
        ],
        "potential_implications": [],
        "recommended_actions": [],
        "limitations": [],
    }

    with pytest.raises(ValueError):
        validate_finding_claims(explanation_data, assessment)
