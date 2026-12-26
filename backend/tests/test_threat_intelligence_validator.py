
import pytest

from app.services.ai.threat_intelligence_validator import (
    validate_threat_intelligence_claims,
)
from tests.test_ai_explanation import sample_intelligence


def test_rejects_unavailable_claim_when_provider_returns_not_listed():
    explanation = {
        "explanation": "The URL could not be verified by URLhaus.",
        "key_observations": [],
        "potential_implications": [],
        "recommended_actions": [],
        "limitations": [],
    }

    with pytest.raises(ValueError):
        validate_threat_intelligence_claims(
            explanation,
            sample_intelligence(),
        )


def test_rejects_claim_that_not_listed_means_safe():
    explanation = {
        "explanation": "The URL is safe because URLhaus found no match.",
        "key_observations": [],
        "potential_implications": [],
        "recommended_actions": [],
        "limitations": [],
    }

    with pytest.raises(ValueError):
        validate_threat_intelligence_claims(
            explanation,
            sample_intelligence(),
        )


def test_accepts_accurate_not_listed_limitation():
    explanation = {
        "explanation": "The scan did not identify a URLhaus listing.",
        "key_observations": [
            "URLhaus returned no matching listing."
        ],
        "potential_implications": [],
        "recommended_actions": [],
        "limitations": [
            "A URLhaus result that is not listed does not establish that the URL is safe."
        ],
    }

    validate_threat_intelligence_claims(
        explanation,
        sample_intelligence(),
    )
