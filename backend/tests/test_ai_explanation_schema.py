
import pytest
from pydantic import ValidationError

from app.schemas.ai_explanation import AIExplanation


def valid_response(**overrides):
    data = {
        "status": "completed",
        "explanation": "The URL contains a configured security indicator.",
        "key_observations": ["The URL uses HTTP."],
        "potential_implications": [
            "Information may be exposed during transmission."
        ],
        "recommended_actions": [
            "Avoid submitting sensitive information."
        ],
        "limitations": [
            "The scan does not confirm malicious activity."
        ],
        "finding_codes": ["HTTP_NOT_HTTPS"],
    }

    data.update(overrides)
    return data


def test_accepts_valid_ai_explanation():
    result = AIExplanation(**valid_response())

    assert result.status == "completed"
    assert len(result.potential_implications) == 1


def test_rejects_empty_observation():
    with pytest.raises(ValidationError):
        AIExplanation(**valid_response(key_observations=[""]))


def test_rejects_empty_potential_implication():
    with pytest.raises(ValidationError):
        AIExplanation(
            **valid_response(potential_implications=[""])
        )


def test_rejects_more_than_four_observations():
    with pytest.raises(ValidationError):
        AIExplanation(
            **valid_response(key_observations=["Observation"] * 5)
        )


def test_rejects_more_than_three_implications():
    with pytest.raises(ValidationError):
        AIExplanation(
            **valid_response(potential_implications=["Impact"] * 4)
        )


def test_rejects_more_than_three_recommended_actions():
    with pytest.raises(ValidationError):
        AIExplanation(
            **valid_response(recommended_actions=["Action"] * 4)
        )


def test_rejects_more_than_two_limitations():
    with pytest.raises(ValidationError):
        AIExplanation(
            **valid_response(limitations=["Limitation"] * 3)
        )


def test_rejects_observation_exceeding_maximum_length():
    with pytest.raises(ValidationError):
        AIExplanation(
            **valid_response(key_observations=["A" * 501])
        )


def test_rejects_explanation_exceeding_maximum_length():
    with pytest.raises(ValidationError):
        AIExplanation(
            **valid_response(explanation="A" * 1001)
        )


def test_rejects_unexpected_fields():
    with pytest.raises(ValidationError):
        AIExplanation(
            **valid_response(risk_score=100)
        )
