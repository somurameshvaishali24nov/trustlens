from app.services.ai.explanation_service import REQUIRED_AI_FIELDS


def test_required_ai_fields_contains_only_explanation():
    assert REQUIRED_AI_FIELDS == {"explanation"}