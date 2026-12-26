
import pytest

from app.schemas.grounded_answer import (
    AnswerSection,
    Citation,
    GroundedAnswer,
    GroundedClaim,
)

from app.services.ai.answer_quality_validator import (
    detect_promotional_wording,
    validate_answer_wording,
)


def test_detects_promotional_phrases():
    text = (
        "The candidate has extensive experience "
        "building production-grade systems."
    )

    detected = detect_promotional_wording(text)

    assert "extensive experience" in detected
    assert "production-grade" in detected


def test_detection_is_case_insensitive():
    detected = detect_promotional_wording(
        "WORLD-CLASS engineering expertise"
    )

    assert "world-class" in detected


def test_does_not_flag_normal_technical_language():
    text = (
        "Developed Agentic RAG pipelines using LangChain "
        "and vector databases."
    )

    assert detect_promotional_wording(text) == []


def test_does_not_match_promotional_phrase_inside_larger_word():
    text = "The system provides extensive experiences."

    assert detect_promotional_wording(text) == []


def test_rejects_non_string_input():
    with pytest.raises(ValueError):
        detect_promotional_wording(None)


def test_validates_summary_and_claims():
    citation = Citation(
        document_id=1,
        chunk_id=3,
    )

    answer = GroundedAnswer(
        summary=(
            "The candidate has extensive experience "
            "with Agentic AI."
        ),
        summary_citations=[citation],
        sections=[
            AnswerSection(
                title="Agentic AI",
                claims=[
                    GroundedClaim(
                        text=(
                            "Built production-grade AI systems "
                            "using LangChain."
                        ),
                        citations=[citation],
                    ),
                    GroundedClaim(
                        text=(
                            "Developed Agentic RAG pipelines "
                            "using vector databases."
                        ),
                        citations=[citation],
                    ),
                ],
            )
        ],
    )

    findings = validate_answer_wording(answer)

    assert len(findings) == 2

    assert findings[0]["location"] == "summary"
    assert findings[0]["phrase"] == "extensive experience"

    assert findings[1]["location"] == "claim"
    assert findings[1]["phrase"] == "production-grade"

    # Validation must not modify the generated answer.
    assert "extensive experience" in answer.summary
    assert "production-grade" in answer.sections[0].claims[0].text
