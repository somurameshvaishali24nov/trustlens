
import pytest

from app.schemas.grounded_answer import (
    AnswerSection,
    Citation,
    GroundedAnswer,
    GroundedClaim,
)

from app.services.ai.answer_quality_validator import (
    validate_answer_evidence_coverage,
)


@pytest.fixture
def retrieved_chunks():
    return [
        {
            "document_id": 1,
            "chunk_id": 3,
            "content": (
                "Developed Agentic RAG pipelines using LangChain. "
                "Implemented dynamic retrieval strategies, "
                "prompt chaining, context re-ranking, "
                "and vector databases."
            ),
        }
    ]


def test_supported_claim_passes_lexical_check(retrieved_chunks):
    citation = Citation(document_id=1, chunk_id=3)

    answer = GroundedAnswer(
        summary="Developed Agentic RAG pipelines using LangChain.",
        summary_citations=[citation],
        sections=[
            AnswerSection(
                title="RAG Experience",
                claims=[
                    GroundedClaim(
                        text=(
                            "Implemented dynamic retrieval strategies "
                            "using vector databases."
                        ),
                        citations=[citation],
                    )
                ],
            )
        ],
    )

    findings = validate_answer_evidence_coverage(
        answer,
        retrieved_chunks,
    )

    assert findings == []


def test_missing_evidence_terms_are_flagged(retrieved_chunks):
    citation = Citation(document_id=1, chunk_id=3)

    answer = GroundedAnswer(
        summary="Built production-grade AI systems.",
        summary_citations=[citation],
        sections=[
            AnswerSection(
                title="Experience",
                claims=[
                    GroundedClaim(
                        text="Led enterprise-wide security transformations.",
                        citations=[citation],
                    )
                ],
            )
        ],
    )

    findings = validate_answer_evidence_coverage(
        answer,
        retrieved_chunks,
    )

    assert len(findings) == 2
    assert findings[0]["location"] == "summary"
    assert "production" in findings[0]["missing_terms"]
    assert findings[1]["location"] == "claim"
    assert findings[1]["status"] == "review"


def test_multiple_citations_combine_their_evidence():
    citation_one = Citation(document_id=1, chunk_id=3)
    citation_two = Citation(document_id=1, chunk_id=4)

    chunks = [
        {
            "document_id": 1,
            "chunk_id": 3,
            "content": "Developed Agentic RAG pipelines.",
        },
        {
            "document_id": 1,
            "chunk_id": 4,
            "content": "Used LangChain and vector databases.",
        },
    ]

    answer = GroundedAnswer(
        summary="Developed Agentic RAG pipelines using LangChain.",
        summary_citations=[citation_one, citation_two],
        sections=[
            AnswerSection(
                title="Experience",
                claims=[
                    GroundedClaim(
                        text="Used vector databases.",
                        citations=[citation_two],
                    )
                ],
            )
        ],
    )

    findings = validate_answer_evidence_coverage(answer, chunks)

    assert findings == []


def test_invalid_coverage_threshold_is_rejected(retrieved_chunks):
    citation = Citation(document_id=1, chunk_id=3)

    answer = GroundedAnswer(
        summary="Agentic RAG development.",
        summary_citations=[citation],
        sections=[
            AnswerSection(
                title="Experience",
                claims=[
                    GroundedClaim(
                        text="Used LangChain.",
                        citations=[citation],
                    )
                ],
            )
        ],
    )

    with pytest.raises(ValueError):
        validate_answer_evidence_coverage(
            answer,
            retrieved_chunks,
            minimum_coverage=1.5,
        )
