
import re

from app.schemas.grounded_answer import GroundedAnswer


PROMOTIONAL_PHRASES = (
    "extensive experience",
    "production-grade",
    "industry-leading",
    "best-in-class",
    "world-class",
    "highly scalable",
    "proven track record",
    "expert in",
)

STOP_WORDS = {
    "a", "an", "and", "are", "as", "at", "be", "been",
    "by", "for", "from", "had", "has", "have", "in",
    "into", "is", "it", "its", "of", "on", "or", "that",
    "the", "their", "this", "to", "using", "was", "were",
    "with", "which", "who", "while", "they", "them",
    "he", "she", "his", "her", "we", "our", "you",
    "your", "can", "could", "would", "should",
}


def detect_promotional_wording(text: str) -> list[str]:
    """Detect potentially promotional wording for human review."""

    if not isinstance(text, str):
        raise ValueError("Text must be a string.")

    detected = []

    for phrase in PROMOTIONAL_PHRASES:
        pattern = r"(?<!\w)" + re.escape(phrase) + r"(?!\w)"

        if re.search(pattern, text, flags=re.IGNORECASE):
            detected.append(phrase)

    return detected


def validate_answer_wording(answer: GroundedAnswer) -> list[dict]:
    """Inspect the summary and claims for promotional wording."""

    findings = []

    for phrase in detect_promotional_wording(answer.summary):
        findings.append({
            "location": "summary",
            "section": None,
            "claim_index": None,
            "phrase": phrase,
        })

    for section in answer.sections:
        for claim_index, claim in enumerate(section.claims):
            for phrase in detect_promotional_wording(claim.text):
                findings.append({
                    "location": "claim",
                    "section": section.title,
                    "claim_index": claim_index,
                    "phrase": phrase,
                })

    return findings


def _meaningful_terms(text: str) -> set[str]:
    """Extract normalized, non-stopword terms."""

    words = re.findall(r"\b[a-z0-9]+\b", text.lower())

    return {
        word
        for word in words
        if word not in STOP_WORDS and len(word) > 1
    }


def _check_evidence_coverage(
    text: str,
    citations: list,
    retrieved_chunks: list[dict],
    minimum_coverage: float,
) -> dict:
    """Compare meaningful statement terms with cited evidence terms."""

    chunks_by_reference = {
        (chunk.get("document_id"), chunk.get("chunk_id")): chunk
        for chunk in retrieved_chunks
    }

    evidence_parts = []

    for citation in citations:
        reference = (citation.document_id, citation.chunk_id)
        chunk = chunks_by_reference.get(reference)

        if chunk and isinstance(chunk.get("content"), str):
            evidence_parts.append(chunk["content"])

    statement_terms = _meaningful_terms(text)
    evidence_terms = _meaningful_terms(" ".join(evidence_parts))

    if not statement_terms:
        return {
            "coverage": 1.0,
            "missing_terms": [],
            "status": "not_applicable",
        }

    matched_terms = statement_terms.intersection(evidence_terms)
    missing_terms = sorted(statement_terms - evidence_terms)

    coverage = len(matched_terms) / len(statement_terms)

    return {
        "coverage": round(coverage, 3),
        "missing_terms": missing_terms,
        "status": (
            "review"
            if coverage < minimum_coverage
            else "passed_lexical_check"
        ),
    }


def validate_answer_evidence_coverage(
    answer: GroundedAnswer,
    retrieved_chunks: list[dict],
    minimum_coverage: float = 0.50,
) -> list[dict]:
    """
    Flag statements with low lexical overlap against their cited evidence.

    This does not establish semantic support or factual correctness.
    """

    if not 0.0 <= minimum_coverage <= 1.0:
        raise ValueError("Minimum coverage must be between 0 and 1.")

    findings = []

    statements = [
        {
            "location": "summary",
            "section": None,
            "claim_index": None,
            "text": answer.summary,
            "citations": answer.summary_citations,
        }
    ]

    for section in answer.sections:
        for claim_index, claim in enumerate(section.claims):
            statements.append({
                "location": "claim",
                "section": section.title,
                "claim_index": claim_index,
                "text": claim.text,
                "citations": claim.citations,
            })

    for statement in statements:
        result = _check_evidence_coverage(
            text=statement["text"],
            citations=statement["citations"],
            retrieved_chunks=retrieved_chunks,
            minimum_coverage=minimum_coverage,
        )

        if result["status"] == "review":
            findings.append({
                "location": statement["location"],
                "section": statement["section"],
                "claim_index": statement["claim_index"],
                **result,
            })

    return findings
