
import re

from app.schemas.threat_intelligence import ThreatIntelResult


UNAVAILABLE_CLAIMS = [
    r"\bcould not be verified\b",
    r"\bcould not verify\b",
    r"\bverification was unavailable\b",
    r"\bverification is unavailable\b",
    r"\bunable to verify\b",
    r"\bverification failed\b",
]

NOT_LISTED_SAFETY_CLAIMS = [
    r"\bthe url is safe\b",
    r"\bthe website is safe\b",
    r"\bthe url is clean\b",
    r"\bthe website is clean\b",
    r"\bno threats exist\b",
    r"\bthere are no threats\b",
]


def _contains_unsupported_safety_claim(text: str) -> bool:
    for pattern in NOT_LISTED_SAFETY_CLAIMS:
        for match in re.finditer(pattern, text):
            # Inspect a small window before the claim to identify
            # common explicit negations.
            preceding_text = text[max(0, match.start() - 45):match.start()]

            if re.search(
                r"\b(?:not|never|cannot|can't|doesn't|does not|"
                r"doesn't prove|does not prove|doesn't establish|"
                r"does not establish|cannot establish)\b"
                r"(?:\s+\w+){0,5}\s*$",
                preceding_text,
            ):
                continue

            return True

    return False


def validate_threat_intelligence_claims(
    explanation_data: dict,
    intelligence: ThreatIntelResult,
) -> None:
    """
    Prevent AI explanations from contradicting the authoritative
    threat-intelligence provider status.

    This is a phrase-based safeguard, not semantic verification.
    """

    text_parts = [
        explanation_data.get("explanation", ""),
        *explanation_data.get("key_observations", []),
        *explanation_data.get("potential_implications", []),
        *explanation_data.get("recommended_actions", []),
        *explanation_data.get("limitations", []),
    ]

    combined_text = " ".join(text_parts).lower()

    if intelligence.status == "not_listed":
        for pattern in UNAVAILABLE_CLAIMS:
            if re.search(pattern, combined_text):
                raise ValueError(
                    "AI response incorrectly describes "
                    "a not-listed threat-intelligence result "
                    "as unavailable."
                )

        if _contains_unsupported_safety_claim(combined_text):
            raise ValueError(
                "AI response incorrectly treats a "
                "not-listed result as proof of safety."
            )
