
import re

from app.schemas.risk import RiskAssessment


UNSUPPORTED_SECURITY_CLAIMS = [
    r"\bwebsite\s+is\s+(?:compromised|hacked|infected)\b",
    r"\battackers?\s+(?:have\s+)?gained\s+access\b",
    r"\bcredentials?\s+(?:have\s+been\s+)?stolen\b",
    r"\bmalware\s+(?:is\s+)?present\b",
    r"\bwebsite\s+contains\s+malware\b",
]

GENERIC_PLACEHOLDER_PHRASES = [
    "an observation directly supported by the evidence",
    "technically accurate potential implication",
    "a practical recommendation",
    "a limitation of the available scan evidence",
]


def validate_finding_claims(
    explanation_data: dict,
    assessment: RiskAssessment,
) -> None:
    """
    Reject generic placeholder content and unsupported security claims.

    This is a conservative phrase-based safeguard, not a
    comprehensive semantic verification system.
    """

    text_parts = [
        explanation_data.get("explanation", ""),
        *explanation_data.get("key_observations", []),
        *explanation_data.get("potential_implications", []),
        *explanation_data.get("recommended_actions", []),
        *explanation_data.get("limitations", []),
    ]

    combined_text = " ".join(text_parts).lower()

    for phrase in GENERIC_PLACEHOLDER_PHRASES:
        if phrase in combined_text:
            raise ValueError(
                f"AI response contains generic placeholder content: {phrase}"
            )

    for pattern in UNSUPPORTED_SECURITY_CLAIMS:
        if re.search(pattern, combined_text):
            raise ValueError(
                "Explanation contains a security claim "
                "not supported by the available scan evidence."
            )
