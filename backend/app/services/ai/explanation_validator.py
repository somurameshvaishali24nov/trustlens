
import re

from app.schemas.risk import RiskAssessment


RISK_LEVEL_TERMS = {
    "low": [
        r"\blow\s+(?:level\s+of\s+)?risk\b",
        r"\bminimal\s+risk\b",
    ],
    "moderate": [
        r"\bmoderate\s+(?:level\s+of\s+)?risk\b",
        r"\bmedium\s+(?:level\s+of\s+)?risk\b",
    ],
    "high": [
        r"\bhigh\s+(?:level\s+of\s+)?risk\b",
    ],
    "critical": [
        r"\bcritical\s+(?:level\s+of\s+)?risk\b",
        r"\bsevere\s+risk\b",
    ],
}


def validate_risk_level_consistency(
    explanation_data: dict,
    assessment: RiskAssessment,
) -> None:
    """
    Reject explicit risk classifications that contradict
    the deterministic TrustLens risk assessment.
    """

    authoritative_level = assessment.level.lower()

    allowed_patterns = RISK_LEVEL_TERMS.get(
        authoritative_level,
        [],
    )

    text_parts = [
        explanation_data.get("explanation", ""),
        *explanation_data.get("key_observations", []),
        *explanation_data.get("potential_implications", []),
        *explanation_data.get("recommended_actions", []),
        *explanation_data.get("limitations", []),
    ]

    combined_text = " ".join(text_parts).lower()

    for level, patterns in RISK_LEVEL_TERMS.items():
        if level == authoritative_level:
            continue

        for pattern in patterns:
            if re.search(pattern, combined_text):
                raise ValueError(
                    "AI response contains a risk classification "
                    f"({level}) that contradicts the deterministic "
                    f"assessment ({authoritative_level})."
                )
