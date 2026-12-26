
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field


AIStatus = Literal[
    "pending",
    "completed",
    "unavailable",
    "skipped",
]

ExplanationText = Annotated[
    str,
    Field(min_length=1, max_length=500),
]


class AIExplanation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: AIStatus
    model: str | None = None

    explanation: str = Field(
        min_length=1,
        max_length=1000,
    )

    key_observations: list[ExplanationText] = Field(
        default_factory=list,
        max_length=4,
    )

    potential_implications: list[ExplanationText] = Field(
        default_factory=list,
        max_length=3,
    )

    recommended_actions: list[ExplanationText] = Field(
        default_factory=list,
        max_length=3,
    )

    limitations: list[ExplanationText] = Field(
        default_factory=list,
        max_length=2,
    )

    finding_codes: list[str] = Field(
        default_factory=list,
    )


pending_explanation = AIExplanation(
    status="pending",
    model=None,
    explanation="AI explanation is being generated.",
    key_observations=[],
    potential_implications=[],
    recommended_actions=[],
    limitations=[],
    finding_codes=[],
)
