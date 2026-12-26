from typing import Literal

from pydantic import BaseModel


RiskLevel = Literal["low", "moderate", "high", "critical"]

FindingSeverity = Literal["info", "low", "medium", "high", "critical"]


class RiskFinding(BaseModel):
    code: str
    title: str
    description: str
    severity: FindingSeverity
    points: int


class RiskAssessment(BaseModel):
    score: int
    level: RiskLevel
    findings: list[RiskFinding]
    summary: str