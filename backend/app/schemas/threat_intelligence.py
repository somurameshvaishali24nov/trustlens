
from typing import Literal

from pydantic import BaseModel, Field


tags: list[str] = Field(default_factory=list)

ThreatIntelStatus = Literal[
    "listed",
    "not_listed",
    "unavailable",
]


class ThreatIntelResult(BaseModel):
    provider: str
    status: ThreatIntelStatus
    reference: str | None = None
    url_status: str | None = None
    threat: str | None = None
    date_added: str | None = None
    tags: list[str] = []
    message: str
