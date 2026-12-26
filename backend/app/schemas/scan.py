from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ScanCreate(BaseModel):
    target: str = Field(min_length=1, max_length=2048)
    scan_type: str = Field(pattern="^(url|message)$")


class ScanResponse(BaseModel):
    id: int
    target: str
    normalized_url: str | None
    scan_type: str
    status: str
    risk_score: int | None
    risk_level: str | None
    summary: str | None
    scan_result: dict[str, Any] | None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)