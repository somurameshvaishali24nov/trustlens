
from datetime import datetime

from pydantic import BaseModel, ConfigDict


class DocumentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    filename: str
    file_type: str
    file_size: int | None
    status: str
    total_chunks: int
    created_at: datetime


class DocumentIngestionResponse(BaseModel):
    message: str
    document: DocumentResponse
