
from pydantic import BaseModel, Field


class RetrievalRequest(BaseModel):
    query: str = Field(min_length=1, max_length=2000)
    limit: int = Field(default=5, ge=1, le=20)
    document_id: int | None = Field(default=None, gt=0)


class RetrievedChunk(BaseModel):
    chunk_id: int
    document_id: int
    chunk_index: int
    content: str
    raw_text: str
    token_count: int
    headings: list | None
    captions: list | None
    page_numbers: list | None
    distance: float


class RetrievalResponse(BaseModel):
    query: str
    total_results: int
    results: list[RetrievedChunk]
