
from pydantic import BaseModel, Field

from app.schemas.grounded_answer import GroundedAnswer


class RAGAnswerRequest(BaseModel):
    question: str = Field(min_length=1, max_length=2000)
    limit: int = Field(default=5, ge=1, le=20)
    document_id: int | None = Field(default=None, gt=0)


class RAGAnswerResponse(BaseModel):
    question: str
    total_evidence_chunks: int
    answer: GroundedAnswer
