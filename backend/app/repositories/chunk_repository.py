
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.document_chunk import DocumentChunk


def get_chunks_by_ids(
    db: Session,
    chunk_ids: list[int],
) -> list[DocumentChunk]:
    """
    Retrieve PostgreSQL chunks by ID while preserving the
    order supplied by the vector search results.
    """
    if not chunk_ids:
        return []

    unique_ids = list(dict.fromkeys(chunk_ids))

    chunks = db.scalars(
        select(DocumentChunk).where(
            DocumentChunk.id.in_(unique_ids)
        )
    ).all()

    chunks_by_id = {
        chunk.id: chunk
        for chunk in chunks
    }

    return [
        chunks_by_id[chunk_id]
        for chunk_id in chunk_ids
        if chunk_id in chunks_by_id
    ]
