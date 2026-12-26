
from sqlalchemy.orm import Session

from app.models.document import Document
from app.models.document_chunk import DocumentChunk


def create_document_with_chunks(
    db: Session,
    filename: str,
    file_type: str,
    file_size: int,
    document_metadata: dict,
    chunks: list[dict],
) -> Document:
    document = Document(
        filename=filename,
        file_type=file_type,
        file_size=file_size,
        status="completed",
        total_chunks=len(chunks),
        document_metadata=document_metadata,
    )

    try:
        db.add(document)
        db.flush()

        chunk_records = []

        for chunk in chunks:
            chunk_records.append(
                DocumentChunk(
                    document_id=document.id,
                    chunk_index=chunk["chunk_index"],
                    content=chunk["content"],
                    raw_text=chunk["raw_text"],
                    token_count=chunk["token_count"],
                    headings=chunk.get("headings"),
                    captions=chunk.get("captions"),
                    page_numbers=chunk.get("page_numbers"),
                    document_items=chunk.get("document_items"),
                    embedding=chunk["embedding"],
                )
            )

        db.add_all(chunk_records)
        db.commit()
        db.refresh(document)

        return document

    except Exception:
        db.rollback()
        raise


def delete_document(db: Session, document: Document) -> None:
    """Delete a document and, through the cascade, its chunks."""
    try:
        db.delete(document)
        db.commit()
    except Exception:
        db.rollback()
        raise
