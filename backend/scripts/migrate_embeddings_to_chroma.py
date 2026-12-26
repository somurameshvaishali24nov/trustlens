
from sqlalchemy import select

from app.db.session import SessionLocal
from app.models.document_chunk import DocumentChunk
from app.repositories.vector_repository import (
    upsert_chunks,
    get_document_vector_count,
)


DOCUMENT_ID = 1
BATCH_SIZE = 32


def migrate_embeddings():
    db = SessionLocal()

    try:
        print(f"Loading embeddings for document {DOCUMENT_ID}...")

        chunks = db.scalars(
            select(DocumentChunk)
            .where(DocumentChunk.document_id == DOCUMENT_ID)
            .order_by(DocumentChunk.chunk_index)
        ).all()

        if not chunks:
            raise RuntimeError(
                f"No chunks found for document {DOCUMENT_ID}."
            )

        missing_embeddings = [
            chunk.id for chunk in chunks
            if chunk.embedding is None
        ]

        if missing_embeddings:
            raise RuntimeError(
                f"Missing embeddings for chunk IDs: {missing_embeddings}"
            )

        for chunk in chunks:
            if len(chunk.embedding) != 768:
                raise RuntimeError(
                    f"Chunk {chunk.id} has an invalid embedding dimension."
                )

        print(f"Found {len(chunks)} chunks.")
        print("All embeddings are present and have 768 dimensions.")

        migrated = 0

        for start in range(0, len(chunks), BATCH_SIZE):
            batch = chunks[start:start + BATCH_SIZE]

            vector_records = [
                {
                    "id": chunk.id,
                    "document_id": chunk.document_id,
                    "chunk_index": chunk.chunk_index,
                    "embedding": list(chunk.embedding),
                    "token_count": chunk.token_count,
                    "headings": chunk.headings,
                    "captions": chunk.captions,
                    "page_numbers": chunk.page_numbers,
                    "document_items": chunk.document_items,
                }
                for chunk in batch
            ]

            migrated += upsert_chunks(vector_records)
            print(f"Migrated {migrated}/{len(chunks)} chunks.")

        chroma_count = get_document_vector_count(DOCUMENT_ID)

        print("\nMigration verification:")
        print(f"PostgreSQL chunks: {len(chunks)}")
        print(f"ChromaDB vectors: {chroma_count}")

        if chroma_count != len(chunks):
            raise RuntimeError(
                "Migration verification failed: "
                "PostgreSQL and ChromaDB counts do not match."
            )

        print("\nMIGRATION SUCCESSFUL")

    finally:
        db.close()


if __name__ == "__main__":
    migrate_embeddings()
