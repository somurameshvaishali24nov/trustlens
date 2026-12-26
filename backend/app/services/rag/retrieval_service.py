
from sqlalchemy.orm import Session

from app.repositories.chunk_repository import get_chunks_by_ids
from app.repositories.vector_repository import search_similar_chunks
from app.services.ai.embedding_service import generate_embedding


class RetrievalError(Exception):
    """Raised when knowledge retrieval fails."""


def retrieve_relevant_chunks(
    db: Session,
    query: str,
    limit: int = 5,
    document_id: int | None = None,
) -> list[dict]:
    """
    Retrieve semantically relevant document chunks.

    Flow:
    1. Generate an embedding for the query.
    2. Search ChromaDB.
    3. Retrieve matching chunk content from PostgreSQL.
    4. Return results in similarity order.
    """

    if not isinstance(query, str) or not query.strip():
        raise ValueError("Query must be a non-empty string.")

    if limit < 1:
        raise ValueError("Limit must be at least 1.")

    try:
        query_embedding = generate_embedding(query.strip())

        matches = search_similar_chunks(
            query_embedding=query_embedding,
            limit=limit,
            document_id=document_id,
        )

        if not matches:
            return []

        chunk_ids = [
            match["chunk_id"]
            for match in matches
        ]

        chunks = get_chunks_by_ids(db, chunk_ids)

        chunks_by_id = {
            chunk.id: chunk
            for chunk in chunks
        }

        results = []

        for match in matches:
            chunk = chunks_by_id.get(match["chunk_id"])

            if chunk is None:
                continue

            results.append({
                "chunk_id": chunk.id,
                "document_id": chunk.document_id,
                "chunk_index": chunk.chunk_index,
                "content": chunk.content,
                "raw_text": chunk.raw_text,
                "token_count": chunk.token_count,
                "headings": chunk.headings,
                "captions": chunk.captions,
                "page_numbers": chunk.page_numbers,
                "distance": match["distance"],
            })

        return results

    except ValueError:
        raise

    except Exception as exc:
        raise RetrievalError(
            "Unable to retrieve relevant knowledge."
        ) from exc
