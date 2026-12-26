
import json
import math
from typing import Any

import chromadb
from chromadb.api.models.Collection import Collection

from app.core.config import settings


class VectorRepositoryError(Exception):
    """Raised when a ChromaDB vector operation fails."""


_client = None
_collection: Collection | None = None


def _get_collection() -> Collection:
    """
    Lazily connect to ChromaDB and initialize the TrustLens collection.

    Cosine distance is used for vector similarity.
    """
    global _client, _collection

    if _collection is not None:
        return _collection

    try:
        _client = chromadb.HttpClient(
            host=settings.CHROMA_HOST,
            port=settings.CHROMA_PORT,
        )

        _collection = _client.get_or_create_collection(
            name=settings.CHROMA_COLLECTION_NAME,
            configuration={
                "hnsw": {
                    "space": "cosine",
                }
            },
        )

        return _collection

    except Exception as exc:
        _client = None
        _collection = None
        raise VectorRepositoryError(
            "Unable to connect to ChromaDB or initialize the collection."
        ) from exc


def _validate_embedding(embedding: list[float]) -> list[float]:
    """Validate and normalize an embedding before storing or searching."""
    if not isinstance(embedding, list):
        raise ValueError("Embedding must be a list.")

    if len(embedding) != settings.OLLAMA_EMBEDDING_DIMENSIONS:
        raise ValueError(
            f"Expected {settings.OLLAMA_EMBEDDING_DIMENSIONS} dimensions, "
            f"received {len(embedding)}."
        )

    validated = []

    for value in embedding:
        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
        ):
            raise ValueError("Embedding contains an invalid numerical value.")

        validated.append(float(value))

    return validated


def _json_metadata(value: Any) -> str | None:
    """Convert structured metadata into a Chroma-compatible string."""
    if value is None:
        return None

    return json.dumps(value, ensure_ascii=False)


def _build_metadata(chunk: dict[str, Any]) -> dict[str, Any]:
    """Build scalar-only metadata supported by ChromaDB."""
    required_fields = ("id", "document_id", "chunk_index")

    for field in required_fields:
        if chunk.get(field) is None:
            raise ValueError(f"Chunk is missing required field: {field}")

    metadata: dict[str, Any] = {
        "document_id": int(chunk["document_id"]),
        "chunk_index": int(chunk["chunk_index"]),
    }

    if chunk.get("token_count") is not None:
        metadata["token_count"] = int(chunk["token_count"])

    for field in (
        "headings",
        "captions",
        "page_numbers",
        "document_items",
    ):
        serialized = _json_metadata(chunk.get(field))

        if serialized is not None:
            metadata[field] = serialized

    return metadata


def upsert_chunks(chunks: list[dict[str, Any]]) -> int:
    """
    Insert or update chunk embeddings in ChromaDB.

    Each chunk must contain:
      id, document_id, chunk_index, embedding

    PostgreSQL chunk IDs are used to create deterministic Chroma IDs.
    """
    if not chunks:
        return 0

    ids: list[str] = []
    embeddings: list[list[float]] = []
    metadatas: list[dict[str, Any]] = []

    for chunk in chunks:
        if chunk.get("id") is None:
            raise ValueError("Chunk ID is required.")

        embedding = _validate_embedding(chunk.get("embedding"))

        ids.append(f"chunk_{int(chunk['id'])}")
        embeddings.append(embedding)
        metadatas.append(_build_metadata(chunk))

    try:
        collection = _get_collection()

        collection.upsert(
            ids=ids,
            embeddings=embeddings,
            metadatas=metadatas,
        )

        return len(ids)

    except VectorRepositoryError:
        raise
    except Exception as exc:
        raise VectorRepositoryError(
            "Unable to upsert chunk embeddings into ChromaDB."
        ) from exc


def search_similar_chunks(
    query_embedding: list[float],
    limit: int = 5,
    document_id: int | None = None,
) -> list[dict[str, Any]]:
    """
    Search ChromaDB using a query embedding.

    Returns matching Chroma IDs, distances and metadata.
    PostgreSQL is responsible for retrieving canonical chunk content.
    """
    if limit < 1:
        raise ValueError("Search limit must be at least 1.")

    embedding = _validate_embedding(query_embedding)

    try:
        collection = _get_collection()

        if collection.count() == 0:
            return []

        where = None

        if document_id is not None:
            where = {"document_id": int(document_id)}

        results = collection.query(
            query_embeddings=[embedding],
            n_results=limit,
            where=where,
            include=["metadatas", "distances"],
        )

        ids = results.get("ids", [[]])[0]
        metadatas = results.get("metadatas", [[]])[0]
        distances = results.get("distances", [[]])[0]

        matches = []

        for vector_id, metadata, distance in zip(
            ids,
            metadatas,
            distances,
        ):
            matches.append(
                {
                    "vector_id": vector_id,
                    "chunk_id": int(vector_id.removeprefix("chunk_")),
                    "distance": float(distance),
                    "metadata": metadata or {},
                }
            )

        return matches

    except VectorRepositoryError:
        raise
    except Exception as exc:
        raise VectorRepositoryError(
            "Unable to search chunk embeddings in ChromaDB."
        ) from exc


def delete_document_chunks(document_id: int) -> int:
    """Delete all vectors belonging to a document."""
    if document_id < 1:
        raise ValueError("Document ID must be positive.")

    try:
        collection = _get_collection()

        existing = collection.get(
            where={"document_id": int(document_id)},
            include=[],
        )

        ids = existing.get("ids", [])

        if not ids:
            return 0

        collection.delete(ids=ids)

        return len(ids)

    except VectorRepositoryError:
        raise
    except Exception as exc:
        raise VectorRepositoryError(
            f"Unable to delete vectors for document {document_id}."
        ) from exc


def get_collection_count() -> int:
    """Return the number of vectors currently indexed."""
    try:
        return _get_collection().count()

    except VectorRepositoryError:
        raise
    except Exception as exc:
        raise VectorRepositoryError(
            "Unable to retrieve the ChromaDB collection count."
        ) from exc


def health_check() -> bool:
    """Check ChromaDB connectivity and collection availability."""
    try:
        _get_collection()
        return True

    except VectorRepositoryError:
        return False



def get_document_vector_count(document_id: int) -> int:
    if document_id < 1:
        raise ValueError("Document ID must be positive.")

    try:
        collection = _get_collection()
        result = collection.get(
            where={"document_id": int(document_id)},
            include=[],
        )
        return len(result.get("ids", []))

    except VectorRepositoryError:
        raise
    except Exception as exc:
        raise VectorRepositoryError(
            f"Unable to count vectors for document {document_id}."
        ) from exc
