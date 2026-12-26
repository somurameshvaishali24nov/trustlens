
from pathlib import Path
from typing import Any

import httpx
from sqlalchemy.orm import Session

from app.core.config import settings
from app.repositories.document_repository import (
    create_document_with_chunks,
    delete_document,
)
from app.repositories.vector_repository import (
    delete_document_chunks,
    upsert_chunks,
)
from app.services.ai.embedding_service import generate_embeddings
from starlette.concurrency import run_in_threadpool

import logging

logger = logging.getLogger(__name__)


BATCH_SIZE = 32


class DocumentIngestionError(Exception):
    """Raised when document ingestion fails."""


def _generate_chunk_embeddings(
    chunks: list[dict[str, Any]],
) -> list[list[float]]:
    embeddings = []

    for start in range(0, len(chunks), BATCH_SIZE):
        batch = chunks[start:start + BATCH_SIZE]

        texts = [
            chunk["content"]
            for chunk in batch
        ]

        embeddings.extend(generate_embeddings(texts))

    return embeddings


def _index_document_chunks(
    document: Any,
    chunks: list[dict[str, Any]],
) -> None:
    """Add the saved chunks to ChromaDB, keyed by their PostgreSQL IDs."""

    ids_by_index = {
        record.chunk_index: record.id
        for record in document.chunks
    }

    records = [
        {
            **chunk,
            "id": ids_by_index[chunk["chunk_index"]],
            "document_id": document.id,
        }
        for chunk in chunks
    ]

    for start in range(0, len(records), BATCH_SIZE):
        upsert_chunks(records[start:start + BATCH_SIZE])


def _discard_unindexed_document(db: Session, document: Any) -> None:
    """Remove a document that could not be made searchable."""

    document_id = document.id

    try:
        delete_document_chunks(document_id)
    except Exception:
        logger.exception(
            "Could not remove vectors for document %s.", document_id
        )

    try:
        delete_document(db, document)
    except Exception:
        logger.exception(
            "Could not remove unindexed document %s.", document_id
        )


async def ingest_document(
    db: Session,
    filename: str,
    file_content: bytes,
    content_type: str,
) -> Any:
    extension = Path(filename).suffix.lower()

    try:
        async with httpx.AsyncClient(
            timeout=settings.DOCLING_TIMEOUT
        ) as client:
            response = await client.post(
                f"{settings.DOCLING_BASE_URL.rstrip('/')}/documents/ingest",
                files={
                    "file": (
                        filename,
                        file_content,
                        content_type,
                    )
                },
            )

            response.raise_for_status()
            processing_result = response.json()

    except (httpx.HTTPError, ValueError) as exc:
        raise DocumentIngestionError(
            "Unable to process the document through Docling."
        ) from exc

    if not isinstance(processing_result, dict):
        raise DocumentIngestionError(
            "Docling returned an invalid response."
        )

    if processing_result.get("status") != "success":
        raise DocumentIngestionError(
            "Docling could not process the document."
        )

    processed_document = processing_result.get("document")

    if not isinstance(processed_document, dict):
        raise DocumentIngestionError(
            "Docling returned an invalid document."
        )

    source_chunks = processed_document.get("chunks")

    if not isinstance(source_chunks, list) or not source_chunks:
        raise DocumentIngestionError(
            "The document did not produce any text chunks."
        )

    normalized_chunks = []

    for index, chunk in enumerate(source_chunks):
        if not isinstance(chunk, dict):
            raise DocumentIngestionError(
                f"Docling returned an invalid chunk at index {index}."
            )

        text = chunk.get("text")
        raw_text = chunk.get("raw_text")

        if not isinstance(text, str) or not text.strip():
            raise DocumentIngestionError(
                f"Chunk {index} contains no contextualized text."
            )

        if not isinstance(raw_text, str):
            raise DocumentIngestionError(
                f"Chunk {index} contains invalid raw text."
            )

        normalized_chunks.append({
            "chunk_index": index,
            "content": text,
            "raw_text": raw_text,
            "token_count": chunk.get("token_count", 0),
            "headings": chunk.get("headings", []),
            "captions": chunk.get("captions", []),
            "page_numbers": chunk.get("page_numbers", []),
            "document_items": chunk.get("document_items", []),
        })

    try:
        embeddings = await run_in_threadpool(
            _generate_chunk_embeddings,
            normalized_chunks,
        )

    except Exception as exc:
        logger.exception("Document embedding generation failed: %s",exc)
        raise DocumentIngestionError(
            f"Unable to generate document embeddings: "
            f"{type(exc).__name__}: {exc}"
        ) from exc

    if len(embeddings) != len(normalized_chunks):
        raise DocumentIngestionError(
            "The number of embeddings does not match the number of chunks."
        )

    for chunk, embedding in zip(normalized_chunks, embeddings):
        chunk["embedding"] = embedding

    document_metadata = {
        "conversion_status": processed_document.get(
            "conversion_status"
        ),
        "original_filename": filename,
        "embedding_model": settings.OLLAMA_EMBEDDING_MODEL,
        "embedding_dimensions": settings.OLLAMA_EMBEDDING_DIMENSIONS,
    }

    try:
        document = create_document_with_chunks(
            db=db,
            filename=filename,
            file_type=extension.lstrip("."),
            file_size=len(file_content),
            document_metadata=document_metadata,
            chunks=normalized_chunks,
        )

    except Exception as exc:
        raise DocumentIngestionError(
            "Unable to save the processed document to the database."
        ) from exc

    try:
        await run_in_threadpool(
            _index_document_chunks,
            document,
            normalized_chunks,
        )

    except Exception as exc:
        logger.exception("Document indexing failed.")
        _discard_unindexed_document(db, document)
        raise DocumentIngestionError(
            "Unable to index the document for search."
        ) from exc

    return document
