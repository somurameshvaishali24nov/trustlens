import asyncio
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from app.services.rag import document_ingestion_service as service


class FakeDoclingClient:
    def __init__(self, timeout):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        pass

    async def post(self, url, files):
        chunks = [
            {"text": f"text {i}", "raw_text": f"raw {i}", "token_count": 2}
            for i in range(2)
        ]
        return MagicMock(
            json=lambda: {"status": "success", "document": {"chunks": chunks}}
        )


@pytest.fixture
def fakes(monkeypatch):
    # Chunk records deliberately out of order: IDs must match by index.
    document = SimpleNamespace(
        id=7,
        chunks=[
            SimpleNamespace(id=12, chunk_index=1),
            SimpleNamespace(id=11, chunk_index=0),
        ],
    )
    fakes = SimpleNamespace(
        document=document,
        upsert=MagicMock(),
        delete_vectors=MagicMock(),
        delete_document=MagicMock(),
    )

    monkeypatch.setattr(service.httpx, "AsyncClient", FakeDoclingClient)
    monkeypatch.setattr(
        service,
        "generate_embeddings",
        lambda texts: [[float(i)] * 768 for i, _ in enumerate(texts)],
    )
    monkeypatch.setattr(
        service,
        "create_document_with_chunks",
        lambda **kwargs: document,
    )
    monkeypatch.setattr(service, "upsert_chunks", fakes.upsert)
    monkeypatch.setattr(
        service, "delete_document_chunks", fakes.delete_vectors
    )
    monkeypatch.setattr(service, "delete_document", fakes.delete_document)

    return fakes


def ingest(db):
    return asyncio.run(
        service.ingest_document(db, "notes.md", b"content", "text/markdown")
    )


def test_ingested_chunks_are_indexed_for_search(fakes):
    assert ingest(MagicMock()) is fakes.document

    records = fakes.upsert.call_args.args[0]

    assert [(r["id"], r["document_id"], r["content"]) for r in records] == [
        (11, 7, "text 0"),
        (12, 7, "text 1"),
    ]
    assert records[1]["embedding"] == [1.0] * 768
    fakes.delete_document.assert_not_called()


def test_document_is_removed_when_indexing_fails(fakes):
    fakes.upsert.side_effect = RuntimeError("Chroma is down")
    db = MagicMock()

    with pytest.raises(service.DocumentIngestionError):
        ingest(db)

    fakes.delete_vectors.assert_called_once_with(7)
    fakes.delete_document.assert_called_once_with(db, fakes.document)
