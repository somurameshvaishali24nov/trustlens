
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.db.dependencies import get_db
from app.services.rag.retrieval_service import RetrievalError
from app.services.ai.generation_service import GenerationError


def override_get_db():
    yield None


app.dependency_overrides[get_db] = override_get_db

client = TestClient(app)


@pytest.fixture(autouse=True)
def clear_overrides():
    yield
    app.dependency_overrides[get_db] = override_get_db


SAMPLE_CHUNKS = [
    {
        "chunk_id": 1,
        "document_id": 1,
        "chunk_index": 0,
        "content": "The candidate has experience developing Agentic AI and RAG pipelines.",
        "raw_text": "The candidate has experience developing Agentic AI and RAG pipelines.",
        "token_count": 15,
        "headings": [],
        "captions": [],
        "page_numbers": [1],
        "distance": 0.25,
    }
]


SAMPLE_ANSWER = {
    "summary": "The candidate has experience with Agentic AI and RAG.",
    "summary_citations": [
        {"document_id": 1, "chunk_id": 1}
    ],
    "sections": [
        {
            "title": "Agentic AI and RAG",
            "claims": [
                {
                    "text": "The candidate has developed Agentic AI and RAG pipelines.",
                    "citations": [
                        {"document_id": 1, "chunk_id": 1}
                    ],
                }
            ],
        }
    ],
    "limitations": [],
}


@pytest.fixture
def request_body():
    return {
        "question": "What experience does the candidate have with Agentic AI and RAG?",
        "limit": 3,
        "document_id": 1,
    }


def test_rag_answer_success(request_body):
    with (
        patch(
            "app.api.v1.endpoints.rag.retrieve_relevant_chunks",
            return_value=SAMPLE_CHUNKS,
        ),
        patch(
            "app.api.v1.endpoints.rag.generate_grounded_answer",
            return_value=SAMPLE_ANSWER,
        ),
    ):
        response = client.post("/api/v1/rag/answer", json=request_body)

    assert response.status_code == 200

    data = response.json()

    assert data["question"] == request_body["question"]
    assert data["total_evidence_chunks"] == 1
    assert data["answer"]["summary"] == SAMPLE_ANSWER["summary"]
    assert data["answer"]["summary_citations"][0]["chunk_id"] == 1


def test_rag_answer_no_evidence(request_body):
    with patch(
        "app.api.v1.endpoints.rag.retrieve_relevant_chunks",
        return_value=[],
    ):
        response = client.post("/api/v1/rag/answer", json=request_body)

    assert response.status_code == 404
    assert response.json()["detail"] == (
        "No relevant evidence was found for this question."
    )


def test_rag_answer_retrieval_failure(request_body):
    with patch(
        "app.api.v1.endpoints.rag.retrieve_relevant_chunks",
        side_effect=RetrievalError("Test retrieval failure"),
    ):
        response = client.post("/api/v1/rag/answer", json=request_body)

    assert response.status_code == 502
    assert response.json()["detail"] == (
        "Knowledge retrieval is temporarily unavailable."
    )


def test_rag_answer_generation_failure(request_body):
    with (
        patch(
            "app.api.v1.endpoints.rag.retrieve_relevant_chunks",
            return_value=SAMPLE_CHUNKS,
        ),
        patch(
            "app.api.v1.endpoints.rag.generate_grounded_answer",
            side_effect=GenerationError("Test generation failure"),
        ),
    ):
        response = client.post("/api/v1/rag/answer", json=request_body)

    assert response.status_code == 502
    assert response.json()["detail"] == (
        "Answer generation is temporarily unavailable."
    )


@pytest.mark.parametrize(
    "payload",
    [
        {"question": "", "limit": 3, "document_id": 1},
        {"question": "Test question", "limit": 0, "document_id": 1},
        {"question": "Test question", "limit": 21, "document_id": 1},
        {"question": "Test question", "limit": 3, "document_id": 0},
    ],
)
def test_rag_answer_invalid_request(payload):
    response = client.post("/api/v1/rag/answer", json=payload)

    assert response.status_code == 422