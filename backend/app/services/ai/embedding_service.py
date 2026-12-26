
import math

import httpx

from app.core.config import settings


class EmbeddingError(Exception):
    """Raised when Ollama cannot generate valid embeddings."""


def generate_embeddings(texts: list[str]) -> list[list[float]]:
    """
    Generate embeddings for multiple text inputs using Ollama.

    Returns one embedding vector per input text.
    """

    if not texts:
        return []

    if any(not isinstance(text, str) or not text.strip() for text in texts):
        raise ValueError("All embedding inputs must be non-empty strings.")

    url = f"{settings.OLLAMA_BASE_URL.rstrip('/')}/api/embed"

    payload = {
        "model": settings.OLLAMA_EMBEDDING_MODEL,
        "input": texts,
        "keep_alive": settings.OLLAMA_KEEP_ALIVE,
    }

    try:
        with httpx.Client(timeout=settings.OLLAMA_TIMEOUT) as client:
            response = client.post(url, json=payload)
            response.raise_for_status()
            data = response.json()

    except (httpx.HTTPError, ValueError) as exc:
        raise EmbeddingError(
            "Unable to generate embeddings through Ollama."
        ) from exc

    if not isinstance(data, dict):
        raise EmbeddingError("Ollama returned an invalid response.")

    embeddings = data.get("embeddings")

    if not isinstance(embeddings, list):
        raise EmbeddingError("Ollama did not return an embeddings array.")

    if len(embeddings) != len(texts):
        raise EmbeddingError(
            "Ollama returned an unexpected number of embeddings."
        )

    validated_embeddings = []

    for index, embedding in enumerate(embeddings):
        if not isinstance(embedding, list):
            raise EmbeddingError(
                f"Embedding {index} is not a valid vector."
            )

        if len(embedding) != settings.OLLAMA_EMBEDDING_DIMENSIONS:
            raise EmbeddingError(
                f"Embedding {index} has {len(embedding)} dimensions; "
                f"expected {settings.OLLAMA_EMBEDDING_DIMENSIONS}."
            )

        if any(
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
            for value in embedding
        ):
            raise EmbeddingError(
                f"Embedding {index} contains invalid numerical values."
            )

        validated_embeddings.append(
            [float(value) for value in embedding]
        )

    return validated_embeddings


def generate_embedding(text: str) -> list[float]:
    """Generate an embedding for a single text input."""

    embeddings = generate_embeddings([text])
    return embeddings[0]
