
import httpx

from app.core.config import settings


class OllamaError(Exception):
    """Raised when Ollama cannot provide a valid response."""


def build_generation_options() -> dict:
    """Return the Ollama runtime options used for text generation."""

    options = {
        "temperature": settings.OLLAMA_TEMPERATURE,
        "num_ctx": settings.OLLAMA_NUM_CTX,
        "num_predict": settings.OLLAMA_NUM_PREDICT,
    }

    if settings.OLLAMA_NUM_THREAD > 0:
        options["num_thread"] = settings.OLLAMA_NUM_THREAD

    return options


def generate_chat_response(
    system_prompt: str,
    user_prompt: str,
    response_format: str | dict = "json",
) -> str:

    url = f"{settings.OLLAMA_BASE_URL.rstrip('/')}/api/chat"

    payload = {
        "model": settings.OLLAMA_MODEL,
        "stream": False,
        "format": response_format,
        "keep_alive": settings.OLLAMA_KEEP_ALIVE,
        "messages": [
            {
                "role": "system",
                "content": system_prompt,
            },
            {
                "role": "user",
                "content": user_prompt,
            },
        ],
        "options": build_generation_options(),
    }

    try:
        with httpx.Client(timeout=settings.OLLAMA_TIMEOUT) as client:
            response = client.post(url, json=payload)
            response.raise_for_status()
            data = response.json()

    except (httpx.HTTPError, ValueError) as exc:
        raise OllamaError(
            "Unable to communicate with the Ollama service."
        ) from exc

    if not isinstance(data, dict):
        raise OllamaError("Ollama returned an invalid response.")

    if data.get("done_reason") == "length":
        raise OllamaError(
            "Ollama stopped because it reached the generation token limit."
        )

    message = data.get("message")

    if not isinstance(message, dict):
        raise OllamaError("Ollama returned an invalid message.")

    content = message.get("content")

    if not isinstance(content, str) or not content.strip():
        raise OllamaError("Ollama returned an empty response.")

    return content
