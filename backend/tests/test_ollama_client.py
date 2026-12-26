
import httpx
import pytest

from app.services.ai import ollama_client


def test_generate_chat_response_success(monkeypatch):
    class MockResponse:
        def raise_for_status(self):
            pass

        def json(self):
            return {
                "message": {
                    "content": '{"explanation": "Test explanation"}'
                }
            }

    class MockClient:
        def __init__(self, timeout):
            assert timeout == ollama_client.settings.OLLAMA_TIMEOUT

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def post(self, url, json):
            assert url.endswith("/api/chat")
            assert json["model"] == ollama_client.settings.OLLAMA_MODEL
            assert json["stream"] is False
            assert json["format"] == "json"
            assert json["keep_alive"] == ollama_client.settings.OLLAMA_KEEP_ALIVE
            assert json["options"]["temperature"] == ollama_client.settings.OLLAMA_TEMPERATURE
            assert json["options"]["num_ctx"] == ollama_client.settings.OLLAMA_NUM_CTX
            assert json["options"]["num_predict"] == ollama_client.settings.OLLAMA_NUM_PREDICT

            return MockResponse()

    monkeypatch.setattr(
        ollama_client.httpx,
        "Client",
        MockClient,
    )

    result = ollama_client.generate_chat_response(
        system_prompt="Test system prompt",
        user_prompt="Test user prompt",
    )

    assert result == '{"explanation": "Test explanation"}'


def test_handles_connection_failure(monkeypatch):
    class MockClient:
        def __init__(self, timeout):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def post(self, url, json):
            raise httpx.ConnectError("Connection failed")

    monkeypatch.setattr(
        ollama_client.httpx,
        "Client",
        MockClient,
    )

    with pytest.raises(ollama_client.OllamaError):
        ollama_client.generate_chat_response(
            system_prompt="Test",
            user_prompt="Test",
        )


def test_rejects_invalid_response_structure(monkeypatch):
    class MockResponse:
        def raise_for_status(self):
            pass

        def json(self):
            return []

    class MockClient:
        def __init__(self, timeout):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def post(self, url, json):
            return MockResponse()

    monkeypatch.setattr(
        ollama_client.httpx,
        "Client",
        MockClient,
    )

    with pytest.raises(ollama_client.OllamaError):
        ollama_client.generate_chat_response(
            system_prompt="Test",
            user_prompt="Test",
        )


def test_rejects_empty_response_content(monkeypatch):
    class MockResponse:
        def raise_for_status(self):
            pass

        def json(self):
            return {
                "message": {
                    "content": ""
                }
            }

    class MockClient:
        def __init__(self, timeout):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def post(self, url, json):
            return MockResponse()

    monkeypatch.setattr(
        ollama_client.httpx,
        "Client",
        MockClient,
    )

    with pytest.raises(ollama_client.OllamaError):
        ollama_client.generate_chat_response(
            system_prompt="Test",
            user_prompt="Test",
        )


@pytest.mark.parametrize("num_thread", [0, 6])
def test_thread_option_is_sent_only_when_configured(monkeypatch, num_thread):
    monkeypatch.setattr(
        ollama_client.settings, "OLLAMA_NUM_THREAD", num_thread
    )

    options = ollama_client.build_generation_options()

    assert options.get("num_thread") == (num_thread or None)
