
import httpx

from app.schemas.threat_intelligence import ThreatIntelResult
from app.services.threat_intelligence import urlhaus


def test_returns_unavailable_without_api_key(monkeypatch):
    monkeypatch.setattr(
        urlhaus.settings,
        "URLHAUS_AUTH_KEY",
        None,
    )

    result = urlhaus.check_urlhaus("https://example.com")

    assert result.status == "unavailable"
    assert result.provider == "URLhaus"


def test_returns_not_listed(monkeypatch):
    monkeypatch.setattr(
        urlhaus.settings,
        "URLHAUS_AUTH_KEY",
        "test-key",
    )

    def mock_post(*args, **kwargs):
        return httpx.Response(
            200,
            json={"query_status": "no_results"},
            request=httpx.Request("POST", urlhaus.URLHAUS_API_URL),
        )

    monkeypatch.setattr(urlhaus.httpx, "post", mock_post)

    result = urlhaus.check_urlhaus("https://example.com")

    assert result.status == "not_listed"


def test_returns_listed(monkeypatch):
    monkeypatch.setattr(
        urlhaus.settings,
        "URLHAUS_AUTH_KEY",
        "test-key",
    )

    def mock_post(*args, **kwargs):
        return httpx.Response(
            200,
            json={
                "query_status": "ok",
                "urlhaus_reference": "https://urlhaus.abuse.ch/url/123/",
                "url_status": "online",
                "threat": "malware_download",
                "date_added": "2026-12-20 10:00:00 UTC",
                "tags": ["malware", "exe"],
            },
            request=httpx.Request("POST", urlhaus.URLHAUS_API_URL),
        )

    monkeypatch.setattr(urlhaus.httpx, "post", mock_post)

    result = urlhaus.check_urlhaus("https://malicious-example.com")

    assert result.status == "listed"
    assert result.threat == "malware_download"
    assert "malware" in result.tags
    assert result.reference is not None


def test_handles_api_connection_failure(monkeypatch):
    monkeypatch.setattr(
        urlhaus.settings,
        "URLHAUS_AUTH_KEY",
        "test-key",
    )

    def mock_post(*args, **kwargs):
        raise httpx.ConnectError("Connection failed")

    monkeypatch.setattr(urlhaus.httpx, "post", mock_post)

    result = urlhaus.check_urlhaus("https://example.com")

    assert result.status == "unavailable"
