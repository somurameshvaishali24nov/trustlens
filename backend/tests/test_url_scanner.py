import pytest

from app.services.scanner.url_validator import (
    URLValidationError,
    validate_url,
)
from app.services.scanner.url_normalizer import normalize_url


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com",
        "http://example.com",
        "https://example.com/login",
        "https://example.com:8443",
    ],
)
def test_valid_urls(url):
    parsed = validate_url(url)

    assert parsed.hostname is not None


@pytest.mark.parametrize(
    "url",
    [
        "",
        "ftp://example.com",
        "javascript:alert(1)",
        "https://localhost",
        "http://127.0.0.1",
        "http://192.168.1.1",
        "http://user:password@example.com",
        "https://example.com:99999",
        "https://example.com/path with spaces",
    ],
)
def test_invalid_urls(url):
    with pytest.raises(URLValidationError):
        validate_url(url)


def test_normalize_url():
    result = normalize_url("HTTPS://EXAMPLE.COM:443")

    assert result == "https://example.com/"