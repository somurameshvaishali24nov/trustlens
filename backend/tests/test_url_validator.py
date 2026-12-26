
import pytest

from app.services.scanner.url_validator import (
    URLValidationError,
    validate_url,
)


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com",
        "http://example.com/path",
        "https://sub.example.com:8443",
    ],
)
def test_accepts_valid_urls(url):
    parsed = validate_url(url)

    assert parsed.hostname is not None


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost",
        "http://127.0.0.1",
        "http://192.168.1.1",
        "http://10.0.0.1",
        "http://172.16.0.1",
        "http://169.254.169.254",
        "http://[::1]",
        "http://[fc00::1]",
    ],
)
def test_rejects_private_or_non_public_addresses(url):
    with pytest.raises(URLValidationError):
        validate_url(url)


@pytest.mark.parametrize(
    "url",
    [
        "ftp://example.com",
        "javascript:alert(1)",
        "https://user:password@example.com",
        "https://example.com:invalid",
        "https://example.com/path with spaces",
        "https://example.com\\@evil.com",
        "https://localhost",
    ],
)
def test_rejects_invalid_or_unsafe_urls(url):
    with pytest.raises(URLValidationError):
        validate_url(url)
