import pytest

from app.schemas.url_scan import DomainAnalysis
from app.services.scanner.url_scanner import scan_url
from app.services.scanner.url_validator import URLValidationError


def test_scan_url_success(monkeypatch):
    def mock_analyze_domain(hostname):
        return {
            "hostname": hostname,
            "records": {
                "A": ["93.184.216.34"],
                "AAAA": [],
                "MX": [],
                "NS": ["ns1.example.com."],
                "TXT": [],
            },
            "errors": {},
        }

    monkeypatch.setattr(
        "app.services.scanner.url_scanner.analyze_domain",
        mock_analyze_domain,
    )

    result = scan_url("HTTPS://EXAMPLE.COM:443")

    assert result.original_url == "HTTPS://EXAMPLE.COM:443"
    assert result.normalized_url == "https://example.com/"
    assert result.hostname == "example.com"

    assert isinstance(result.domain_analysis, DomainAnalysis)
    assert result.domain_analysis.records["A"] == ["93.184.216.34"]


def test_scan_url_rejects_invalid_url():
    with pytest.raises(URLValidationError):
        scan_url("http://127.0.0.1")


def test_scan_url_handles_dns_failure(monkeypatch):
    def mock_analyze_domain(hostname):
        return {
            "hostname": hostname,
            "records": {
                "A": [],
                "AAAA": [],
                "MX": [],
                "NS": [],
                "TXT": [],
            },
            "errors": {
                "A": "Domain does not exist.",
            },
        }

    monkeypatch.setattr(
        "app.services.scanner.url_scanner.analyze_domain",
        mock_analyze_domain,
    )

    result = scan_url("https://nonexistent.example")

    assert result.domain_analysis.records["A"] == []
    assert result.domain_analysis.errors["A"] == "Domain does not exist."