import pytest

from app.services.scanner.url_patterns import (
    analyze_url_patterns,
    detect_brand_impersonation,
    detect_url_obfuscation,
    detect_url_shortener,
)


def test_detects_brand_name_in_unrelated_domain():
    findings = detect_brand_impersonation("paypal-security.com")

    assert any(
        finding.code == "BRAND_NAME_IN_UNRELATED_DOMAIN"
        for finding in findings
    )


def test_detects_lookalike_domain():
    findings = detect_brand_impersonation("paypa1.com")

    assert any(
        finding.code == "POSSIBLE_LOOKALIKE_DOMAIN"
        for finding in findings
    )


def test_does_not_flag_exact_brand_domain():
    findings = detect_brand_impersonation("paypal.com")

    assert findings == []


def test_detects_url_shortener():
    findings = detect_url_shortener("bit.ly")

    assert any(
        finding.code == "URL_SHORTENER"
        for finding in findings
    )


def test_does_not_flag_normal_domain_as_shortener():
    findings = detect_url_shortener("example.com")

    assert findings == []


def test_detects_heavily_encoded_url():
    findings = detect_url_obfuscation(
        "https://example.com/%41%42%43%44%45%46"
    )

    assert any(
        finding.code == "HEAVILY_ENCODED_URL"
        for finding in findings
    )


def test_combines_url_pattern_findings():
    findings = analyze_url_patterns(
        "https://paypal-security.com/login",
        "paypal-security.com",
    )

    codes = [finding.code for finding in findings]

    assert "BRAND_NAME_IN_UNRELATED_DOMAIN" in codes

@pytest.mark.parametrize(
    ("hostname", "code"),
    [
        ("paypal.xyz", "BRAND_NAME_IN_UNRELATED_DOMAIN"),
        ("paypal.com.account-check.com", "BRAND_NAME_IN_SUBDOMAIN"),
        ("secure-paypal.example-host.net", "BRAND_NAME_IN_SUBDOMAIN"),
    ],
)
def test_detects_brand_outside_official_domain(hostname, code):
    assert [f.code for f in detect_brand_impersonation(hostname)] == [code]


@pytest.mark.parametrize(
    "hostname",
    ["www.google.co.uk", "amazon.in", "apple.google.com", "example.com"],
)
def test_does_not_flag_official_or_unrelated_domains(hostname):
    assert detect_brand_impersonation(hostname) == []
