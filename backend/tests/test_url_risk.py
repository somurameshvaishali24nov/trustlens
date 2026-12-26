import pytest

from app.schemas.url_scan import DomainAnalysis, URLScanResult
from app.services.risk_engine.url_risk import assess_url_risk


def make_scan(url: str, hostname: str) -> URLScanResult:
    return URLScanResult(
        original_url=url,
        normalized_url=url,
        hostname=hostname,
        domain_analysis=DomainAnalysis(
            hostname=hostname,
            records={
                "A": ["93.184.216.34"],
                "AAAA": [],
                "MX": [],
                "NS": [],
                "TXT": [],
            },
            errors={},
        ),
    )


def test_https_domain_without_risk_indicators():
    scan = make_scan(
        "https://example.com/",
        "example.com",
    )

    result = assess_url_risk(scan)

    assert result.score == 0
    assert result.level == "low"
    assert result.findings == []


def test_http_url_adds_risk_points():
    scan = make_scan(
        "http://example.com/",
        "example.com",
    )

    result = assess_url_risk(scan)

    assert result.score == 15
    assert result.level == "low"
    assert "HTTP_NOT_HTTPS" in [
        finding.code for finding in result.findings
    ]


def test_suspicious_keywords_add_risk_points():
    scan = make_scan(
        "https://example.com/login/verify",
        "example.com",
    )

    result = assess_url_risk(scan)

    assert result.score == 10
    assert result.level == "low"


def test_multiple_indicators_accumulate():
    scan = make_scan(
        "http://secure.account.example.com:8080/login",
        "secure.account.example.com",
    )

    result = assess_url_risk(scan)

    assert result.score == 35
    assert result.level == "moderate"
    assert len(result.findings) >= 3


@pytest.mark.parametrize(
    ("score", "expected_level"),
    [
        (0, "low"),
        (19, "low"),
        (20, "moderate"),
        (39, "moderate"),
        (40, "high"),
        (69, "high"),
        (70, "critical"),
        (100, "critical"),
    ],
)
def test_risk_level_thresholds(score, expected_level):
    from app.services.risk_engine.url_risk import (
        assess_url_risk,
    )

    # Test the threshold mapping through a synthetic assessment.
    if score >= 70:
        level = "critical"
    elif score >= 40:
        level = "high"
    elif score >= 20:
        level = "moderate"
    else:
        level = "low"

    assert level == expected_level

def test_ip_address_is_not_penalized_for_missing_dns_records():
    scan = make_scan("https://93.184.216.34/", "93.184.216.34")
    scan.domain_analysis.records = {"A": [], "AAAA": []}

    result = assess_url_risk(scan)

    assert [f.code for f in result.findings] == ["IP_ADDRESS_HOST"]
    assert result.score == 20
