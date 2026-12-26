from urllib.parse import urlsplit

from app.schemas.url_scan import DomainAnalysis, URLScanResult
from app.services.scanner.domain_analyzer import analyze_domain
from app.services.scanner.url_normalizer import normalize_url
from app.services.scanner.url_validator import validate_url


def scan_url(url: str) -> URLScanResult:
    """
    Orchestrate URL validation, normalization, and domain analysis.

    This service does not visit the target website.
    It only performs DNS lookups through the domain analyzer.
    """

    # 1. Validate the submitted URL.
    validate_url(url)

    # 2. Normalize the URL.
    normalized_url = normalize_url(url)

    # 3. Extract the normalized hostname.
    hostname = urlsplit(normalized_url).hostname

    if not hostname:
        raise ValueError("Unable to extract hostname from URL.")

    # 4. Collect DNS intelligence.
    domain_data = analyze_domain(hostname)

    # 5. Build the structured result.
    domain_analysis = DomainAnalysis(**domain_data)

    return URLScanResult(
        original_url=url,
        normalized_url=normalized_url,
        hostname=hostname,
        domain_analysis=domain_analysis,
    )