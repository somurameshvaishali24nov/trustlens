"""Run the existing URL Scanner pipeline on a link found in other content."""
from urllib.parse import urlsplit

from app.schemas.investigation import LinkAnalysis
from app.schemas.risk import RiskFinding
from app.services.analysis.extraction import redact_url
from app.services.risk_engine.url_risk import (
    apply_threat_intelligence,
    assess_url_risk,
    risk_level_for,
)
from app.services.scanner.url_scanner import scan_url
from app.services.scanner.url_validator import URLValidationError
from app.services.threat_intelligence.urlhaus import check_urlhaus


MAX_URL_LENGTH = 2048


def _rejected(url: str, finding: RiskFinding, note: str) -> LinkAnalysis:
    return LinkAnalysis(
        url=redact_url(url),
        status="rejected",
        note=note,
        risk_score=finding.points,
        risk_level=risk_level_for(finding.points),
        findings=[finding],
    )


def analyze_link(url: str) -> LinkAnalysis:
    try:
        if len(url) > MAX_URL_LENGTH:
            raise URLValidationError("URL is too long.")

        scan_result = scan_url(url)

    except ValueError as exc:
        try:
            has_credentials = "@" in urlsplit(url).netloc
        except ValueError:
            has_credentials = False

        if has_credentials:
            finding = RiskFinding(
                code="LINK_CREDENTIALS_IN_URL",
                title="Link disguises its destination",
                description=(
                    "The link has text before an '@' sign, which can make "
                    "it appear to lead somewhere it does not."
                ),
                severity="high",
                points=30,
            )
        else:
            finding = RiskFinding(
                code="LINK_NOT_ANALYZABLE",
                title="Link could not be analyzed",
                description=(
                    "A link is malformed or points to a local or "
                    "non-public address."
                ),
                severity="low",
                points=10,
            )

        return _rejected(url, finding, str(exc))

    intelligence = check_urlhaus(scan_result.normalized_url)
    assessment = apply_threat_intelligence(
        assess_url_risk(scan_result), intelligence
    )

    return LinkAnalysis(
        url=redact_url(scan_result.normalized_url),
        hostname=scan_result.hostname,
        status="analyzed",
        risk_score=assessment.score,
        risk_level=assessment.level,
        findings=assessment.findings,
        threat_intelligence=intelligence,
    )
