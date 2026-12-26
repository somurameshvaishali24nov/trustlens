import ipaddress
import re
from urllib.parse import urlsplit

from app.schemas.risk import RiskAssessment, RiskFinding
from app.schemas.url_scan import URLScanResult
from app.services.scanner.url_patterns import analyze_url_patterns
from app.schemas.threat_intelligence import ThreatIntelResult


SUSPICIOUS_KEYWORDS = {
    "login",
    "signin",
    "verify",
    "verification",
    "account",
    "secure",
    "update",
    "password",
    "wallet",
    "banking",
    "payment",
}

NON_STANDARD_PORTS = {8080, 8443, 8888, 3000, 5000, 8000}


def assess_url_risk(scan: URLScanResult) -> RiskAssessment:
    findings: list[RiskFinding] = []
    score = 0

    parsed = urlsplit(scan.normalized_url)
    hostname = scan.hostname.lower()

    def add_finding(
        code: str,
        title: str,
        description: str,
        severity: str,
        points: int,
    ) -> None:
        nonlocal score

        findings.append(
            RiskFinding(
                code=code,
                title=title,
                description=description,
                severity=severity,
                points=points,
            )
        )
        score += points

    # Rule 1: Unencrypted HTTP.
    if parsed.scheme == "http":
        add_finding(
            code="HTTP_NOT_HTTPS",
            title="Unencrypted HTTP connection",
            description=(
                "The URL uses HTTP instead of HTTPS. "
                "Data exchanged with the website may not be encrypted."
            ),
            severity="medium",
            points=15,
        )

    # Rule 2: IP address used instead of a domain.
    try:
        ipaddress.ip_address(hostname)
        is_ip_host = True
    except ValueError:
        is_ip_host = False

    if is_ip_host:
        add_finding(
            code="IP_ADDRESS_HOST",
            title="URL uses an IP address",
            description=(
                "The URL uses a raw IP address instead of a domain name. "
                "This can occur in legitimate services but deserves inspection."
            ),
            severity="medium",
            points=20,
        )

    # Rule 3: Internationalized domain name / punycode.
    if hostname.startswith("xn--") or ".xn--" in hostname:
        add_finding(
            code="PUNYCODE_DOMAIN",
            title="Internationalized domain name",
            description=(
                "The hostname contains a punycode label. "
                "Internationalized domains can be legitimate, but may also "
                "be used for visually deceptive domain names."
            ),
            severity="medium",
            points=15,
        )

    # Rule 4: Suspicious keywords.
    searchable_text = f"{hostname}{parsed.path}".lower()

    matched_keywords = sorted(
        keyword
        for keyword in SUSPICIOUS_KEYWORDS
        if re.search(
            rf"(?<![a-z0-9]){re.escape(keyword)}(?![a-z0-9])",
            searchable_text,
        )
    )

    if matched_keywords:
        add_finding(
            code="SUSPICIOUS_URL_KEYWORDS",
            title="Potentially sensitive URL keywords",
            description=(
                "The URL contains potentially sensitive keywords: "
                + ", ".join(matched_keywords)
                + ". These words may appear in legitimate websites too."
            ),
            severity="low",
            points=10,
        )

    # Rule 5: Excessive subdomains.
    labels = hostname.split(".")

    if len(labels) >= 5:
        add_finding(
            code="EXCESSIVE_SUBDOMAINS",
            title="Unusually deep hostname",
            description=(
                "The hostname contains multiple subdomain levels. "
                "This can make the actual registered domain harder to recognize."
            ),
            severity="low",
            points=10,
        )

    # Rule 6: Non-standard port.
    if parsed.port in NON_STANDARD_PORTS:
        add_finding(
            code="NON_STANDARD_PORT",
            title="Non-standard web port",
            description=(
                f"The URL uses port {parsed.port}, rather than the "
                "standard HTTP or HTTPS ports."
            ),
            severity="low",
            points=10,
        )

    # Rule 7: No usable A or AAAA records. An IP address needs none.
    dns_records = scan.domain_analysis.records

    if not is_ip_host and not (
        dns_records.get("A") or dns_records.get("AAAA")
    ):
        add_finding(
            code="NO_ADDRESS_RECORDS",
            title="No IP address records found",
            description=(
                "DNS analysis did not return an A or AAAA record. "
                "The domain may be inactive, misconfigured, or temporarily "
                "unresolvable."
            ),
            severity="medium",
            points=15,
        )

    # Advanced phishing and URL pattern analysis.
    pattern_findings = analyze_url_patterns(
        scan.normalized_url,
        hostname,
    )

    findings.extend(pattern_findings)
    score += sum(finding.points for finding in pattern_findings)

    score = min(score, 100)

    if score >= 70:
        level = "critical"
    elif score >= 40:
        level = "high"
    elif score >= 20:
        level = "moderate"
    else:
        level = "low"

    if findings:
        summary = (
            f"Found {len(findings)} risk indicator(s). "
            f"The URL received a score of {score}/100."
        )
    else:
        summary = (
            "No configured risk indicators were detected. "
            "This does not guarantee that the URL is safe."
        )

    return RiskAssessment(
        score=score,
        level=level,
        findings=findings,
        summary=summary,
    )


def apply_threat_intelligence(
    assessment: RiskAssessment,
    intelligence: ThreatIntelResult,
) -> RiskAssessment:
    """
    Enrich an existing deterministic risk assessment
    with external threat-intelligence evidence.
    """

    if intelligence.status != "listed":
        return assessment

    finding = RiskFinding(
        code="URLHAUS_MALICIOUS_URL",
        title="URL listed in malware threat intelligence",
        description=(
            "URLhaus identifies this URL as a malware distribution URL. "
            f"Threat classification: {intelligence.threat or 'unknown'}."
        ),
        severity="critical",
        points=70,
    )

    findings = [*assessment.findings, finding]
    score = min(
        100,
        assessment.score + finding.points,
    )

    if score >= 70:
        level = "critical"
    elif score >= 40:
        level = "high"
    elif score >= 20:
        level = "moderate"
    else:
        level = "low"

    summary = (
        "This URL is listed by URLhaus as a malware distribution URL. "
        "Treat it as dangerous."
    )

    return assessment.model_copy(
        update={
            "score": score,
            "level": level,
            "findings": findings,
            "summary": summary,
        }
    )
