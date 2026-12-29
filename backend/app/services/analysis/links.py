"""Link handling shared by the message and email analyzers."""
from app.schemas.investigation import LinkAnalysis
from app.schemas.risk import RiskFinding
from app.schemas.threat_intelligence import ThreatIntelResult
from app.services.analysis.organizations import (
    GENERIC_AUTHORITY,
    find_claimed_organizations,
    is_official_host,
)
from app.services.analysis.url_analysis import analyze_link


MAX_LINKS = 5


def analyze_links(urls: list[str]) -> tuple[list[LinkAnalysis], int]:
    """Analyze the first few links and report how many were left unchecked."""

    links = [analyze_link(url) for url in urls[:MAX_LINKS]]
    return links, max(0, len(urls) - MAX_LINKS)


def organization_findings(
    text: str,
    links: list[LinkAnalysis],
    intent: list[RiskFinding],
    subject: str,
) -> tuple[list[str], list[RiskFinding]]:
    hostnames = [link.hostname for link in links if link.hostname]
    claimed = find_claimed_organizations(text, hostnames)
    names = [organization.name for organization in claimed]

    # Urgency alone is common in ordinary promotions.
    if not any(finding.code != "URGENT_LANGUAGE" for finding in intent):
        return names, []

    mismatched = [
        organization.name
        for organization in claimed
        if any(not is_official_host(host, organization) for host in hostnames)
        and not any(is_official_host(host, organization) for host in hostnames)
    ]

    if mismatched:
        return names, [RiskFinding(
            code="ORGANIZATION_LINK_MISMATCH",
            title="Link does not belong to the named organization",
            description=(
                f"The {subject} refers to {', '.join(mismatched)}, but no link "
                "leads to a configured official domain for it."
            ),
            severity="high",
            points=30,
        )]

    all_official = hostnames and all(
        any(is_official_host(host, organization) for organization in claimed)
        for host in hostnames
    )

    if (claimed or GENERIC_AUTHORITY.search(text)) and not all_official:
        return names, [RiskFinding(
            code="UNVERIFIED_AUTHORITY_CLAIM",
            title="Claims to be from an organization",
            description=(
                f"The {subject} refers to a bank, company or agency while asking "
                "for action. The sender's identity cannot be verified."
            ),
            severity="medium",
            points=15,
        )]

    return names, []


def overall_intelligence(
    links: list[LinkAnalysis],
    links_not_checked: int,
) -> ThreatIntelResult | None:
    if not links:
        return None

    results = [link.threat_intelligence for link in links]
    listed = next(
        (item for item in results if item and item.status == "listed"), None
    )

    if listed:
        return listed

    if links_not_checked or any(
        item is None or item.status == "unavailable" for item in results
    ):
        return ThreatIntelResult(
            provider="URLhaus",
            status="unavailable",
            message="Not every link could be checked against URLhaus.",
        )

    return ThreatIntelResult(
        provider="URLhaus",
        status="not_listed",
        message=(
            "No checked link was found in URLhaus. This does not establish "
            "that the links are safe."
        ),
    )
