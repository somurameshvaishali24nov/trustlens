"""Merge findings from several sources without counting evidence twice."""
from app.schemas.risk import RiskAssessment, RiskFinding
from app.services.risk_engine.url_risk import risk_level_for


# Codes in one group describe the same evidence: only the strongest counts.
EVIDENCE_GROUPS = {
    "ORGANIZATION_LINK_MISMATCH": "brand",
    "BRAND_NAME_IN_UNRELATED_DOMAIN": "brand",
    "BRAND_NAME_IN_SUBDOMAIN": "brand",
    "POSSIBLE_LOOKALIKE_DOMAIN": "brand",
}


def combine_findings(findings: list[RiskFinding]) -> list[RiskFinding]:
    strongest: dict[str, RiskFinding] = {}

    for finding in findings:
        key = EVIDENCE_GROUPS.get(finding.code, finding.code)
        current = strongest.get(key)

        if current is None or finding.points > current.points:
            strongest[key] = finding

    return sorted(strongest.values(), key=lambda item: -item.points)


def assess(
    findings: list[RiskFinding],
    subject: str,
    linked_scores: list[int] = (),
) -> RiskAssessment:
    """Score merged findings; never below the worst linked item."""

    merged = combine_findings(findings)
    score = min(100, sum(finding.points for finding in merged))
    score = max([score, *linked_scores])

    if merged:
        summary = (
            f"Found {len(merged)} risk indicator(s). "
            f"The {subject} received a score of {score}/100."
        )
    else:
        summary = (
            "No configured scam indicators were detected. "
            f"This does not guarantee that the {subject} is genuine."
        )

    return RiskAssessment(
        score=score,
        level=risk_level_for(score),
        findings=merged,
        summary=summary,
    )
