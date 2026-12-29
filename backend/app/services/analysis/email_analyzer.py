"""Analyze an email. Its content is never stored or sent to the LLM."""
from dataclasses import dataclass
from urllib.parse import urlsplit

from app.schemas.investigation import EmailAnalysis
from app.schemas.risk import RiskAssessment, RiskFinding
from app.schemas.threat_intelligence import ThreatIntelResult
from app.services.analysis.combine import assess
from app.services.analysis.email_parser import HtmlLink, ParsedEmail
from app.services.analysis.extraction import extract, mask_phone_number
from app.services.analysis.links import (
    analyze_links,
    organization_findings,
    overall_intelligence,
)
from app.services.analysis.sender_checks import (
    check_attachments,
    check_authentication,
    check_sender,
)
from app.services.analysis.phone_analyzer import check_extracted_numbers
from app.services.analysis.signals import detect_email_intent
from app.services.scanner.url_patterns import get_registered_domain


# Organisations are read from the parts that identify the sender, not from a
# footer or a shop's "pay with" line deep in the body.
CLAIM_BODY_CHARS = 300


@dataclass(frozen=True)
class EmailReport:
    analysis: EmailAnalysis
    assessment: RiskAssessment
    intelligence: ThreatIntelResult | None


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _is_disguised(link: HtmlLink) -> bool:
    """The visible text names one domain and the link goes to another."""

    shown = extract(link.text).urls

    if not shown:
        return False

    shown_domain = get_registered_domain(_host(shown[0]))
    target_domain = get_registered_domain(_host(link.href))

    return bool(shown_domain) and shown_domain != target_domain


def analyze_email(email: ParsedEmail) -> EmailReport:
    extraction = extract(f"{email.subject}\n{email.body}")

    disguised = [link.href for link in email.html_links if _is_disguised(link)]
    # One link per host: newsletters often repeat a host many times.
    by_host: dict[str, str] = {}
    for url in [
        *disguised,
        *(link.href for link in email.html_links),
        *extraction.urls,
    ]:
        by_host.setdefault(_host(url) or url, url)

    # An address shown as link text is not a second destination.
    targets = {_host(link.href) for link in email.html_links}
    for link in email.html_links:
        for url in extract(link.text).urls:
            if _host(url) not in targets:
                by_host.pop(_host(url), None)

    links, links_not_checked = analyze_links(list(by_host.values()))

    sender, sender_findings = check_sender(email)
    authentication, authentication_findings = check_authentication(
        email.authentication_results
    )
    attachments, attachment_findings = check_attachments(email.attachments)

    text = extraction.text
    if email.attachments:
        text += " ATTACHMENTTOKEN"
    intent = detect_email_intent(text)

    claim_text = (
        f"{email.sender_name}\n{email.subject}\n{extraction.text[:CLAIM_BODY_CHARS]}"
    )
    organizations, claims = organization_findings(
        claim_text, links, intent, "email"
    )

    phones = check_extracted_numbers(extraction.phone_numbers, bool(intent))
    link_findings = [finding for link in links for finding in link.findings]

    if disguised:
        link_findings.append(RiskFinding(
            code="LINK_TEXT_MISMATCH",
            title="Link text hides the real destination",
            description=(
                "A link shows one web address but leads to a different domain."
            ),
            severity="high",
            points=30,
        ))

    assessment = assess(
        findings=[
            *sender_findings,
            *authentication_findings,
            *attachment_findings,
            *intent,
            *claims,
            *link_findings,
            *(finding for phone in phones for finding in phone.findings),
        ],
        subject="email",
        linked_scores=[link.risk_score or 0 for link in links],
    )

    return EmailReport(
        analysis=EmailAnalysis(
            sender=sender,
            authentication=authentication,
            attachments=attachments,
            links=links,
            links_not_checked=links_not_checked,
            phone_numbers=[
                mask_phone_number(number) for number in extraction.phone_numbers
            ],
            phone_checks=phones,
            amounts=extraction.amounts,
            claimed_organizations=organizations,
        ),
        assessment=assessment,
        intelligence=overall_intelligence(links, links_not_checked),
    )
