"""Analyze an SMS or chat message. The raw text is never stored or sent to the LLM."""
from dataclasses import dataclass

from app.schemas.investigation import LinkAnalysis, MessageAnalysis
from app.schemas.risk import RiskAssessment, RiskFinding
from app.schemas.threat_intelligence import ThreatIntelResult
from app.services.analysis.combine import assess
from app.services.analysis.extraction import extract, mask_phone_number
from app.services.analysis.links import (
    analyze_links,
    organization_findings,
    overall_intelligence,
)
from app.services.analysis.phone_analyzer import check_extracted_numbers
from app.services.analysis.signals import detect_intent


@dataclass(frozen=True)
class MessageReport:
    analysis: MessageAnalysis
    assessment: RiskAssessment
    # Overall link reputation; None when the message has no links.
    intelligence: ThreatIntelResult | None


def analyze_message(message: str) -> MessageReport:
    extraction = extract(message)
    links, links_not_checked = analyze_links(extraction.urls)

    intent = detect_intent(extraction.text)
    organizations, claims = organization_findings(
        extraction.text, links, intent, "message"
    )

    phones = check_extracted_numbers(extraction.phone_numbers, bool(intent))

    assessment = assess(
        findings=[
            *intent,
            *claims,
            *(finding for link in links for finding in link.findings),
            *(finding for phone in phones for finding in phone.findings),
        ],
        subject="message",
        linked_scores=[link.risk_score or 0 for link in links],
    )

    return MessageReport(
        analysis=MessageAnalysis(
            character_count=len(message),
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
