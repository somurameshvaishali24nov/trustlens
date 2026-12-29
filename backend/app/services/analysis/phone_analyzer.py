"""Check one phone number offline, plus optional reputation."""
from dataclasses import dataclass

import phonenumbers
from phonenumbers import PhoneNumberType, carrier, geocoder

from app.schemas.investigation import PhoneAnalysis, PhoneCheck
from app.schemas.risk import RiskAssessment, RiskFinding
from app.schemas.threat_intelligence import ThreatIntelResult
from app.services.analysis.combine import assess
from app.services.analysis.extraction import extract, mask_phone_number
from app.services.analysis.links import organization_findings
from app.services.analysis.organizations import (
    PHONE_PROVIDERS,
    find_claimed_organizations,
)
from app.services.analysis.signals import (
    PLAN_OFFER,
    detect_family_emergency,
    detect_intent,
)
from app.services.threat_intelligence.phone_provider import lookup_reputation


MAX_PHONE_NUMBERS = 5

NUMBER_TYPES = {
    PhoneNumberType.MOBILE: "Mobile",
    PhoneNumberType.FIXED_LINE: "Landline",
    PhoneNumberType.FIXED_LINE_OR_MOBILE: "Landline or mobile",
    PhoneNumberType.VOIP: "VoIP",
    PhoneNumberType.TOLL_FREE: "Toll-free",
    PhoneNumberType.PREMIUM_RATE: "Premium rate",
    PhoneNumberType.SHARED_COST: "Shared cost",
    PhoneNumberType.PERSONAL_NUMBER: "Personal number",
    PhoneNumberType.PAGER: "Pager",
    PhoneNumberType.UAN: "Company access number",
    PhoneNumberType.VOICEMAIL: "Voicemail",
}

SPOOFING_WARNING = (
    "Caller ID can be faked. A valid number, or one belonging to a real "
    "organization, does not show who actually called or texted."
)


class PhoneNumberError(ValueError):
    """Raised when the input cannot be read as a phone number."""


@dataclass(frozen=True)
class PhoneReport:
    analysis: PhoneAnalysis
    assessment: RiskAssessment
    intelligence: ThreatIntelResult | None
    # False when there is no evidence either way: the scan stays unrated.
    rated: bool


def _finding(code, title, description, severity, points) -> RiskFinding:
    return RiskFinding(
        code=code,
        title=title,
        description=description,
        severity=severity,
        points=points,
    )


def parse_number(value: str, region: str) -> phonenumbers.PhoneNumber:
    region = region.upper()

    if region not in phonenumbers.SUPPORTED_REGIONS:
        raise PhoneNumberError("Unknown country code.")

    if any(char not in "0123456789+-(). " for char in value):
        raise PhoneNumberError("Enter digits, spaces and + ( ) - . only.")

    if not 7 <= sum(char.isdigit() for char in value) <= 17:
        raise PhoneNumberError("A phone number needs 7 to 17 digits.")

    try:
        return phonenumbers.parse(value, region)
    except phonenumbers.NumberParseException as exc:
        raise PhoneNumberError("This is not a readable phone number.") from exc


def check_number(number: phonenumbers.PhoneNumber) -> PhoneCheck:
    e164 = phonenumbers.format_number(
        number, phonenumbers.PhoneNumberFormat.E164
    )
    valid = phonenumbers.is_valid_number(number)
    number_type = phonenumbers.number_type(number)
    reputation = lookup_reputation(e164)
    findings = []

    if not valid:
        findings.append(_finding(
            "INVALID_PHONE_NUMBER", "Not a valid phone number",
            "The number does not fit the numbering plan of its country.",
            "medium", 25))
    elif number_type == PhoneNumberType.PREMIUM_RATE:
        findings.append(_finding(
            "PREMIUM_RATE_NUMBER", "Premium-rate number",
            "Calling or texting this number can carry high charges.",
            "medium", 30))
    elif number_type == PhoneNumberType.VOIP:
        findings.append(_finding(
            "VOIP_NUMBER", "Internet (VoIP) number",
            "VoIP numbers are easy to obtain and discard.", "low", 10))

    if reputation.status == "listed":
        findings.append(_finding(
            "REPORTED_PHONE_NUMBER", "Number reported for spam or fraud",
            f"{reputation.provider} has reports about this number.",
            "high", 50))

    return PhoneCheck(
        number=mask_phone_number(e164),
        valid=valid,
        region=phonenumbers.region_code_for_number(number),
        location=geocoder.description_for_number(number, "en") or None,
        number_type=NUMBER_TYPES.get(number_type, "Unknown"),
        carrier=carrier.name_for_number(number, "en") or None,
        reputation=reputation,
        findings=findings,
    )


def check_extracted_numbers(
    numbers: list[str],
    has_intent: bool,
) -> list[PhoneCheck]:
    """Check numbers found in a message or email."""

    checks = [
        check_number(phonenumbers.parse(number))
        for number in numbers[:MAX_PHONE_NUMBERS]
    ]

    if has_intent:
        return checks

    # Order and tracking numbers can look like phone numbers. An invalid one
    # is only evidence when the text also asks for something.
    return [
        check.model_copy(update={"findings": [
            finding for finding in check.findings
            if finding.code != "INVALID_PHONE_NUMBER"
        ]})
        for check in checks
    ]


def analyze_phone(
    value: str,
    region: str = "CA",
    claimed_organization: str | None = None,
    call_description: str | None = None,
) -> PhoneReport:
    check = check_number(parse_number(value, region))

    # The number is itself a way to respond.
    text = (
        f"{extract(call_description).text} PHONETOKEN"
        if call_description else ""
    )
    intent = detect_intent(text) if text else []
    claim_text = f"{claimed_organization or ''}\n{text}"

    # A caller is not a known relative, so a money request alone is enough.
    if text and not any(f.code == "FAMILY_EMERGENCY_REQUEST" for f in intent):
        intent += detect_family_emergency(claim_text, require_pressure=False)
    organizations = [
        organization.name
        for organization in find_claimed_organizations(claim_text, [])
    ]

    # Only for calls: a provider's own promotional messages are too common.
    if PHONE_PROVIDERS.intersection(organizations) and PLAN_OFFER.search(text):
        intent.append(_finding(
            "UNSOLICITED_PLAN_OFFER", "Unexpected phone plan offer",
            "A caller presented as a phone provider offers a cheaper plan. "
            "Genuine offers and scams sound alike.", "medium", 20))

    _, claims = organization_findings(claim_text, [], intent, "caller")

    assessment = assess(
        [*check.findings, *intent, *claims], subject="phone number"
    )
    rated = bool(assessment.findings) or check.reputation.status != "unavailable"

    if not assessment.findings:
        assessment = assessment.model_copy(update={"summary": (
            "Not enough information to judge this number. "
            f"{check.reputation.message} A claim about who is calling is "
            "not evidence by itself. If they asked for money, codes or "
            "personal details, describe that."
            if not rated else
            "No reports or risk indicators were found. This does not show "
            "that the caller is genuine."
        )})

    intelligence = None

    if check.reputation.status == "listed":
        intelligence = ThreatIntelResult(
            provider=check.reputation.provider,
            status="listed",
            message=check.reputation.message,
        )

    return PhoneReport(
        analysis=PhoneAnalysis(
            check=check,
            claimed_organizations=organizations,
            spoofing_warning=SPOOFING_WARNING,
        ),
        assessment=assessment,
        intelligence=intelligence,
        rated=rated,
    )
