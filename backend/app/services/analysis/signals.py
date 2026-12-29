"""
Deterministic scam intent rules for message and email text.

Rules combine an action with its target and ignore negated requests, then
score combinations such as pressure plus payment plus a way to respond.
They are English-only and can miss unusual phrasing.
"""
import re

from app.schemas.risk import RiskFinding


# (?!...) keeps a match inside one sentence.
GAP = r"[^.!?\n]{0,50}?"


def _rx(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


CREDENTIAL_REQUEST = _rx(
    r"\b(?:send|share|reply(?: with)?|enter|provide|confirm|verify|give|tell|"
    r"forward|text|whatsapp|read|update)\b" + GAP +
    r"\b(?:otp|one[- ]time (?:pass)?(?:code|word)|(?:verification|security) code|"
    r"pin|password|passcode|[4-8][- ]?digit (?:code|number)|cvv|card (?:number|details)|sin|"
    r"social insurance number|login (?:details|credentials)|"
    r"banking (?:details|information|info)|credit card)\b"
)

PAYMENT_REQUEST = _rx(
    r"\b(?:pay|settle)\b" + GAP +
    r"(?:\b(?:payment|fees?|fine|balance|invoice|amount|money|bill|charges?|dues)\b"
    r"|[$£€]\s?\d)"
    # Sending an invoice or bill is not the same as paying it.
    r"|\b(?:send|transfer|complete|submit|make)\b" + GAP +
    r"(?:\b(?:payment|fees?|money|funds)\b|[$£€]\s?\d)"
    r"|\bpay (?:now|immediately|online|here)\b"
)

UNTRACEABLE_PAYMENT = _rx(
    r"\b(?:buy|send|pay|purchase|get|deposit)\b" + GAP +
    r"\b(?:gift ?cards?|bitcoin|crypto(?:currency)?|wire transfer|"
    r"western union|moneygram)\b"
)

ACCOUNT_ACTION = _rx(
    r"\b(?:verify|confirm|update|unlock|restore|reactivate|secure)\b" + GAP +
    r"\b(?:account|identity|information|info|details|profile|"
    r"payment method|billing)\b"
)

URGENCY = _rx(
    r"\b(?:urgent(?:ly)?|immediately|act now|right away|as soon as possible|"
    r"final (?:notice|warning)|last chance|before midnight|expires? (?:today|soon)|"
    r"by today|within \d+ ?(?:hours?|hrs?|minutes?|days?))\b"
)

THREAT = _rx(
    r"\b(?:account|card|service|sin|licen[cs]e|power|hydro|electricity|"
    r"package|parcel|subscription|membership|access)\b" + GAP +
    r"\b(?:blocked|suspended|locked|frozen|disconnect(?:ed|ion)?|compromised|"
    r"terminated|cancell?ed|restricted|deactivated|expired)\b"
    r"|\b(?:arrest(?:ed)?|warrant|lawsuit|legal action|prosecut\w+)\b"
)

DELIVERY_LURE = _rx(
    r"\b(?:parcel|package|delivery|shipment)\b[\s\S]{0,120}?"
    r"\b(?:fee|customs|duty|redeliver\w*|reschedule|on hold|held|"
    r"could not be delivered|incomplete address)\b"
    r"|\bcustoms (?:fee|payment|charge|duty)\b"
)

REFUND_LURE = _rx(
    r"\b(?:refund|rebate|prize|lottery|winner|you(?:'ve| have)? won|benefit|"
    r"e-?transfer)\b"
    r"[\s\S]{0,100}?\b(?:claim|click|deposit|receive|accept)\b"
    r"|\bclaim your (?:refund|rebate|prize|reward)\b"
)

RENEWAL_LURE = _rx(
    r"\b(?:subscription|membership|antivirus)\b[\s\S]{0,100}?"
    r"\b(?:renew\w*|charged|expired?)\b[\s\S]{0,100}?\b(?:call|cancel)\b"
)

NEW_CONTACT = _rx(
    r"\b(?:my new (?:phone )?number|this is my new|lost my phone|"
    r"(?:my )?phone (?:is )?broke(?:n)?)\b"
)

FAMILY_CLAIM = _rx(
    r"\b(?:family|relative|grand(?:son|daughter|ma|pa|mother|father|child)|"
    r"mum|mom|dad|mother|father|son|daughter|nephew|niece|brother|sister|"
    r"cousin)\b"
)

MONEY_NEED = _rx(
    r"\b(?:needs?|send|lend|transfer|wire|e-?transfer|buy)\b" + GAP +
    r"(?:\b(?:money|funds|cash|gift ?cards?|bitcoin)\b|[$£€]\s?\d)"
    r"|\bbail\b"
)

EMERGENCY = _rx(
    r"\b(?:bail|jail|arrested|accident|hospital|stranded|emergency|right now|"
    r"don't tell|do not tell|keep (?:this|it) (?:a )?secret)\b"
)

IDENTITY_REQUEST = _rx(
    r"\b(?:ask(?:ed|ing|s)? for|provide|send|share|give|confirm|verify|read|"
    r"show|tell|need(?:s|ed)?|want(?:s|ed)?)\b" + GAP +
    r"\b(?:driver'?s?'? ?licen[cs]e|passport|health card|date of birth|"
    r"(?:government|photo) id)\b"
)

FREE_DEVICE = _rx(
    r"\bfree\s+(?:new\s+)?(?:ipad|iphone|phone|tablet|device)\b"
    r"|\b(?:ipad|iphone|phone|tablet)\s+(?:for\s+)?free\b"
    r"|\b(?:get|receive|send)(?:\s+(?:you|me))?\s+(?:a\s+)?(?:free\s+)?new\s+"
    r"(?:ipad|iphone|phone|tablet)\b"
)

DEVICE_RETURN = _rx(
    r"\b(?:return|send back|ship back|hand back|pick ?up)\b" + GAP +
    r"\b(?:ipad|iphone|phone|tablet|device)\b"
)

PLAN_OFFER = _rx(
    r"\b(?:cheaper|discount(?:ed)?|lower (?:rate|price|bill)|half price|"
    r"loyalty (?:offer|reward)|win(?:ning)?[- ]?(?:customers? )?back|"
    r"special offer|better (?:rate|deal|plan))\b"
)

NEGATION = _rx(
    r"\b(?:never|not|don't|dont|won't|without)\s+"
    r"(?:(?:ever|ask|asking|you|to|us|me|your|need)\s+){0,4}$"
)


def requested(pattern: re.Pattern[str], text: str) -> bool:
    """True when the pattern appears at least once without being negated."""

    return any(
        not NEGATION.search(text[max(0, match.start() - 45):match.start()])
        for match in pattern.finditer(text)
    )


def _finding(code, title, description, severity, points) -> RiskFinding:
    return RiskFinding(
        code=code,
        title=title,
        description=description,
        severity=severity,
        points=points,
    )


def detect_family_emergency(
    text: str,
    require_pressure: bool = True,
) -> list[RiskFinding]:
    """
    A claimed relative who needs money. In ordinary messages an emergency or
    urgency is also required, because relatives do ask each other for money.
    """

    if not (FAMILY_CLAIM.search(text) and requested(MONEY_NEED, text)):
        return []

    if require_pressure and not (
        EMERGENCY.search(text) or URGENCY.search(text)
    ):
        return []

    return [_finding(
        "FAMILY_EMERGENCY_REQUEST", "Claimed relative asking for money",
        "Someone presented as family asks for money. Impostors often invent "
        "an emergency to do this.", "high", 30)]


def detect_intent(text: str) -> list[RiskFinding]:
    """
    Detect scam intent in text whose links and numbers were replaced by
    LINKTOKEN and PHONETOKEN.
    """

    findings: list[RiskFinding] = []

    credentials = requested(CREDENTIAL_REQUEST, text)
    payment = requested(PAYMENT_REQUEST, text)
    untraceable = requested(UNTRACEABLE_PAYMENT, text)
    account_action = requested(ACCOUNT_ACTION, text)
    urgency = bool(URGENCY.search(text))
    threat = bool(THREAT.search(text))
    has_contact = "LINKTOKEN" in text or "PHONETOKEN" in text

    if credentials:
        findings.append(_finding(
            "CREDENTIAL_REQUEST", "Asks for a code or sign-in details",
            "The text asks the reader to share a one-time code, password, "
            "card or identity details.", "high", 35))

    if untraceable:
        findings.append(_finding(
            "UNTRACEABLE_PAYMENT", "Asks for a hard-to-reverse payment",
            "The text asks for gift cards, cryptocurrency or a wire "
            "transfer.", "high", 30))

    if payment:
        findings.append(_finding(
            "PAYMENT_REQUEST", "Asks for a payment",
            "The text asks the reader to pay or send money.", "medium", 20))

    if account_action and has_contact and not credentials:
        findings.append(_finding(
            "ACCOUNT_VERIFICATION_REQUEST", "Asks to verify an account",
            "The text asks the reader to verify or restore an account through "
            "a supplied link or number.", "medium", 20))

    if NEW_CONTACT.search(text) and (payment or untraceable):
        findings.append(_finding(
            "NEW_CONTACT_MONEY_REQUEST", "Money request from a new number",
            "The sender says their number or phone changed and asks for "
            "money.", "high", 30))

    findings.extend(detect_family_emergency(text))

    if requested(IDENTITY_REQUEST, text):
        findings.append(_finding(
            "IDENTITY_DOCUMENT_REQUEST", "Asks for identity documents",
            "The text asks for a driver's licence, passport, date of birth or "
            "similar identity details.", "high", 35))

    if FREE_DEVICE.search(text):
        findings.append(_finding(
            "FREE_DEVICE_OFFER", "Offers a new or free device",
            "The text offers a phone or tablet. This is used in phone account "
            "fraud.", "medium", 20))

    if requested(DEVICE_RETURN, text):
        findings.append(_finding(
            "DEVICE_RETURN_REQUEST", "Asks to hand a device back",
            "The text asks for a phone or tablet to be returned or collected.",
            "high", 30))

    if threat:
        findings.append(_finding(
            "ACCOUNT_OR_LEGAL_THREAT", "Threatens loss of service or legal action",
            "The text says an account or service is blocked, or warns of "
            "legal consequences.", "medium", 20))

    if DELIVERY_LURE.search(text) and (has_contact or payment):
        findings.append(_finding(
            "DELIVERY_FEE_LURE", "Delivery problem or customs fee",
            "The text describes a delivery problem or fee and asks for a "
            "response.", "medium", 20))

    if REFUND_LURE.search(text):
        findings.append(_finding(
            "REFUND_OR_PRIZE_LURE", "Offers a refund or prize",
            "The text offers money the reader must act to receive.",
            "medium", 20))

    if RENEWAL_LURE.search(text):
        findings.append(_finding(
            "SUBSCRIPTION_RENEWAL_LURE", "Unexpected renewal or charge",
            "The text reports a renewal or charge and asks the reader to call "
            "or cancel.", "medium", 15))

    if urgency:
        findings.append(_finding(
            "URGENT_LANGUAGE", "Pressures the reader to act quickly",
            "The text uses a deadline or urgent wording.", "low", 10))

    if (
        has_contact
        and (urgency or threat)
        and (payment or credentials or untraceable or account_action)
    ):
        findings.append(_finding(
            "PRESSURE_WITH_REQUEST", "Pressure combined with a request",
            "The text combines pressure with a request for money or details "
            "and supplies a link or number to respond through.", "high", 20))

    return findings


BANK_DETAIL_CHANGE = _rx(
    r"\b(?:new|updated|changed)\b" + GAP +
    r"\b(?:bank(?:ing)? (?:details|account|information)|account number|"
    r"payment details|remittance)\b"
    r"|\bbank(?:ing)? (?:details|account|information)\b" + GAP +
    r"\b(?:has|have) (?:been )?(?:changed|updated)\b"
    r"|\b(?:update|change)\b" + GAP + r"\bdirect deposit\b"
)

INVOICE_LURE = _rx(
    r"\b(?:invoice|payment|balance)\b" + GAP +
    r"\b(?:overdue|past due|outstanding|unpaid)\b"
    r"|\b(?:overdue|unpaid|outstanding) (?:invoice|payment|balance)\b"
)


def detect_email_intent(text: str) -> list[RiskFinding]:
    """Message rules plus payment redirection and invoice pressure."""

    findings = detect_intent(text)
    can_respond = any(
        token in text
        for token in ("LINKTOKEN", "PHONETOKEN", "ATTACHMENTTOKEN")
    )

    if BANK_DETAIL_CHANGE.search(text):
        findings.append(_finding(
            "BANK_DETAIL_CHANGE", "Announces new payment details",
            "The text says bank or payment details are new or have changed.",
            "high", 35))

    if INVOICE_LURE.search(text) and can_respond:
        findings.append(_finding(
            "OVERDUE_INVOICE_LURE", "Overdue invoice with something to open",
            "The text reports an unpaid amount and supplies a link, number or "
            "attachment.", "medium", 20))

    return findings
