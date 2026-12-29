"""Deterministic checks on the sender, authentication headers and attachments."""
import re

import dns.exception
import dns.resolver

from app.schemas.investigation import AttachmentInfo, Authentication, SenderAnalysis
from app.schemas.risk import RiskFinding
from app.services.analysis.email_parser import Attachment, ParsedEmail
from app.services.analysis.organizations import (
    find_claimed_organizations,
    is_official_host,
)
from app.services.scanner.domain_analyzer import analyze_domain
from app.services.scanner.url_patterns import (
    detect_brand_impersonation,
    get_registered_domain,
)
from app.services.threat_intelligence.urlhaus import check_urlhaus_host


FREE_MAIL_DOMAINS = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com",
    "yahoo.com", "yahoo.ca", "aol.com", "icloud.com", "proton.me",
    "protonmail.com", "gmx.com", "mail.com", "yandex.com",
}

EXECUTABLE = {
    "exe", "scr", "com", "pif", "js", "jse", "vbs", "vbe", "wsf", "bat",
    "cmd", "ps1", "msi", "jar", "hta", "lnk", "iso", "img", "apk", "dmg",
}
MACRO = {"docm", "xlsm", "pptm", "dotm", "xlam"}
ARCHIVE = {"zip", "rar", "7z", "gz", "tar", "cab"}
WEB_PAGE = {"html", "htm", "shtml", "xhtml", "svg"}
DECOY = {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "jpeg", "png", "txt"}


def _finding(code, title, description, severity, points) -> RiskFinding:
    return RiskFinding(
        code=code,
        title=title,
        description=description,
        severity=severity,
        points=points,
    )


def check_attachments(
    attachments: list[Attachment],
) -> tuple[list[AttachmentInfo], list[RiskFinding]]:
    infos: list[AttachmentInfo] = []
    findings: list[RiskFinding] = []

    for attachment in attachments:
        name = attachment.filename.strip().rstrip(". ").lower()
        parts = name.split(".")
        extension = parts[-1][:12] if len(parts) > 1 else ""

        # Filenames can contain personal details, so they are not stored.
        infos.append(AttachmentInfo(
            extension=extension,
            content_type=attachment.content_type[:100],
            size=attachment.size,
        ))

        if "\u202e" in name or (
            len(parts) > 2
            and parts[-2].strip() in DECOY
            and extension in EXECUTABLE | WEB_PAGE
        ):
            findings.append(_finding(
                "DECEPTIVE_ATTACHMENT_NAME", "Attachment name hides its type",
                "An attachment name is built to look like a different kind "
                "of file.", "high", 30))

        if extension in EXECUTABLE:
            findings.append(_finding(
                "EXECUTABLE_ATTACHMENT", "Attachment can run code",
                "An attachment is a program, script or disk image.",
                "high", 40))
        elif extension in MACRO:
            findings.append(_finding(
                "MACRO_ATTACHMENT", "Document with macros",
                "An attached document type can run macros.", "high", 30))
        elif extension in WEB_PAGE:
            findings.append(_finding(
                "WEB_PAGE_ATTACHMENT", "Web page attachment",
                "An attached web page can imitate a sign-in form.",
                "medium", 25))
        elif extension in ARCHIVE:
            findings.append(_finding(
                "ARCHIVE_ATTACHMENT", "Compressed attachment",
                "An archive hides its contents until it is opened.",
                "low", 10))

    return infos, findings


def check_authentication(
    header: str,
) -> tuple[Authentication, list[RiskFinding]]:
    """Read results reported by the receiving server. They are not verified."""

    results = {}

    for mechanism in ("spf", "dkim", "dmarc"):
        match = re.search(rf"\b{mechanism}\s*=\s*([a-z]+)", header, re.IGNORECASE)
        results[mechanism] = match.group(1).lower() if match else None

    findings = []
    failed = [name.upper() for name, value in results.items() if value == "fail"]

    if failed:
        points = 30 if "DMARC" in failed else 20
        findings.append(_finding(
            "EMAIL_AUTHENTICATION_FAILED", "Sender authentication failed",
            f"The email headers report a failed {', '.join(failed)} check.",
            "high", points))
    elif results["spf"] == "softfail":
        findings.append(_finding(
            "EMAIL_AUTHENTICATION_WEAK", "Sender not clearly authorized",
            "The email headers report an SPF softfail.", "low", 10))

    return (
        Authentication(available=any(results.values()), **results),
        findings,
    )


def _published_record(name: str, prefix: str) -> str:
    """'present', 'absent' or 'unavailable' for a TXT policy record."""

    try:
        answers = dns.resolver.resolve(name, "TXT", lifetime=3.0)
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return "absent"
    except (dns.exception.DNSException, OSError):
        return "unavailable"

    records = (b"".join(answer.strings).lower() for answer in answers)
    found = any(record.startswith(prefix.encode()) for record in records)

    return "present" if found else "absent"


def _domain_findings(domain: str) -> list[RiskFinding]:
    findings = []

    if detect_brand_impersonation(domain):
        findings.append(_finding(
            "SENDER_LOOKALIKE_DOMAIN", "Sender domain imitates a brand",
            "The sender's domain contains or resembles a brand name it does "
            "not belong to.", "high", 25))

    if any(label.startswith("xn--") for label in domain.split(".")):
        findings.append(_finding(
            "SENDER_PUNYCODE_DOMAIN", "Internationalized sender domain",
            "The sender's domain uses punycode, which can imitate other "
            "names.", "medium", 15))

    records = analyze_domain(domain)

    if not any(records["records"].get(kind) for kind in ("MX", "A", "AAAA")):
        errors = records["errors"]

        # A failed lookup is not evidence about the domain.
        if not errors or "Domain does not exist." in errors.values():
            findings.append(_finding(
                "SENDER_DOMAIN_NO_RECORDS", "Sender domain cannot be found",
                "DNS returned no mail or address records for the sender's "
                "domain.", "medium", 20))

    return findings


def check_sender(
    email: ParsedEmail,
) -> tuple[SenderAnalysis, list[RiskFinding]]:
    findings: list[RiskFinding] = []
    address = email.sender_address

    if email.sender_malformed:
        findings.append(_finding(
            "MALFORMED_SENDER", "Sender address is malformed",
            "The From line does not contain one readable address.",
            "medium", 20))

    if not address:
        return SenderAnalysis(), findings

    domain = address.rsplit("@", 1)[1].rstrip(".")

    try:
        domain = domain.encode("idna").decode("ascii")
    except UnicodeError:
        pass

    claimed = find_claimed_organizations(email.sender_name, [])
    official = any(
        is_official_host(domain, organization)
        for organization in find_claimed_organizations(email.sender_name, [domain])
    )

    if claimed and not official:
        names = ", ".join(organization.name for organization in claimed)
        findings.append(_finding(
            "SENDER_NAME_ADDRESS_MISMATCH",
            "Display name does not match the sender address",
            f"The display name refers to {names}, but the address is not on a "
            "configured official domain.", "high", 30))

    shown = re.search(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)", email.sender_name)

    if shown and shown.group(1).lower() != domain:
        findings.append(_finding(
            "SENDER_NAME_SHOWS_OTHER_ADDRESS",
            "Display name shows a different address",
            "The display name contains an email address other than the real "
            "one.", "high", 30))

    reply_to = email.reply_to_address.rsplit("@", 1)[-1]

    if reply_to and get_registered_domain(reply_to) != get_registered_domain(domain):
        findings.append(_finding(
            "REPLY_TO_MISMATCH", "Replies go to a different domain",
            "The Reply-To address is on another domain than the sender.",
            "medium", 15))

    free_mail = domain in FREE_MAIL_DOMAINS
    spf = dmarc = reputation = "not_checked"

    if not free_mail:
        findings.extend(_domain_findings(domain))
        spf = _published_record(domain, "v=spf1")
        dmarc = _published_record(
            f"_dmarc.{get_registered_domain(domain) or domain}", "v=dmarc1"
        )

        # Information only, never scored: URLhaus lists large legitimate
        # domains that host user content.
        reputation = check_urlhaus_host(domain).status

    return SenderAnalysis(
        domain=domain,
        free_mail=free_mail,
        published_spf=spf,
        published_dmarc=dmarc,
        domain_reputation=reputation,
    ), findings
