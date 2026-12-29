"""
Organisations that scam messages commonly claim to be.

Kept separate from url_patterns.TRUSTED_BRANDS, which matches substrings in
hostnames: short names such as "td" or "cra" would flag unrelated domains.
The list is not exhaustive.
"""
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Organization:
    name: str
    pattern: re.Pattern[str]
    domains: tuple[str, ...]
    # Exact hostname words that claim this organisation.
    host_words: tuple[str, ...] = ()


def _org(name, pattern, domains, host_words=(), flags=re.IGNORECASE):
    return Organization(
        name, re.compile(rf"\b(?:{pattern})\b", flags), domains, host_words
    )


ORGANIZATIONS = (
    _org("Canada Revenue Agency", r"CRA|Canada Revenue(?: Agency)?",
         ("canada.ca", "cra-arc.gc.ca", "gc.ca"), ("cra",), 0),
    _org("Service Canada", r"service canada", ("canada.ca", "gc.ca")),
    _org("Canada Post", r"canada ?post",
         ("canadapost.ca", "canadapost-postescanada.ca"), ("canadapost",)),
    _org("IRS", r"IRS|Internal Revenue Service", ("irs.gov",), ("irs",), 0),
    _org("USPS", r"USPS", ("usps.com",), ("usps",)),
    _org("UPS", r"UPS", ("ups.com",), (), 0),
    _org("FedEx", r"fedex", ("fedex.com",), ("fedex",)),
    _org("DHL", r"DHL", ("dhl.com",), ("dhl",)),
    _org("RBC", r"RBC|Royal Bank", ("rbc.com", "rbcroyalbank.com"), ("rbc",)),
    _org("TD Bank", r"TD(?: Bank| Canada Trust)?",
         ("td.com", "tdcanadatrust.com"), ("td",), 0),
    _org("Scotiabank", r"scotia ?bank", ("scotiabank.com",), ("scotiabank",)),
    _org("BMO", r"BMO|Bank of Montreal", ("bmo.com",), ("bmo",)),
    _org("CIBC", r"CIBC", ("cibc.com",), ("cibc",)),
    _org("Interac", r"interac", ("interac.ca",), ("interac",)),
    _org("PayPal", r"paypal", ("paypal.com", "paypal.me"), ("paypal",)),
    _org("Amazon", r"amazon",
         ("amazon.com", "amazon.ca", "amazon.co.uk", "amazon.in"), ("amazon",)),
    _org("Netflix", r"netflix", ("netflix.com",), ("netflix",)),
    _org("Apple", r"Apple(?: ID)?", ("apple.com", "icloud.com"), ("apple",), 0),
    _org("Microsoft", r"microsoft",
         ("microsoft.com", "live.com"), ("microsoft",)),
    _org("Hydro One", r"hydro one", ("hydroone.com",), ("hydroone",)),
    _org("BC Hydro", r"BC Hydro", ("bchydro.com",), ("bchydro",)),
    _org("Rogers", r"Rogers", ("rogers.com",)),
    _org("Fido", r"Fido", ("fido.ca",)),
    _org("Bell", r"Bell (?:Canada|Mobility)|(?-i:Bell)", ("bell.ca",)),
    _org("Koodo", r"Koodo", ("koodomobile.com",), ("koodo",)),
    _org("Virgin Plus", r"Virgin (?:Plus|Mobile)", ("virginplus.ca",)),
    _org("Freedom Mobile", r"Freedom Mobile", ("freedommobile.ca",)),
    _org("Telus", r"telus", ("telus.com",), ("telus",)),
)

PHONE_PROVIDERS = {
    "Rogers", "Fido", "Bell", "Koodo", "Telus", "Virgin Plus", "Freedom Mobile",
}

GENERIC_AUTHORITY = re.compile(
    r"\b(?:your bank(?: account)?|the bank|government|police|customs|"
    r"tax (?:office|department|agency)|hydro|utility company)\b",
    re.IGNORECASE,
)


def is_official_host(hostname: str, organization: Organization) -> bool:
    return any(
        hostname == domain or hostname.endswith(f".{domain}")
        for domain in organization.domains
    )


def find_claimed_organizations(
    text: str,
    hostnames: list[str],
) -> list[Organization]:
    """Organisations named in the text or spelled out in a link's hostname."""

    words = {
        word
        for hostname in hostnames
        for word in re.split(r"[.-]", hostname)
    }

    return [
        organization
        for organization in ORGANIZATIONS
        if organization.pattern.search(text)
        or words.intersection(organization.host_words)
    ]
