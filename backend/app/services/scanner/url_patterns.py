import re
from difflib import SequenceMatcher
from urllib.parse import unquote, urlsplit

import tldextract

from app.schemas.risk import RiskFinding


# A small initial reference list. Expand this with a maintained
# threat-intelligence source in a later milestone.
# Official domains include common regional ones; the list is not exhaustive.
TRUSTED_BRANDS = {
    "paypal": ["paypal.com", "paypal.me"],
    "google": [
        "google.com", "google.org", "google.co.uk", "google.co.in",
        "google.ca", "google.de", "google.fr", "google.co.jp",
        "google.com.au", "google.com.br",
    ],
    "microsoft": ["microsoft.com"],
    "apple": ["apple.com"],
    "amazon": [
        "amazon.com", "amazon.co.uk", "amazon.in", "amazon.ca",
        "amazon.de", "amazon.fr", "amazon.co.jp", "amazon.com.au",
        "amazon.com.br",
    ],
    "facebook": ["facebook.com"],
    "instagram": ["instagram.com"],
    "netflix": ["netflix.com"],
}

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "buff.ly",
    "ow.ly",
    "shorturl.at",
}

extract_domain = tldextract.TLDExtract(suffix_list_urls=())


def get_registered_domain(hostname: str) -> str | None:
    extracted = extract_domain(hostname)

    if not extracted.domain or not extracted.suffix:
        return None

    return f"{extracted.domain}.{extracted.suffix}".lower()


def detect_brand_impersonation(hostname: str) -> list[RiskFinding]:
    registered_domain = get_registered_domain(hostname)

    if not registered_domain:
        return []

    extracted = extract_domain(hostname)
    domain_label = extracted.domain.lower()

    if any(
        registered_domain in official_domains
        for official_domains in TRUSTED_BRANDS.values()
    ):
        return []

    subdomain_words = set(re.split(r"[.-]", extracted.subdomain.lower()))
    findings = []

    for brand in TRUSTED_BRANDS:
        # Detect a brand name embedded in an unrelated registered domain.
        if brand in domain_label:
            findings.append(
                RiskFinding(
                    code="BRAND_NAME_IN_UNRELATED_DOMAIN",
                    title="Brand name in an unrelated domain",
                    description=(
                        f"The registered domain contains the name '{brand}', "
                        "but does not match the configured official domain. "
                        "This may indicate brand impersonation."
                    ),
                    severity="medium",
                    points=20,
                )
            )
            continue

        # Detect simple spelling similarities, such as paypa1 vs paypal.
        similarity = SequenceMatcher(
            None,
            domain_label,
            brand,
        ).ratio()

        if similarity >= 0.80:
            findings.append(
                RiskFinding(
                    code="POSSIBLE_LOOKALIKE_DOMAIN",
                    title="Possible lookalike brand domain",
                    description=(
                        f"The registered domain label '{domain_label}' "
                        f"closely resembles the brand name '{brand}'."
                    ),
                    severity="high",
                    points=25,
                )
            )
            continue

        # Detect a brand name placed in front of an unrelated domain,
        # such as paypal.com.example.net.
        if brand in subdomain_words:
            findings.append(
                RiskFinding(
                    code="BRAND_NAME_IN_SUBDOMAIN",
                    title="Brand name in a subdomain",
                    description=(
                        f"The subdomain contains the name '{brand}', but the "
                        f"registered domain is '{registered_domain}'. "
                        "This may indicate brand impersonation."
                    ),
                    severity="medium",
                    points=20,
                )
            )

    return findings


def detect_url_shortener(hostname: str) -> list[RiskFinding]:
    registered_domain = get_registered_domain(hostname)

    if registered_domain not in URL_SHORTENERS:
        return []

    return [
        RiskFinding(
            code="URL_SHORTENER",
            title="URL shortener detected",
            description=(
                "The URL uses a known shortening service. "
                "The final destination is not visible in the submitted URL."
            ),
            severity="low",
            points=10,
        )
    ]


def detect_url_obfuscation(url: str) -> list[RiskFinding]:
    findings = []

    parsed = urlsplit(url)
    raw_url = parsed.path + "?" + parsed.query

    encoded_sequences = re.findall(
        r"%[0-9a-fA-F]{2}",
        raw_url,
    )

    decoded_url = unquote(raw_url)

    if len(encoded_sequences) >= 5:
        findings.append(
            RiskFinding(
                code="HEAVILY_ENCODED_URL",
                title="Heavily encoded URL",
                description=(
                    "The URL contains multiple percent-encoded characters. "
                    "Encoding can be legitimate, but may also obscure "
                    "the destination or behavior of a URL."
                ),
                severity="low",
                points=10,
            )
        )

    if decoded_url != raw_url and (
        "@" in decoded_url or "\\" in decoded_url
    ):
        findings.append(
            RiskFinding(
                code="ENCODED_SPECIAL_CHARACTERS",
                title="Encoded special characters",
                description=(
                    "The URL contains encoded characters that decode to "
                    "special URL delimiters."
                ),
                severity="medium",
                points=15,
            )
        )

    return findings


def analyze_url_patterns(url: str, hostname: str) -> list[RiskFinding]:
    findings = []

    findings.extend(detect_brand_impersonation(hostname))
    findings.extend(detect_url_shortener(hostname))
    findings.extend(detect_url_obfuscation(url))

    return findings