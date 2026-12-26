
from dataclasses import dataclass

from app.schemas.risk import RiskAssessment


@dataclass(frozen=True)
class FindingExplanation:
    """Verified explanation content for a specific risk finding."""

    key_observations: tuple[str, ...]
    potential_implications: tuple[str, ...]
    recommended_actions: tuple[str, ...]
    limitations: tuple[str, ...]


FINDING_EXPLANATIONS: dict[str, FindingExplanation] = {
    "HTTP_NOT_HTTPS": FindingExplanation(
        key_observations=(
            "The URL uses HTTP instead of HTTPS.",
            "Data exchanged over an HTTP connection may not be encrypted.",
        ),
        potential_implications=(
            "An attacker capable of intercepting network traffic may be able to read sensitive information transmitted over the connection.",
            "Someone capable of interfering with network traffic may be able to modify data transmitted over the connection.",
        ),
        recommended_actions=(
            "Use the HTTPS version of the website, if available.",
            "Avoid submitting sensitive information over an unencrypted HTTP connection.",
        ),
        limitations=(
            "The presence of HTTP alone does not establish that the website has been compromised or that information has been intercepted.",
        ),
    ),

    "IP_ADDRESS_HOST": FindingExplanation(
        key_observations=(
            "The URL uses a raw IP address instead of a domain name.",
        ),
        potential_implications=(
            "Using an IP address instead of a recognizable domain can make it harder to identify the organization operating the destination.",
        ),
        recommended_actions=(
            "Verify the destination through an independently trusted source before interacting with it.",
        ),
        limitations=(
            "Using an IP address is not inherently malicious and can occur in legitimate services.",
        ),
    ),

    "PUNYCODE_DOMAIN": FindingExplanation(
        key_observations=(
            "The hostname contains a punycode label.",
        ),
        potential_implications=(
            "An internationalized domain may use characters that resemble characters from another alphabet, potentially making a deceptive domain harder to recognize.",
        ),
        recommended_actions=(
            "Inspect the actual hostname carefully and verify the domain through a trusted source before entering information.",
        ),
        limitations=(
            "Punycode is a standard representation used by legitimate internationalized domains; its presence alone does not establish deception.",
        ),
    ),

    "SUSPICIOUS_URL_KEYWORDS": FindingExplanation(
        key_observations=(
            "The URL contains words commonly associated with account access, verification, payments, or sensitive information.",
        ),
        potential_implications=(
            "These words can appear in URLs designed to imitate account verification or payment workflows.",
        ),
        recommended_actions=(
            "Verify the destination independently before entering passwords, payment details, or other sensitive information.",
        ),
        limitations=(
            "Sensitive-looking keywords can also appear in legitimate URLs and do not independently establish phishing activity.",
        ),
    ),

    "EXCESSIVE_SUBDOMAINS": FindingExplanation(
        key_observations=(
            "The hostname contains multiple subdomain levels.",
        ),
        potential_implications=(
            "A deeply nested hostname can make the actual registered domain harder to recognize.",
        ),
        recommended_actions=(
            "Identify and verify the registered domain before trusting the destination.",
        ),
        limitations=(
            "Multiple subdomains are also used by legitimate websites and services.",
        ),
    ),

    "NON_STANDARD_PORT": FindingExplanation(
        key_observations=(
            "The URL uses a non-standard web port.",
        ),
        potential_implications=(
            "A service exposed on a non-standard port may require additional verification to establish that it is the intended destination.",
        ),
        recommended_actions=(
            "Confirm that the destination and port are expected for the service before interacting with it.",
        ),
        limitations=(
            "Non-standard ports are used by legitimate applications and do not independently indicate malicious activity.",
        ),
    ),

    "NO_ADDRESS_RECORDS": FindingExplanation(
        key_observations=(
            "DNS analysis did not return an IPv4 A record or IPv6 AAAA record for the hostname.",
        ),
        potential_implications=(
            "The hostname may be inactive, misconfigured, or temporarily unavailable for DNS resolution.",
        ),
        recommended_actions=(
            "Verify the hostname and try again later if the destination is expected to be available.",
        ),
        limitations=(
            "Missing A and AAAA records do not establish that a domain is malicious; other DNS records or temporary resolution issues may be relevant.",
        ),
    ),

    "URLHAUS_MALICIOUS_URL": FindingExplanation(
        key_observations=(
            "URLhaus listed the URL as a malware distribution URL.",
        ),
        potential_implications=(
            "Interacting with a URL identified as a malware distribution destination may expose a device to malicious content.",
        ),
        recommended_actions=(
            "Do not visit the URL or download files from it.",
            "If the URL was accessed, investigate the device for signs of unwanted downloads or execution.",
        ),
        limitations=(
            "The threat classification is based on the URLhaus intelligence result available at scan time.",
        ),
    ),

    "BRAND_NAME_IN_UNRELATED_DOMAIN": FindingExplanation(
        key_observations=(
            "The registered domain contains the name of a configured trusted brand but does not match its configured official domain.",
        ),
        potential_implications=(
            "An unrelated domain containing a familiar brand name may be attempting to create a misleading association with that brand.",
        ),
        recommended_actions=(
            "Visit the brand using its independently verified official website rather than following the submitted URL.",
        ),
        limitations=(
            "A brand name appearing in an unrelated domain does not by itself prove impersonation; legitimate references and third-party services are possible.",
        ),
    ),

    "BRAND_NAME_IN_SUBDOMAIN": FindingExplanation(
        key_observations=(
            "A configured trusted brand's name appears in the subdomain, but the registered domain is not one of its configured official domains.",
        ),
        potential_implications=(
            "A brand name placed at the start of a hostname can make an unrelated domain appear to belong to that brand.",
        ),
        recommended_actions=(
            "Check the registered domain at the end of the hostname and visit the brand through its independently verified official website.",
        ),
        limitations=(
            "Legitimate third-party services can also put a brand name in a subdomain.",
        ),
    ),

    "POSSIBLE_LOOKALIKE_DOMAIN": FindingExplanation(
        key_observations=(
            "The registered domain label closely resembles the name of a configured trusted brand.",
        ),
        potential_implications=(
            "A visually similar domain may be intended to confuse visitors about the identity of the website.",
        ),
        recommended_actions=(
            "Check the domain spelling carefully and access the brand through its independently verified official website.",
        ),
        limitations=(
            "Similarity-based detection is heuristic and does not establish that the domain is controlled by an impersonator.",
        ),
    ),

    "URL_SHORTENER": FindingExplanation(
        key_observations=(
            "The URL uses a recognized URL shortening service.",
            "The submitted URL does not reveal its final destination.",
        ),
        potential_implications=(
            "A shortened URL can conceal a destination that cannot be evaluated from the submitted address alone.",
        ),
        recommended_actions=(
            "Verify the destination through a trusted source before opening the shortened URL.",
        ),
        limitations=(
            "URL shortening services are widely used for legitimate purposes; their presence alone does not indicate malicious activity.",
        ),
    ),

    "HEAVILY_ENCODED_URL": FindingExplanation(
        key_observations=(
            "The URL contains multiple percent-encoded characters.",
        ),
        potential_implications=(
            "Extensive encoding can make parts of a URL harder to read and inspect.",
        ),
        recommended_actions=(
            "Review the decoded URL structure and verify the destination before interacting with it.",
        ),
        limitations=(
            "Percent encoding is a normal URL mechanism and does not independently establish obfuscation for malicious purposes.",
        ),
    ),

    "ENCODED_SPECIAL_CHARACTERS": FindingExplanation(
        key_observations=(
            "The URL contains percent-encoded characters that decode to special URL delimiters.",
        ),
        potential_implications=(
            "Encoded delimiters can make URL interpretation more difficult and may warrant closer inspection.",
        ),
        recommended_actions=(
            "Inspect the decoded URL and confirm that its destination and structure are expected.",
        ),
        limitations=(
            "Encoded special characters can occur in legitimate URLs and do not independently establish malicious intent.",
        ),
    ),
}


@dataclass(frozen=True)
class DeterministicExplanation:
    """Finding-specific content assembled without an LLM."""

    key_observations: list[str]
    potential_implications: list[str]
    recommended_actions: list[str]
    limitations: list[str]
    finding_codes: list[str]


def build_deterministic_explanation(
    assessment: RiskAssessment,
) -> DeterministicExplanation:
    """
    Assemble verified explanation content from detected findings.

    The risk assessment remains the source of truth.
    Unknown finding codes are not assigned invented explanations.
    """

    observations: list[str] = []
    implications: list[str] = []
    recommendations: list[str] = []
    limitations: list[str] = []
    finding_codes: list[str] = []

    for finding in assessment.findings:
        template = FINDING_EXPLANATIONS.get(finding.code)

        if template is None:
            continue

        finding_codes.append(finding.code)
        observations.extend(template.key_observations)
        implications.extend(template.potential_implications)
        recommendations.extend(template.recommended_actions)
        limitations.extend(template.limitations)

    return DeterministicExplanation(
        key_observations=list(dict.fromkeys(observations))[:4],
        potential_implications=list(dict.fromkeys(implications))[:3],
        recommended_actions=list(dict.fromkeys(recommendations))[:3],
        limitations=list(dict.fromkeys(limitations))[:2],
        finding_codes=list(dict.fromkeys(finding_codes)),
    )
