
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

    "CREDENTIAL_REQUEST": FindingExplanation(
        key_observations=(
            'The content asks for a code, password, card or identity details.',
        ),
        potential_implications=(
            'Anyone who receives these details may be able to access accounts or misuse identity.',
        ),
        recommended_actions=(
            'Never share one-time codes, passwords or PINs in reply to a message.',
        ),
        limitations=(
            'Legitimate services send codes but do not ask you to send them back.',
        ),
    ),

    "UNTRACEABLE_PAYMENT": FindingExplanation(
        key_observations=(
            'The content asks for gift cards, cryptocurrency or a wire transfer.',
        ),
        potential_implications=(
            'Money sent this way is usually very hard to recover.',
        ),
        recommended_actions=(
            'Do not pay with gift cards, cryptocurrency or wire transfer on request.',
        ),
        limitations=(
            'Some legitimate transactions use wire transfers or cryptocurrency.',
        ),
    ),

    "PAYMENT_REQUEST": FindingExplanation(
        key_observations=(
            'The content asks for a payment.',
        ),
        potential_implications=(
            'A payment made to an impostor may not be recoverable.',
        ),
        recommended_actions=(
            "Confirm the amount through the organization's official website or a number you already trust.",
        ),
        limitations=(
            'Genuine bills and people also ask for payment.',
        ),
    ),

    "ACCOUNT_VERIFICATION_REQUEST": FindingExplanation(
        key_observations=(
            'The content asks you to verify or restore an account.',
        ),
        potential_implications=(
            'A supplied link or number may lead to someone collecting your details.',
        ),
        recommended_actions=(
            'Sign in through the official app or a saved bookmark instead.',
        ),
        limitations=(
            'Some organizations do send account notices.',
        ),
    ),

    "NEW_CONTACT_MONEY_REQUEST": FindingExplanation(
        key_observations=(
            "The sender describes a new number or phone and asks for money.",
        ),
        potential_implications=(
            "Impostors pose as relatives or friends to obtain money.",
        ),
        recommended_actions=(
            "Call the person on the number you already have before sending anything.",
        ),
        limitations=(
            "People do change phone numbers.",
        ),
    ),

    "FAMILY_EMERGENCY_REQUEST": FindingExplanation(
        key_observations=(
            "Someone presented as a relative asks for money.",
        ),
        potential_implications=(
            "Impostors pose as relatives in trouble to get money quickly.",
        ),
        recommended_actions=(
            "Hang up and call your relative on a number you already have.",
        ),
        limitations=(
            "Relatives do sometimes need money.",
        ),
    ),

    "ACCOUNT_OR_LEGAL_THREAT": FindingExplanation(
        key_observations=(
            'The content warns of a blocked service or legal action.',
        ),
        potential_implications=(
            'Fear of losing access can push people to act before checking.',
        ),
        recommended_actions=(
            'Check the account status through an official channel.',
        ),
        limitations=(
            'Real service notices can use similar wording.',
        ),
    ),

    "DELIVERY_FEE_LURE": FindingExplanation(
        key_observations=(
            'The content describes a delivery problem or fee.',
        ),
        potential_implications=(
            'A small fee request can be used to collect card details.',
        ),
        recommended_actions=(
            "Track the parcel on the carrier's official website using your own tracking number.",
        ),
        limitations=(
            'Real customs charges exist.',
        ),
    ),

    "REFUND_OR_PRIZE_LURE": FindingExplanation(
        key_observations=(
            'The content offers a refund or prize.',
        ),
        potential_implications=(
            'Claiming it may require details that can be misused.',
        ),
        recommended_actions=(
            "Check for refunds only through the organization's official account.",
        ),
        limitations=(
            'Real refunds are issued by many organizations.',
        ),
    ),

    "SUBSCRIPTION_RENEWAL_LURE": FindingExplanation(
        key_observations=(
            'The content reports a renewal or charge and asks you to respond.',
        ),
        potential_implications=(
            'Calling the supplied number may connect you to an impostor.',
        ),
        recommended_actions=(
            "Check your card statement and the provider's official account.",
        ),
        limitations=(
            'Real subscriptions also send renewal notices.',
        ),
    ),

    "URGENT_LANGUAGE": FindingExplanation(
        key_observations=(
            'The content pushes you to act quickly.',
        ),
        potential_implications=(
            'Time pressure leaves less room to verify a request.',
        ),
        recommended_actions=(
            'Take time to verify before responding.',
        ),
        limitations=(
            'Urgent wording alone does not show malicious intent.',
        ),
    ),

    "PRESSURE_WITH_REQUEST": FindingExplanation(
        key_observations=(
            'Pressure is combined with a request and a way to respond.',
        ),
        potential_implications=(
            'This combination is typical of phishing.',
        ),
        recommended_actions=(
            'Do not use the supplied link or number.',
        ),
        limitations=(
            'This is a pattern match, not proof of fraud.',
        ),
    ),

    "ORGANIZATION_LINK_MISMATCH": FindingExplanation(
        key_observations=(
            'A link does not belong to the organization the content refers to.',
        ),
        potential_implications=(
            'The link may lead to an imitation website.',
        ),
        recommended_actions=(
            'Reach the organization through its official website.',
        ),
        limitations=(
            'The list of official domains is not exhaustive.',
        ),
    ),

    "UNVERIFIED_AUTHORITY_CLAIM": FindingExplanation(
        key_observations=(
            'The content refers to a bank, company or agency while asking for action.',
        ),
        potential_implications=(
            'Impostors often borrow a trusted name.',
        ),
        recommended_actions=(
            'Contact the organization using details you find independently.',
        ),
        limitations=(
            'Naming an organization does not show who sent the content.',
        ),
    ),

    "LINK_CREDENTIALS_IN_URL": FindingExplanation(
        key_observations=(
            "A link has text before an '@' sign.",
        ),
        potential_implications=(
            'The visible start of the link may not be where it leads.',
        ),
        recommended_actions=(
            'Do not open the link.',
        ),
        limitations=(
            'A few legitimate systems use this link form.',
        ),
    ),

    "LINK_NOT_ANALYZABLE": FindingExplanation(
        key_observations=(
            'A link could not be analyzed.',
        ),
        potential_implications=(
            'Its destination is unknown.',
        ),
        recommended_actions=(
            'Do not open a link you cannot verify.',
        ),
        limitations=(
            'A link can be unreadable because of a typing or copying error.',
        ),
    ),

    "SENDER_NAME_ADDRESS_MISMATCH": FindingExplanation(
        key_observations=(
            'The display name refers to an organization the sender address does not belong to.',
        ),
        potential_implications=(
            'Mail apps often show only the name, hiding the real address.',
        ),
        recommended_actions=(
            'Check the full sender address and contact the organization separately.',
        ),
        limitations=(
            'The list of official domains is not exhaustive.',
        ),
    ),

    "SENDER_NAME_SHOWS_OTHER_ADDRESS": FindingExplanation(
        key_observations=(
            'The display name shows a different email address from the real one.',
        ),
        potential_implications=(
            'A reader may believe the email came from the shown address.',
        ),
        recommended_actions=(
            'Do not reply until you have confirmed the sender another way.',
        ),
        limitations=(
            'Some mailing services format names unusually.',
        ),
    ),

    "MALFORMED_SENDER": FindingExplanation(
        key_observations=(
            'The sender line is malformed.',
        ),
        potential_implications=(
            'Malformed sender lines can be used to confuse mail apps.',
        ),
        recommended_actions=(
            "Treat the sender's identity as unknown.",
        ),
        limitations=(
            'Copying text can also damage a sender line.',
        ),
    ),

    "REPLY_TO_MISMATCH": FindingExplanation(
        key_observations=(
            'Replies are directed to a different domain.',
        ),
        potential_implications=(
            'A reply may reach someone other than the apparent sender.',
        ),
        recommended_actions=(
            'Check the reply address before answering.',
        ),
        limitations=(
            'Newsletters and support tools often use another reply domain.',
        ),
    ),

    "SENDER_LOOKALIKE_DOMAIN": FindingExplanation(
        key_observations=(
            'The sender domain imitates a brand name.',
        ),
        potential_implications=(
            'The email may come from an impersonator.',
        ),
        recommended_actions=(
            'Reach the brand through its official website.',
        ),
        limitations=(
            'Similarity checks are heuristic.',
        ),
    ),

    "SENDER_PUNYCODE_DOMAIN": FindingExplanation(
        key_observations=(
            'The sender domain is internationalized.',
        ),
        potential_implications=(
            'Some characters can look like other letters.',
        ),
        recommended_actions=(
            'Inspect the sender domain carefully.',
        ),
        limitations=(
            'Many internationalized domains are legitimate.',
        ),
    ),

    "SENDER_DOMAIN_NO_RECORDS": FindingExplanation(
        key_observations=(
            'DNS shows no mail or web records for the sender domain.',
        ),
        potential_implications=(
            'The address may be invented.',
        ),
        recommended_actions=(
            'Do not rely on the sender address.',
        ),
        limitations=(
            'DNS records can be temporarily missing.',
        ),
    ),

    "EMAIL_AUTHENTICATION_FAILED": FindingExplanation(
        key_observations=(
            'The email headers report a failed sender authentication check.',
        ),
        potential_implications=(
            'The sender address may be forged.',
        ),
        recommended_actions=(
            'Do not trust the sender address without separate confirmation.',
        ),
        limitations=(
            'Forwarding can break authentication, and headers can be forged.',
        ),
    ),

    "EMAIL_AUTHENTICATION_WEAK": FindingExplanation(
        key_observations=(
            'The sending server was not clearly authorized.',
        ),
        potential_implications=(
            'The sender address may not be genuine.',
        ),
        recommended_actions=(
            'Confirm unexpected requests separately.',
        ),
        limitations=(
            'Softfail results also occur with misconfigured mail.',
        ),
    ),

    "LINK_TEXT_MISMATCH": FindingExplanation(
        key_observations=(
            'A link shows one address but leads to another domain.',
        ),
        potential_implications=(
            'Clicking it may open a different site from the one shown.',
        ),
        recommended_actions=(
            'Do not click the link.',
        ),
        limitations=(
            'Some newsletters route links through tracking domains.',
        ),
    ),

    "DECEPTIVE_ATTACHMENT_NAME": FindingExplanation(
        key_observations=(
            'An attachment name hides its real type.',
        ),
        potential_implications=(
            'Opening it may run something unexpected.',
        ),
        recommended_actions=(
            'Do not open the attachment.',
        ),
        limitations=(
            'TrustLens checks names only, not file contents.',
        ),
    ),

    "EXECUTABLE_ATTACHMENT": FindingExplanation(
        key_observations=(
            'An attachment can run code.',
        ),
        potential_implications=(
            'Opening it could install malicious software.',
        ),
        recommended_actions=(
            'Do not open the attachment.',
        ),
        limitations=(
            'TrustLens does not scan file contents for malware.',
        ),
    ),

    "MACRO_ATTACHMENT": FindingExplanation(
        key_observations=(
            'An attached document can contain macros.',
        ),
        potential_implications=(
            'Macros can install malicious software.',
        ),
        recommended_actions=(
            'Do not enable macros.',
        ),
        limitations=(
            'Many business documents use macros.',
        ),
    ),

    "WEB_PAGE_ATTACHMENT": FindingExplanation(
        key_observations=(
            'A web page is attached.',
        ),
        potential_implications=(
            'It may imitate a sign-in page.',
        ),
        recommended_actions=(
            'Do not enter details into an attached page.',
        ),
        limitations=(
            'Some systems send reports as web pages.',
        ),
    ),

    "ARCHIVE_ATTACHMENT": FindingExplanation(
        key_observations=(
            'A compressed file is attached.',
        ),
        potential_implications=(
            'Its contents cannot be judged from the outside.',
        ),
        recommended_actions=(
            'Open it only if you expected it from this sender.',
        ),
        limitations=(
            'Archives are commonly used for ordinary files.',
        ),
    ),

    "BANK_DETAIL_CHANGE": FindingExplanation(
        key_observations=(
            'The content says payment details have changed.',
        ),
        potential_implications=(
            'Payments could be redirected to an impostor.',
        ),
        recommended_actions=(
            'Confirm the change by phone using a number you already have.',
        ),
        limitations=(
            'Organizations do sometimes change banks.',
        ),
    ),

    "OVERDUE_INVOICE_LURE": FindingExplanation(
        key_observations=(
            'The content reports an unpaid invoice or balance.',
        ),
        potential_implications=(
            'Invoice pressure is used to get files opened or payments made.',
        ),
        recommended_actions=(
            'Check your own records before paying or opening anything.',
        ),
        limitations=(
            'Genuine reminders look similar.',
        ),
    ),

    "INVALID_PHONE_NUMBER": FindingExplanation(
        key_observations=(
            'The number is not valid for its country.',
        ),
        potential_implications=(
            'It may be faked or mistyped.',
        ),
        recommended_actions=(
            "Do not rely on the number; find the organization's contact details yourself.",
        ),
        limitations=(
            'A typing error also produces an invalid number.',
        ),
    ),

    "PREMIUM_RATE_NUMBER": FindingExplanation(
        key_observations=(
            'The number is premium rate.',
        ),
        potential_implications=(
            'A call or text may be charged at a high rate.',
        ),
        recommended_actions=(
            'Do not call or text the number back.',
        ),
        limitations=(
            'Some legitimate services use premium numbers.',
        ),
    ),

    "VOIP_NUMBER": FindingExplanation(
        key_observations=(
            'The number is an internet (VoIP) number.',
        ),
        potential_implications=(
            'Such numbers are easy to create and discard.',
        ),
        recommended_actions=(
            'Confirm the caller through a number you find yourself.',
        ),
        limitations=(
            'Many people and businesses use VoIP.',
        ),
    ),

    "REPORTED_PHONE_NUMBER": FindingExplanation(
        key_observations=(
            'The number has spam or fraud reports.',
        ),
        potential_implications=(
            'Further contact may be an attempted scam.',
        ),
        recommended_actions=(
            'Do not call back; block and report the number.',
        ),
        limitations=(
            'Reports are unverified and numbers can be faked or reassigned.',
        ),
    ),

    "IDENTITY_DOCUMENT_REQUEST": FindingExplanation(
        key_observations=(
            'Identity documents or details are requested.',
        ),
        potential_implications=(
            'They can be used to open accounts or order devices in your name.',
        ),
        recommended_actions=(
            'Do not give identity details to someone who contacted you.',
        ),
        limitations=(
            'Some providers verify identity when you contact them.',
        ),
    ),

    "FREE_DEVICE_OFFER": FindingExplanation(
        key_observations=(
            'A new or free phone or tablet is offered.',
        ),
        potential_implications=(
            'A device ordered on your account may leave you with the charges.',
        ),
        recommended_actions=(
            'Contact your provider using the number on your bill before accepting.',
        ),
        limitations=(
            'Real upgrade offers exist.',
        ),
    ),

    "DEVICE_RETURN_REQUEST": FindingExplanation(
        key_observations=(
            'You are asked to return or hand over a device.',
        ),
        potential_implications=(
            'The device may go to a scammer while you stay billed for it.',
        ),
        recommended_actions=(
            'Do not give the device to a courier or address the caller supplies.',
        ),
        limitations=(
            'Real returns are arranged through your provider.',
        ),
    ),

    "UNSOLICITED_PLAN_OFFER": FindingExplanation(
        key_observations=(
            'A caller offers a cheaper phone plan.',
        ),
        potential_implications=(
            'The offer may be a way to collect account details.',
        ),
        recommended_actions=(
            'Hang up and call your provider using the number on its official website.',
        ),
        limitations=(
            'Providers do make retention calls.',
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
