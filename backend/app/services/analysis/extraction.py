"""Pull links, phone numbers and amounts out of untrusted text. Nothing is fetched."""
import re
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

import phonenumbers

from app.services.scanner.url_patterns import extract_domain


DEFAULT_REGION = "CA"

SCHEME_URL = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\"']+")

BARE_URL = re.compile(
    r"(?<![@\w./-])(?:[\w-]+\.)+[^\W\d_]{2,24}(?![\w@-])(?::\d+)?(?:/[^\s<>\"']*)?"
)

AMOUNT = re.compile(
    r"(?i)(?:(?:CAD|USD|C|US)?\s?[$£€]\s?\d[\d,]*(?:\.\d{1,2})?"
    r"|\b\d[\d,]*(?:\.\d{1,2})?\s?(?:dollars|CAD|USD)\b)"
)


@dataclass(frozen=True)
class Extraction:
    # The text with links and numbers replaced by LINKTOKEN and PHONETOKEN.
    text: str
    urls: list[str]
    phone_numbers: list[str]
    amounts: list[str]


def _is_bare_domain(candidate: str) -> bool:
    host = re.split(r"[/:]", candidate, maxsplit=1)[0]
    suffix = host.rsplit(".", 1)[-1]

    # "today.Click here" is a missing space, not a .click domain.
    if not (suffix.islower() or host.isupper()):
        return False

    extracted = extract_domain(host.lower())
    return bool(extracted.domain and extracted.suffix)


def _extract_urls(text: str) -> tuple[str, list[str]]:
    urls: list[str] = []

    def take(url: str) -> str:
        trimmed = url.rstrip(".,;:!?)]}")

        if "://" not in trimmed:
            trimmed = f"https://{trimmed}"

        urls.append(trimmed)
        return " LINKTOKEN " + url[len(url.rstrip(".,;:!?)]}")):]

    text = SCHEME_URL.sub(lambda match: take(match.group()), text)
    text = BARE_URL.sub(
        lambda match: take(match.group())
        if _is_bare_domain(match.group())
        else match.group(),
        text,
    )

    return text, list(dict.fromkeys(urls))


def _extract_phone_numbers(text: str) -> tuple[str, list[str]]:
    numbers: list[str] = []
    pieces: list[str] = []
    end = 0

    # POSSIBLE leniency: scam messages often use numbers that are not valid.
    for match in phonenumbers.PhoneNumberMatcher(
        text, DEFAULT_REGION, leniency=phonenumbers.Leniency.POSSIBLE
    ):
        if sum(char.isdigit() for char in match.raw_string) < 7:
            continue

        numbers.append(
            phonenumbers.format_number(
                match.number, phonenumbers.PhoneNumberFormat.E164
            )
        )
        pieces.append(text[end:match.start] + " PHONETOKEN ")
        end = match.end

    pieces.append(text[end:])

    return "".join(pieces), list(dict.fromkeys(numbers))


def extract(text: str) -> Extraction:
    text, urls = _extract_urls(text)
    amounts = [match.strip() for match in AMOUNT.findall(text)]
    text, numbers = _extract_phone_numbers(text)

    return Extraction(
        text=text,
        urls=urls,
        phone_numbers=numbers,
        amounts=list(dict.fromkeys(amounts)),
    )


def mask_phone_number(number: str) -> str:
    """Keep the country code and last four digits."""

    parsed = phonenumbers.parse(number, DEFAULT_REGION)
    national = str(parsed.national_number)

    return f"+{parsed.country_code} ••• ••• {national[-4:]}"


def redact_url(url: str) -> str:
    """Drop credentials, query and fragment before a link is stored."""

    try:
        parsed = urlsplit(url)
    except ValueError:
        return "(unreadable link)"

    netloc = parsed.netloc.rsplit("@", 1)[-1]

    return urlunsplit((parsed.scheme, netloc, parsed.path, "", ""))[:2048]
