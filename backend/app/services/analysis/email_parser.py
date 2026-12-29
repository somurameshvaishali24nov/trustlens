"""
Read an email without trusting it. Nothing is executed, opened or fetched;
attachments are only described.
"""
import re
from dataclasses import dataclass, field
from email import message_from_bytes, message_from_string, policy
from email.message import Message
from email.utils import parseaddr
from html.parser import HTMLParser


MAX_BODY_CHARS = 50_000
MAX_PARTS = 50
MAX_HTML_LINKS = 100

HEADER_LINE = re.compile(
    r"^(?:From|Received|Return-Path|Delivered-To|Subject|To|Date|Reply-To|"
    r"MIME-Version|Message-ID|Authentication-Results|ARC-[\w-]+|X-[\w-]+):",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class HtmlLink:
    href: str
    text: str


@dataclass(frozen=True)
class Attachment:
    filename: str
    content_type: str
    size: int


@dataclass
class ParsedEmail:
    sender_name: str = ""
    sender_address: str = ""
    sender_malformed: bool = False
    reply_to_address: str = ""
    subject: str = ""
    # Only the topmost header: it is the one added by the receiving server.
    authentication_results: str = ""
    body: str = ""
    html_links: list[HtmlLink] = field(default_factory=list)
    attachments: list[Attachment] = field(default_factory=list)


class _HtmlText(HTMLParser):
    """Collect visible text and link targets. Each link leaves a LINKTOKEN."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.links: list[HtmlLink] = []
        self._href: str | None = None
        self._anchor: list[str] = []
        self._hidden = 0

    def handle_starttag(self, tag, attrs):
        if tag in {"script", "style"}:
            self._hidden += 1
        elif tag in {"a", "area"}:
            self._finish_link()
            self._href = (dict(attrs).get("href") or "").strip()
        elif tag in {"br", "p", "div", "tr", "li"}:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in {"script", "style"}:
            self._hidden = max(0, self._hidden - 1)
        elif tag == "a":
            self._finish_link()

    def handle_data(self, data):
        if self._hidden:
            return

        self.parts.append(data)

        if self._href is not None:
            self._anchor.append(data)

    def _finish_link(self):
        if self._href is None:
            return

        if (
            self._href.lower().startswith(("http://", "https://"))
            and len(self.links) < MAX_HTML_LINKS
        ):
            self.links.append(
                HtmlLink(self._href, "".join(self._anchor).strip())
            )
            self.parts.append(" LINKTOKEN ")

        self._href = None
        self._anchor = []


def _header(message: Message, name: str) -> str:
    try:
        return str(message.get(name, "") or "")
    except Exception:
        # The stdlib parser can raise on deliberately broken headers.
        return ""


def _address(message: Message, name: str) -> tuple[str, str, bool]:
    raw = _header(message, name)

    if not raw:
        return "", "", False

    display, address = parseaddr(raw)

    if "@" not in address or raw.count("<") > 1:
        return raw, "", True

    return display, address.lower(), False


def _text_of(part: Message) -> str:
    payload = part.get_payload(decode=True) or b""

    try:
        return payload.decode(part.get_content_charset() or "utf-8", "replace")
    except LookupError:
        return payload.decode("utf-8", "replace")


def _read_parts(message: Message, parsed: ParsedEmail) -> None:
    plain: list[str] = []
    html: list[str] = []

    for index, part in enumerate(message.walk()):
        if index >= MAX_PARTS:
            break

        if part.is_multipart() and part.get_content_type() != "message/rfc822":
            continue

        filename = part.get_filename()
        content_type = part.get_content_type()

        if filename or part.get_content_disposition() == "attachment":
            payload = part.get_payload(decode=True) or b""
            parsed.attachments.append(
                Attachment(filename or "", content_type, len(payload))
            )
        elif content_type == "text/plain":
            plain.append(_text_of(part))
        elif content_type == "text/html":
            html.append(_text_of(part))

    html_text = ""

    if html:
        reader = _HtmlText()
        reader.feed("\n".join(html)[: MAX_BODY_CHARS * 4])
        reader.close()
        reader._finish_link()
        html_text = "".join(reader.parts)
        parsed.html_links = reader.links

    # The HTML version is what a mail client normally shows.
    parsed.body = (html_text.strip() or "\n".join(plain))[:MAX_BODY_CHARS]


def _from_message(message: Message) -> ParsedEmail:
    parsed = ParsedEmail()
    name, address, malformed = _address(message, "From")

    parsed.sender_name = name
    parsed.sender_address = address
    parsed.sender_malformed = malformed
    parsed.reply_to_address = _address(message, "Reply-To")[1]
    parsed.subject = _header(message, "Subject")[:500]
    parsed.authentication_results = _header(message, "Authentication-Results")

    _read_parts(message, parsed)

    return parsed


def parse_eml(content: bytes) -> ParsedEmail:
    return _from_message(message_from_bytes(content, policy=policy.default))


def parse_pasted(
    content: str,
    sender: str | None = None,
    subject: str | None = None,
) -> ParsedEmail:
    """Accept either a full email source or just the body text."""

    content = content.lstrip()

    if HEADER_LINE.match(content):
        parsed = _from_message(
            message_from_string(content, policy=policy.default)
        )

        if parsed.sender_address or parsed.sender_malformed:
            return parsed

    parsed = ParsedEmail(body=content[:MAX_BODY_CHARS])

    if sender:
        display, address = parseaddr(sender)

        if "@" in address:
            parsed.sender_name, parsed.sender_address = display, address.lower()
        else:
            parsed.sender_name, parsed.sender_malformed = sender, True

    parsed.subject = (subject or "")[:500]

    return parsed
