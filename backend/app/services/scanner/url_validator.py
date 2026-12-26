
import ipaddress
import re
from urllib.parse import SplitResult, urlsplit


class URLValidationError(ValueError):
    """Raised when a submitted URL is invalid or unsafe."""


def validate_url(url: str) -> SplitResult:
    if not isinstance(url, str) or not url:
        raise URLValidationError("URL cannot be empty.")

    if url != url.strip():
        raise URLValidationError(
            "URL cannot contain leading or trailing whitespace."
        )

    if any(
        char.isspace() or ord(char) < 32 or ord(char) == 127
        for char in url
    ):
        raise URLValidationError(
            "URL cannot contain whitespace or control characters."
        )

    if "\\" in url:
        raise URLValidationError("URL cannot contain backslashes.")

    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
        parsed.port
    except ValueError as exc:
        raise URLValidationError(
            "URL contains an invalid hostname or port."
        ) from exc

    if parsed.scheme.lower() not in {"http", "https"}:
        raise URLValidationError(
            "Only HTTP and HTTPS URLs are supported."
        )

    if not parsed.netloc or not hostname:
        raise URLValidationError(
            "URL must contain a valid hostname."
        )

    if parsed.username is not None or parsed.password is not None:
        raise URLValidationError(
            "URLs containing credentials are not allowed."
        )

    hostname = hostname.rstrip(".").lower()

    if hostname == "localhost" or hostname.endswith(".localhost"):
        raise URLValidationError("Localhost URLs are not allowed.")

    if hostname.endswith(".local"):
        raise URLValidationError(
            "Local network hostnames are not allowed."
        )

    # First determine whether the hostname is an IP address.
    try:
        ip_address = ipaddress.ip_address(hostname)
    except ValueError:
        ip_address = None

    # Reject non-public IP addresses separately.
    if ip_address is not None:
        if not ip_address.is_global:
            raise URLValidationError(
                "Private, reserved, and non-public IP addresses are not allowed."
            )

        return parsed

    # Validate a regular domain name.
    try:
        ascii_hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise URLValidationError(
            "Invalid internationalized domain name."
        ) from exc

    if len(ascii_hostname) > 253:
        raise URLValidationError("Hostname is too long.")

    labels = ascii_hostname.split(".")

    if any(
        not label
        or len(label) > 63
        or not re.fullmatch(
            r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?",
            label,
        )
        for label in labels
    ):
        raise URLValidationError("Invalid domain name.")

    if re.fullmatch(r"[0-9.]+", hostname):
        raise URLValidationError("Invalid IP address.")

    return parsed
