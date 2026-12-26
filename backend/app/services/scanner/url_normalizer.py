from urllib.parse import urlunsplit

from app.services.scanner.url_validator import validate_url


def normalize_url(url: str) -> str:
    parsed = validate_url(url)

    scheme = parsed.scheme.lower()
    hostname = parsed.hostname.lower().rstrip(".")

    # Convert internationalized domain names to ASCII.
    hostname = hostname.encode("idna").decode("ascii")

    # Remove default ports.
    port = parsed.port

    if port is None or (
        scheme == "http" and port == 80
    ) or (
        scheme == "https" and port == 443
    ):
        netloc = hostname
    else:
        netloc = f"{hostname}:{port}"

    # Preserve IPv6 brackets.
    if ":" in hostname:
        netloc = f"[{hostname}]"

        if port is not None and not (
            (scheme == "http" and port == 80)
            or (scheme == "https" and port == 443)
        ):
            netloc += f":{port}"

    path = parsed.path or "/"

    return urlunsplit(
        (scheme, netloc, path, parsed.query, parsed.fragment)
    )