
import httpx

from app.core.config import settings
from app.schemas.threat_intelligence import ThreatIntelResult


URLHAUS_API_URL = "https://urlhaus-api.abuse.ch/v1/url/"
URLHAUS_HOST_API_URL = "https://urlhaus-api.abuse.ch/v1/host/"


def check_urlhaus(url: str) -> ThreatIntelResult:
    api_key = settings.URLHAUS_AUTH_KEY

    if not api_key:
        return ThreatIntelResult(
            provider="URLhaus",
            status="unavailable",
            message="URLhaus API key is not configured.",
        )

    try:
        response = httpx.post(
            URLHAUS_API_URL,
            data={"url": url},
            headers={"Auth-Key": api_key},
            timeout=8.0,
        )

        response.raise_for_status()
        data = response.json()

    except (httpx.HTTPError, ValueError):
        return ThreatIntelResult(
            provider="URLhaus",
            status="unavailable",
            message="URLhaus could not be reached or returned an invalid response.",
        )

    query_status = data.get("query_status")

    if query_status == "no_results":
        return ThreatIntelResult(
            provider="URLhaus",
            status="not_listed",
            message=(
                "This URL was not found in the URLhaus malware "
                "distribution database. This does not establish that "
                "the URL is safe."
            ),
        )

    if query_status != "ok":
        return ThreatIntelResult(
            provider="URLhaus",
            status="unavailable",
            message=f"URLhaus returned query status: {query_status}.",
        )

    return ThreatIntelResult(
        provider="URLhaus",
        status="listed",
        reference=data.get("urlhaus_reference"),
        url_status=data.get("url_status"),
        threat=data.get("threat"),
        date_added=data.get("date_added"),
        tags=data.get("tags") or [],
        message=(
            "This URL is listed in URLhaus as a malware distribution URL."
        ),
    )


def check_urlhaus_host(host: str) -> ThreatIntelResult:
    """Whether URLhaus lists malware URLs on a domain."""

    def result(status: str, message: str) -> ThreatIntelResult:
        return ThreatIntelResult(
            provider="URLhaus", status=status, message=message
        )

    api_key = settings.URLHAUS_AUTH_KEY

    if not api_key:
        return result("unavailable", "URLhaus API key is not configured.")

    try:
        response = httpx.post(
            URLHAUS_HOST_API_URL,
            data={"host": host},
            headers={"Auth-Key": api_key},
            timeout=8.0,
        )
        response.raise_for_status()
        query_status = response.json().get("query_status")
    except (httpx.HTTPError, ValueError, AttributeError):
        return result("unavailable", "URLhaus could not be reached.")

    if query_status == "ok":
        return result("listed", "URLhaus lists malware URLs on this domain.")

    if query_status == "no_results":
        return result(
            "not_listed",
            "URLhaus has no listing for this domain. This does not "
            "establish that it is safe.",
        )

    return result("unavailable", "URLhaus returned an unexpected status.")
