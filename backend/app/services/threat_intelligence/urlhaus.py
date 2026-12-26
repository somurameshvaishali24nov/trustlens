
import httpx

from app.core.config import settings
from app.schemas.threat_intelligence import ThreatIntelResult


URLHAUS_API_URL = "https://urlhaus-api.abuse.ch/v1/url/"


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
