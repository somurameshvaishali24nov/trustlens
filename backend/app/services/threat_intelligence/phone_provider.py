"""
Optional phone reputation lookup.

No external provider is configured by default, so reputation is reported as
unavailable rather than clean. To add one, implement `lookup` and register it
in PROVIDERS; the number leaves TrustLens when you do.
"""
from typing import Protocol

from app.core.config import settings
from app.schemas.investigation import PhoneReputation


class PhoneReputationProvider(Protocol):
    def lookup(self, e164_number: str) -> PhoneReputation: ...


class NoProvider:
    def lookup(self, e164_number: str) -> PhoneReputation:
        return PhoneReputation(
            provider="none",
            status="unavailable",
            message=(
                "No phone reputation provider is configured, so spam and "
                "fraud reports were not checked."
            ),
        )


PROVIDERS: dict[str, type[PhoneReputationProvider]] = {"none": NoProvider}


def lookup_reputation(e164_number: str) -> PhoneReputation:
    provider = PROVIDERS.get(settings.PHONE_REPUTATION_PROVIDER, NoProvider)

    try:
        return provider().lookup(e164_number)
    except Exception:
        return PhoneReputation(
            provider=settings.PHONE_REPUTATION_PROVIDER,
            status="unavailable",
            message="The phone reputation lookup failed.",
        )
