from typing import Literal

from pydantic import BaseModel, Field, field_validator

from app.schemas.risk import RiskFinding, RiskLevel
from app.schemas.threat_intelligence import ThreatIntelResult


MAX_MESSAGE_LENGTH = 5000
MAX_EMAIL_LENGTH = 200_000


class MessageScanCreate(BaseModel):
    text: str = Field(min_length=1, max_length=MAX_MESSAGE_LENGTH)

    @field_validator("text")
    @classmethod
    def reject_blank(cls, value: str) -> str:
        value = value.strip()

        if not value:
            raise ValueError("Message cannot be empty.")

        return value


class LinkAnalysis(BaseModel):
    """Result for one extracted link. The URL is stored without its query."""

    url: str
    hostname: str | None = None
    status: Literal["analyzed", "rejected"]
    note: str | None = None
    risk_score: int | None = None
    risk_level: RiskLevel | None = None
    findings: list[RiskFinding] = Field(default_factory=list)
    threat_intelligence: ThreatIntelResult | None = None


class PhoneReputation(BaseModel):
    provider: str
    status: Literal["listed", "not_listed", "unavailable"]
    message: str


class PhoneCheck(BaseModel):
    """One phone number. Only a masked form is stored."""

    number: str
    valid: bool
    region: str | None = None
    location: str | None = None
    number_type: str
    carrier: str | None = None
    reputation: PhoneReputation
    findings: list[RiskFinding] = Field(default_factory=list)


class PhoneScanCreate(BaseModel):
    number: str = Field(min_length=1, max_length=40)
    default_region: str = Field(default="CA", min_length=2, max_length=2)
    claimed_organization: str | None = Field(default=None, max_length=100)
    call_description: str | None = Field(default=None, max_length=2000)


class PhoneAnalysis(BaseModel):
    check: PhoneCheck
    claimed_organizations: list[str]
    spoofing_warning: str


class MessageAnalysis(BaseModel):
    character_count: int
    links: list[LinkAnalysis]
    links_not_checked: int
    phone_numbers: list[str]
    phone_checks: list[PhoneCheck] = Field(default_factory=list)
    amounts: list[str]
    claimed_organizations: list[str]


class EmailScanCreate(BaseModel):
    """A full email source, or the body with optional sender and subject."""

    content: str = Field(min_length=1, max_length=MAX_EMAIL_LENGTH)
    sender: str | None = Field(default=None, max_length=500)
    subject: str | None = Field(default=None, max_length=500)

    @field_validator("content")
    @classmethod
    def reject_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Email cannot be empty.")

        return value


class SenderAnalysis(BaseModel):
    """The sender's domain only; the mailbox and display name are not stored."""

    domain: str | None = None
    free_mail: bool = False
    published_spf: str = "not_checked"
    published_dmarc: str = "not_checked"
    domain_reputation: str = "not_checked"


class Authentication(BaseModel):
    """Results copied from the email's headers. TrustLens does not verify them."""

    available: bool
    spf: str | None = None
    dkim: str | None = None
    dmarc: str | None = None


class AttachmentInfo(BaseModel):
    extension: str
    content_type: str
    size: int


class EmailAnalysis(BaseModel):
    sender: SenderAnalysis
    authentication: Authentication
    attachments: list[AttachmentInfo]
    links: list[LinkAnalysis]
    links_not_checked: int
    phone_numbers: list[str]
    phone_checks: list[PhoneCheck] = Field(default_factory=list)
    amounts: list[str]
    claimed_organizations: list[str]
