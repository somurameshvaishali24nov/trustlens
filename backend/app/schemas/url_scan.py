from pydantic import BaseModel


class DomainAnalysis(BaseModel):
    hostname: str
    records: dict[str, list[str]]
    errors: dict[str, str]


class URLScanResult(BaseModel):
    original_url: str
    normalized_url: str
    hostname: str
    domain_analysis: DomainAnalysis