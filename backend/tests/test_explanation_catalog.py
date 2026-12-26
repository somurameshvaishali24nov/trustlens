
from app.schemas.risk import RiskAssessment, RiskFinding
from app.services.ai.explanation_catalog import (
    build_deterministic_explanation,
)


def make_http_assessment() -> RiskAssessment:
    return RiskAssessment(
        score=15,
        level="low",
        findings=[
            RiskFinding(
                code="HTTP_NOT_HTTPS",
                title="Unencrypted HTTP connection",
                description=(
                    "The URL uses HTTP instead of HTTPS. "
                    "Data exchanged with the website may not be encrypted."
                ),
                severity="medium",
                points=15,
            )
        ],
        summary="Found 1 risk indicator.",
    )


def test_http_finding_returns_deterministic_explanation():
    result = build_deterministic_explanation(
        make_http_assessment()
    )

    assert result.finding_codes == ["HTTP_NOT_HTTPS"]

    assert "The URL uses HTTP instead of HTTPS." in (
        result.key_observations
    )

    assert result.potential_implications

    assert result.recommended_actions

    assert result.limitations


def test_http_explanation_does_not_claim_website_is_compromised():
    result = build_deterministic_explanation(
        make_http_assessment()
    )

    combined_text = " ".join(
        result.key_observations
        + result.potential_implications
        + result.recommended_actions
        + result.limitations
    ).lower()

    assert "website has been compromised" in combined_text


def test_unknown_finding_does_not_generate_invented_content():
    assessment = RiskAssessment(
        score=20,
        level="low",
        findings=[
            RiskFinding(
                code="UNKNOWN_FINDING",
                title="Unknown finding",
                description="Unknown description.",
                severity="low",
                points=20,
            )
        ],
        summary="Found 1 risk indicator.",
    )

    result = build_deterministic_explanation(assessment)

    assert result.finding_codes == []
    assert result.key_observations == []
    assert result.potential_implications == []
    assert result.recommended_actions == []
    assert result.limitations == []




def test_brand_impersonation_has_deterministic_explanation():
    from app.schemas.risk import RiskAssessment, RiskFinding
    from app.services.ai.explanation_catalog import (
        build_deterministic_explanation,
    )

    assessment = RiskAssessment(
        score=20,
        level="moderate",
        findings=[
            RiskFinding(
                code="BRAND_NAME_IN_UNRELATED_DOMAIN",
                title="Brand name in an unrelated domain",
                description="A brand name appears in an unrelated domain.",
                severity="medium",
                points=20,
            )
        ],
        summary="Found 1 risk indicator.",
    )

    result = build_deterministic_explanation(assessment)

    assert "BRAND_NAME_IN_UNRELATED_DOMAIN" in result.finding_codes
    assert result.key_observations
    assert result.potential_implications
    assert result.recommended_actions
    assert result.limitations


def test_url_shortener_is_not_treated_as_proof_of_malicious_activity():
    from app.schemas.risk import RiskAssessment, RiskFinding
    from app.services.ai.explanation_catalog import (
        build_deterministic_explanation,
    )

    assessment = RiskAssessment(
        score=10,
        level="low",
        findings=[
            RiskFinding(
                code="URL_SHORTENER",
                title="URL shortener detected",
                description="A known URL shortening service is used.",
                severity="low",
                points=10,
            )
        ],
        summary="Found 1 risk indicator.",
    )

    result = build_deterministic_explanation(assessment)

    assert "URL_SHORTENER" in result.finding_codes
    assert any(
        "legitimate purposes" in limitation
        for limitation in result.limitations
    )


def test_all_url_pattern_findings_have_catalog_entries():
    from app.services.ai.explanation_catalog import FINDING_EXPLANATIONS

    expected_codes = {
        "BRAND_NAME_IN_UNRELATED_DOMAIN",
        "POSSIBLE_LOOKALIKE_DOMAIN",
        "URL_SHORTENER",
        "HEAVILY_ENCODED_URL",
        "ENCODED_SPECIAL_CHARACTERS",
    }

    assert expected_codes.issubset(FINDING_EXPLANATIONS.keys())
