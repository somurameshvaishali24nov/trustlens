
import json
import logging
import re

from pydantic import ValidationError

from app.core.config import settings
from app.schemas.ai_explanation import AIExplanation
from app.schemas.risk import RiskAssessment
from app.schemas.threat_intelligence import ThreatIntelResult
from app.schemas.url_scan import URLScanResult
from app.services.ai.ollama_client import (
    OllamaError,
    generate_chat_response,
)
from app.services.ai.explanation_catalog import (
    build_deterministic_explanation,
)
from app.services.ai.explanation_validator import (
    validate_risk_level_consistency,
)
from app.services.ai.finding_validator import (
    validate_finding_claims,
)
from app.services.ai.threat_intelligence_validator import (
    validate_threat_intelligence_claims,
)


logger = logging.getLogger(__name__)

REQUIRED_AI_FIELDS = {
    "explanation",
}

# Constrains Ollama's output. The response is still validated below.
EXPLANATION_RESPONSE_SCHEMA = {
    "type": "object",
    "properties": {"explanation": {"type": "string"}},
    "required": ["explanation"],
    "additionalProperties": False,
}


SYSTEM_PROMPT = """
You are TrustLens, a cybersecurity findings explanation assistant.

Your only responsibility is to produce a concise, plain-language
explanation of the supplied deterministic URL scan evidence.

The backend is the exclusive source of truth for:
- Risk score
- Risk level
- Finding codes
- Finding severity
- Key observations
- Potential implications
- Recommended actions
- Limitations

You must not generate or modify any of these fields.

EVIDENCE RULES:

1. Use only the supplied scan evidence.
2. Explain only findings actually detected.
3. Do not invent security incidents, active attackers, malware,
   compromised websites, stolen credentials, or data breaches.
4. Do not describe possible incidents as confirmed events.
5. Do not claim that a URL is safe.
6. Do not introduce additional findings or attack scenarios.
7. Do not repeat risk scores, risk levels, or finding codes.
8. Do not contradict the supplied threat-intelligence status.
9. Use conditional language for potential consequences.
10. Avoid unnecessary alarm and generic filler.

THREAT INTELLIGENCE:

- listed: the provider returned a matching listing.
- not_listed: the provider returned no matching listing.
  This does not establish that the URL is safe.
- unavailable: the provider lookup could not be completed.

OUTPUT:

Return exactly one valid JSON object:

{
    "explanation": "A concise explanation of the detected findings."
}

The explanation must be a non-empty string.
Do not include Markdown code fences.
Do not include text outside the JSON object.
"""


# An investigation with findings must never be described as reassuring.
REASSURANCE_CLAIMS = re.compile(
    r"\b(?:is|are|appears?(?: to be)?|seems?(?: to be)?)\s+"
    r"(?:likely\s+|probably\s+)?"
    r"(?:not\s+(?:actually\s+|necessarily\s+)?"
    r"(?:malicious|suspicious|harmful|dangerous|a\s+scam|fraudulent)"
    r"|safe|legitimate|genuine|harmless|benign)\b"
    r"|\b(?:does not|doesn't|do not)\s+(?:contain|include|involve|have|show)\s+"
    r"(?:any\s+)?(?:malicious|harmful|suspicious|fraudulent)\b",
    re.IGNORECASE,
)


# The model tends to read these as facts about the message itself, so they are
# left out of investigation prompts. The report still lists them.
LINK_TECHNICAL_CODES = {
    "HTTP_NOT_HTTPS",
    "SUSPICIOUS_URL_KEYWORDS",
    "NO_ADDRESS_RECORDS",
    "NON_STANDARD_PORT",
    "EXCESSIVE_SUBDOMAINS",
    "HEAVILY_ENCODED_URL",
    "ENCODED_SPECIAL_CHARACTERS",
    "PUNYCODE_DOMAIN",
    "IP_ADDRESS_HOST",
}


def _build_threat_intelligence_limitations(
    intelligence: ThreatIntelResult,
) -> list[str]:
    """Return deterministic limitations for provider lookup status."""

    if intelligence.status == "not_listed":
        return [
            (
                f"{intelligence.provider} returned no matching "
                "threat listing. This does not establish that "
                "the URL is safe."
            )
        ]

    if intelligence.status == "unavailable":
        return [
            (
                f"The threat-intelligence lookup through "
                f"{intelligence.provider} could not be completed."
            )
        ]

    return []


def explain_url_scan(
    scan: URLScanResult,
    assessment: RiskAssessment,
    intelligence: ThreatIntelResult,
) -> AIExplanation:
    """
    Generate an explanation using deterministic evidence and AI.

    The backend supplies all structured explanation fields.
    The LLM generates only the natural-language explanation.
    """

    deterministic = build_deterministic_explanation(assessment)

    finding_codes = [
        finding.code
        for finding in assessment.findings
    ]

    # Provider caveats go first so the two-item cap cannot drop them.
    limitations = [
        *_build_threat_intelligence_limitations(intelligence),
        *deterministic.limitations,
    ]

    # Remove duplicate limitations and respect the response schema.
    limitations = list(dict.fromkeys(limitations))[:2]

    deterministic_fields = {
        "key_observations": deterministic.key_observations,
        "potential_implications": deterministic.potential_implications,
        "recommended_actions": deterministic.recommended_actions,
        "limitations": limitations,
    }

    # No configured findings and no confirmed threat listing:
    # avoid generating an unnecessary AI explanation.
    if not assessment.findings and intelligence.status != "listed":
        return AIExplanation(
            status="skipped",
            model=None,
            explanation=(
                "The scan detected no configured risk indicators. "
                "The available evidence does not establish that "
                "the URL is safe; its safety cannot be guaranteed."
            ),
            key_observations=[
                "No configured risk indicators were detected."
            ],
            potential_implications=[],
            recommended_actions=[],
            limitations=limitations,
            finding_codes=finding_codes,
        )

    evidence = {
        "url": scan.normalized_url,
        "hostname": scan.hostname,
        "findings": [
            {
                "code": finding.code,
                "title": finding.title,
                "description": finding.description,
                "severity": finding.severity,
                "points": finding.points,
            }
            for finding in assessment.findings
        ],
        "threat_intelligence": {
            "provider": intelligence.provider,
            "status": intelligence.status,
            "message": intelligence.message,
            "threat": intelligence.threat,
            "tags": intelligence.tags,
            "date_added": intelligence.date_added,
        },
    }

    user_prompt = (
        "Explain the following URL scan evidence in plain language.\n\n"
        "Do not generate observations, implications, recommendations, "
        "limitations, risk scores, or risk classifications. "
        "Those are supplied separately by the backend.\n\n"
        "Explain only the detected findings and relevant provider "
        "information. Do not invent incidents or unsupported "
        "security conclusions.\n\n"
        "SCAN EVIDENCE:\n"
        + json.dumps(evidence, ensure_ascii=False)
    )

    return _generate_explanation(
        SYSTEM_PROMPT,
        user_prompt,
        assessment,
        intelligence,
        deterministic_fields,
        finding_codes,
    )


def explain_investigation(
    assessment: RiskAssessment,
    intelligence: ThreatIntelResult | None,
    subject: str,
) -> AIExplanation:
    """
    Explain a message, email or phone investigation.

    Only deterministic findings reach the model, never the submitted content,
    so instructions inside that content cannot influence it.
    """

    deterministic = build_deterministic_explanation(assessment)
    finding_codes = [finding.code for finding in assessment.findings]
    name = "phone number" if subject == "phone" else subject

    limitations = [
        *(
            _build_threat_intelligence_limitations(intelligence)
            if intelligence
            else []
        ),
        (
            "Caller ID can be faked, so this cannot show who actually called."
            if subject == "phone"
            else f"The sender of this {subject} cannot be verified from its content."
        ),
        *deterministic.limitations,
    ]

    deterministic_fields = {
        "key_observations": deterministic.key_observations,
        "potential_implications": deterministic.potential_implications,
        "recommended_actions": deterministic.recommended_actions,
        "limitations": list(dict.fromkeys(limitations))[:2],
    }

    if not assessment.findings:
        return AIExplanation(
            status="skipped",
            model=None,
            explanation=(
                "The scan detected no configured scam indicators. That does "
                f"not establish that the {name} is genuine or safe."
            ),
            key_observations=["No configured scam indicators were detected."],
            potential_implications=[],
            recommended_actions=[],
            limitations=deterministic_fields["limitations"],
            finding_codes=[],
        )

    explained = [
        finding
        for finding in assessment.findings
        if finding.code not in LINK_TECHNICAL_CODES
    ] or assessment.findings

    evidence = {
        "findings": [
            {
                "title": finding.title,
                "description": finding.description,
                "severity": finding.severity,
            }
            for finding in explained
        ],
        "link_reputation": intelligence.status if intelligence else "no links",
    }

    user_prompt = (
        f"Explain the following {name} scan evidence in plain language "
        "in at most three sentences. Explain only these findings. Do not "
        f"judge whether the {name} is safe or malicious.\n\n"
        "SCAN EVIDENCE:\n" + json.dumps(evidence, ensure_ascii=False)
    )

    return _generate_explanation(
        SYSTEM_PROMPT.replace("URL scan evidence", "scan evidence"),
        user_prompt,
        assessment,
        intelligence,
        deterministic_fields,
        finding_codes,
        forbidden=REASSURANCE_CLAIMS,
    )


def _generate_explanation(
    system_prompt: str,
    user_prompt: str,
    assessment: RiskAssessment,
    intelligence: ThreatIntelResult | None,
    deterministic_fields: dict,
    finding_codes: list[str],
    forbidden: re.Pattern[str] | None = None,
) -> AIExplanation:
    """Ask the model for prose, validate it, and fall back safely."""

    try:
        response_text = generate_chat_response(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            response_format=EXPLANATION_RESPONSE_SCHEMA,
        )

        parsed_response = json.loads(response_text)

        if not isinstance(parsed_response, dict):
            raise ValueError(
                "AI response must be a JSON object."
            )

        if set(parsed_response.keys()) != {"explanation"}:
            raise ValueError(
                "AI response must contain only the explanation field."
            )

        explanation = parsed_response["explanation"]

        if not isinstance(explanation, str) or not explanation.strip():
            raise ValueError(
                "AI explanation must be a non-empty string."
            )

        if forbidden and forbidden.search(explanation):
            raise ValueError("AI explanation downplays the findings.")

        explanation_data = {
            "explanation": explanation,
            **deterministic_fields,
        }

        validate_risk_level_consistency(
            explanation_data=explanation_data,
            assessment=assessment,
        )

        validate_finding_claims(
            explanation_data=explanation_data,
            assessment=assessment,
        )

        if intelligence:
            validate_threat_intelligence_claims(
                explanation_data=explanation_data,
                intelligence=intelligence,
            )

        return AIExplanation(
            status="completed",
            model=settings.OLLAMA_MODEL,
            explanation=explanation,
            **deterministic_fields,
            finding_codes=finding_codes,
        )

    except OllamaError:
        logger.exception(
            "Ollama failed while generating the explanation."
        )

    except json.JSONDecodeError:
        logger.exception(
            "Ollama returned invalid JSON for the explanation."
        )

    except ValidationError:
        logger.exception(
            "AI response failed AIExplanation schema validation."
        )

    except (TypeError, ValueError):
        logger.exception(
            "AI response failed the explanation validation."
        )

    return AIExplanation(
        status="unavailable",
        model=settings.OLLAMA_MODEL,
        explanation=(
            "An AI explanation could not be generated. "
            "The deterministic scan findings remain available."
        ),
        **deterministic_fields,
        finding_codes=finding_codes,
    )
