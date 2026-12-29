
import logging
from collections.abc import Callable

from sqlalchemy.orm import Session

from app.db.session import SessionLocal
from app.repositories.scan_repository import update_scan_ai_explanation
from app.schemas.ai_explanation import AIExplanation
from app.schemas.risk import RiskAssessment
from app.schemas.threat_intelligence import ThreatIntelResult
from app.schemas.url_scan import URLScanResult
from app.services.ai.explanation_service import (
    explain_investigation,
    explain_url_scan,
)


logger = logging.getLogger(__name__)


def generate_ai_explanation_task(
    scan_id: int,
    scan_result: URLScanResult,
    assessment: RiskAssessment,
    intelligence: ThreatIntelResult,
) -> None:
    _run_explanation_task(
        scan_id,
        lambda: explain_url_scan(scan_result, assessment, intelligence),
    )


def generate_investigation_explanation_task(
    scan_id: int,
    assessment: RiskAssessment,
    intelligence: ThreatIntelResult | None,
    subject: str,
) -> None:
    _run_explanation_task(
        scan_id,
        lambda: explain_investigation(assessment, intelligence, subject),
    )


def _run_explanation_task(
    scan_id: int,
    explain: Callable[[], AIExplanation],
) -> None:
    db: Session | None = None

    # Temporary diagnostic: confirms the task actually starts.
    print(f"[TrustLens] Background task started for scan_id={scan_id}", flush=True)

    try:
        db = SessionLocal()

        logger.info("Starting AI explanation for scan_id=%s", scan_id)
        print(f"[TrustLens] Calling AI explanation for scan_id={scan_id}", flush=True)

        ai_explanation = explain()

        print(
            f"[TrustLens] AI returned status={ai_explanation.status} "
            f"for scan_id={scan_id}",
            flush=True,
        )

        update_scan_ai_explanation(
            db=db,
            scan_id=scan_id,
            ai_explanation=ai_explanation,
        )

        logger.info(
            "AI explanation finished for scan_id=%s with status=%s",
            scan_id,
            ai_explanation.status,
        )

        print(f"[TrustLens] Database updated for scan_id={scan_id}", flush=True)

    except Exception:
        logger.exception(
            "Unexpected AI background task failure for scan_id=%s",
            scan_id,
        )

        if db is not None:
            db.rollback()

            fallback = AIExplanation(
                status="unavailable",
                model=None,
                explanation=(
                    "An AI explanation could not be generated. "
                    "The deterministic risk assessment remains available."
                ),
                limitations=[
                    "The background AI processing task encountered an unexpected error."
                ],
            )

            try:
                update_scan_ai_explanation(
                    db=db,
                    scan_id=scan_id,
                    ai_explanation=fallback,
                )
            except Exception:
                db.rollback()
                logger.exception(
                    "Could not persist AI failure status for scan_id=%s",
                    scan_id,
                )

    finally:
        if db is not None:
            db.close()
