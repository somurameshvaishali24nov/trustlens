from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.scan import Scan
from app.schemas.risk import RiskAssessment
from app.schemas.scan import ScanCreate
from app.schemas.url_scan import URLScanResult
from app.schemas.threat_intelligence import ThreatIntelResult
from app.schemas.ai_explanation import AIExplanation


def create_scan(
    db: Session,
    scan_data: ScanCreate,
    scan_result: URLScanResult,
    risk_assessment: RiskAssessment,
    threat_intelligence: ThreatIntelResult,
    ai_explanation: AIExplanation,
) -> Scan:
    scan = Scan(
        target=scan_data.target,
        normalized_url=scan_result.normalized_url,
        scan_type=scan_data.scan_type,
        status="completed",
        risk_score=risk_assessment.score,
        risk_level=risk_assessment.level,
        summary=risk_assessment.summary,
        scan_result={
            "url_scan": scan_result.model_dump(mode="json"),
            "risk_assessment": risk_assessment.model_dump(mode="json"),
            "threat_intelligence": threat_intelligence.model_dump(mode="json"),
            "ai_explanation": ai_explanation.model_dump(mode="json"),
        },
    )

    db.add(scan)
    db.commit()
    db.refresh(scan)

    return scan


def get_scans(db: Session) -> list[Scan]:
    statement = select(Scan).order_by(Scan.created_at.desc())

    return list(db.scalars(statement).all())


def update_scan_ai_explanation(
    db: Session,
    scan_id: int,
    ai_explanation: AIExplanation,
) -> Scan | None:
    scan = db.get(Scan, scan_id)

    if scan is None:
        return None

    updated_result = dict(scan.scan_result or {})

    updated_result["ai_explanation"] = (
        ai_explanation.model_dump(mode="json")
    )

    scan.scan_result = updated_result

    db.add(scan)
    db.commit()
    db.refresh(scan)

    return scan



def get_scan_by_id(db: Session, scan_id: int) -> Scan | None:
    return db.get(Scan, scan_id)


def create_investigation(
    db: Session,
    scan_type: str,
    target: str,
    risk_assessment: RiskAssessment,
    scan_result: dict,
    rated: bool = True,
) -> Scan:
    """Save a non-URL scan. The caller must not pass raw submitted content."""

    scan = Scan(
        target=target[:2048],
        scan_type=scan_type,
        status="completed",
        risk_score=risk_assessment.score if rated else None,
        risk_level=risk_assessment.level if rated else None,
        summary=risk_assessment.summary,
        scan_result=scan_result,
    )

    db.add(scan)
    db.commit()
    db.refresh(scan)

    return scan
