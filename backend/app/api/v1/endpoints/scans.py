from sqlalchemy.orm import Session

from app.db.dependencies import get_db
from app.repositories import scan_repository
from app.schemas.scan import ScanCreate, ScanResponse
from app.services.scanner.url_scanner import scan_url
from app.services.scanner.url_validator import URLValidationError
from app.services.risk_engine.url_risk import (
    apply_threat_intelligence,
    assess_url_risk,
)
from app.services.threat_intelligence.urlhaus import check_urlhaus
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, status
from app.schemas.ai_explanation import AIExplanation
from app.services.ai.background_tasks import (
    generate_ai_explanation_task,
)
from app.repositories.scan_repository import create_scan

router = APIRouter()


@router.post("/", response_model=ScanResponse)
def create_new_scan(
    scan_data: ScanCreate,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
):
    if scan_data.scan_type != "url":
        raise HTTPException(
            status_code=400,
            detail="Only URL scanning is currently supported.",
        )

    try:
        scan_result = scan_url(scan_data.target)

        risk_assessment = assess_url_risk(scan_result)

        threat_intelligence = check_urlhaus(
            scan_result.normalized_url
        )

        risk_assessment = apply_threat_intelligence(
            risk_assessment,
            threat_intelligence,
        )

        pending_explanation = AIExplanation(
            status="pending",
            model=None,
            explanation="AI explanation is being generated.",
            key_observations=[],
            recommended_actions=[],
            limitations=[],
            finding_codes=[],
        )

        saved_scan = create_scan(
            db=db,
            scan_data=scan_data,
            scan_result=scan_result,
            risk_assessment=risk_assessment,
            threat_intelligence=threat_intelligence,
            ai_explanation=pending_explanation,
        )

        background_tasks.add_task(
            generate_ai_explanation_task,
            saved_scan.id,
            scan_result,
            risk_assessment,
            threat_intelligence,
        )

        return saved_scan

    except URLValidationError as exc:
        raise HTTPException(
            status_code=422,
            detail=str(exc),
        ) from exc



@router.get("/", response_model=list[ScanResponse])
def list_scans(db: Session = Depends(get_db)):
    return scan_repository.get_scans(db)



@router.get("/{scan_id}", response_model=ScanResponse)
def get_scan(
    scan_id: int,
    db: Session = Depends(get_db),
):
    scan = scan_repository.get_scan_by_id(db, scan_id)

    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan with ID {scan_id} was not found.",
        )

    return scan
