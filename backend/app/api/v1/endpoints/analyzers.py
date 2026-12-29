from pathlib import Path

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    File,
    HTTPException,
    UploadFile,
)
from sqlalchemy.orm import Session

from app.db.dependencies import get_db
from app.repositories.scan_repository import create_investigation
from app.schemas.ai_explanation import pending_explanation
from app.schemas.investigation import (
    EmailAnalysis,
    EmailScanCreate,
    MessageAnalysis,
    MessageScanCreate,
    PhoneScanCreate,
)
from app.schemas.scan import ScanResponse
from app.services.ai.background_tasks import (
    generate_investigation_explanation_task,
)
from app.services.analysis.email_analyzer import analyze_email
from app.services.analysis.email_parser import (
    ParsedEmail,
    parse_eml,
    parse_pasted,
)
from app.services.analysis.message_analyzer import analyze_message
from app.services.analysis.phone_analyzer import (
    PhoneNumberError,
    analyze_phone,
)


router = APIRouter()

MAX_EML_SIZE = 10 * 1024 * 1024


def _save(db, background_tasks, scan_type: str, report, label: str):
    """Persist one investigation and queue its explanation."""

    scan_result = {
        f"{scan_type}_analysis": report.analysis.model_dump(mode="json"),
        "risk_assessment": report.assessment.model_dump(mode="json"),
        "ai_explanation": pending_explanation.model_dump(mode="json"),
    }

    if report.intelligence:
        scan_result["threat_intelligence"] = report.intelligence.model_dump(
            mode="json"
        )

    saved_scan = create_investigation(
        db=db,
        scan_type=scan_type,
        target=label,
        risk_assessment=report.assessment,
        scan_result=scan_result,
        rated=getattr(report, "rated", True),
    )

    background_tasks.add_task(
        generate_investigation_explanation_task,
        saved_scan.id,
        report.assessment,
        report.intelligence,
        scan_type,
    )

    return saved_scan


def _count(number: int, noun: str) -> str:
    return f"{number} {noun}{'' if number == 1 else 's'}"


def _message_label(analysis: MessageAnalysis) -> str:
    """A history label that contains none of the message text."""

    parts = [
        _count(len(analysis.links) + analysis.links_not_checked, "link"),
        _count(len(analysis.phone_numbers), "phone number"),
    ]
    subject = ", ".join(analysis.claimed_organizations[:2])
    prefix = f"Message mentioning {subject}" if subject else "Message"

    return f"{prefix} ({', '.join(parts)})"


@router.post("/message", response_model=ScanResponse)
def create_message_scan(
    request: MessageScanCreate,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
):
    report = analyze_message(request.text)

    return _save(db, background_tasks, "message", report,
                 _message_label(report.analysis))


def _email_label(analysis: EmailAnalysis) -> str:
    """A history label with the sender's domain but no mailbox or subject."""

    domain = analysis.sender.domain or "an unknown sender"
    parts = [
        _count(len(analysis.links) + analysis.links_not_checked, "link"),
        _count(len(analysis.attachments), "attachment"),
    ]

    return f"Email from {domain} ({', '.join(parts)})"


def _scan_email(email: ParsedEmail, db, background_tasks):
    if not (email.body.strip() or email.sender_address or email.attachments):
        raise HTTPException(
            status_code=422,
            detail="No readable email content was found.",
        )

    report = analyze_email(email)

    return _save(db, background_tasks, "email", report,
                 _email_label(report.analysis))


@router.post("/email", response_model=ScanResponse)
def create_email_scan(
    request: EmailScanCreate,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
):
    email = parse_pasted(request.content, request.sender, request.subject)

    return _scan_email(email, db, background_tasks)


@router.post("/email/upload", response_model=ScanResponse)
def upload_email_scan(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
):
    if Path(file.filename or "").suffix.lower() != ".eml":
        raise HTTPException(status_code=415, detail="Upload an .eml file.")

    content = file.file.read(MAX_EML_SIZE + 1)

    if not content:
        raise HTTPException(status_code=400, detail="The file is empty.")

    if len(content) > MAX_EML_SIZE:
        raise HTTPException(
            status_code=413, detail="File size exceeds the 10 MB limit."
        )

    return _scan_email(parse_eml(content), db, background_tasks)


@router.post("/phone", response_model=ScanResponse)
def create_phone_scan(
    request: PhoneScanCreate,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
):
    try:
        report = analyze_phone(
            request.number.strip(),
            request.default_region,
            request.claimed_organization,
            request.call_description,
        )
    except PhoneNumberError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    check = report.analysis.check

    return _save(db, background_tasks, "phone", report,
                 f"Phone {check.number} ({check.number_type})")
