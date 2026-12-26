
from pathlib import Path
from tempfile import NamedTemporaryFile

from fastapi import FastAPI, File, HTTPException, UploadFile

from app.services.document_processor import (
    DocumentProcessingError,
    process_document,
)


app = FastAPI(
    title="TrustLens Document Ingestion Service",
    description="Document processing and RAG ingestion using Docling",
    version="1.0.0",
)


MAX_FILE_SIZE = 20 * 1024 * 1024  # 20 MB

SUPPORTED_EXTENSIONS = {
    ".pdf",
    ".docx",
    ".pptx",
    ".xlsx",
    ".html",
    ".htm",
    ".md",
    ".txt",
}


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "docling",
    }


@app.post("/documents/ingest")
async def ingest_document(file: UploadFile = File(...)):
    """
    Upload a document, convert it using Docling,
    and return HybridChunker-generated chunks.
    """

    if not file.filename:
        raise HTTPException(
            status_code=400,
            detail="A filename is required.",
        )

    extension = Path(file.filename).suffix.lower()

    if extension not in SUPPORTED_EXTENSIONS:
        raise HTTPException(
            status_code=415,
            detail=f"Unsupported file format: {extension}",
        )

    temporary_path = None

    try:
        content = await file.read(MAX_FILE_SIZE + 1)

        if not content:
            raise HTTPException(
                status_code=400,
                detail="The uploaded file is empty.",
            )

        if len(content) > MAX_FILE_SIZE:
            raise HTTPException(
                status_code=413,
                detail="File size exceeds the 20 MB limit.",
            )

        with NamedTemporaryFile(
            suffix=extension,
            delete=False,
        ) as temporary_file:
            temporary_file.write(content)
            temporary_path = Path(temporary_file.name)

        result = process_document(temporary_path)

        return {
            "status": "success",
            "message": "Document processed successfully.",
            "document": result,
        }

    except DocumentProcessingError as exc:
        raise HTTPException(
            status_code=422,
            detail=str(exc),
        ) from exc

    finally:
        if temporary_path and temporary_path.exists():
            temporary_path.unlink()

        await file.close()
