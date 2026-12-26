from pathlib import Path
from typing import Any

from docling.datamodel.base_models import ConversionStatus, InputFormat
from docling.document_converter import DocumentConverter, NativePdfFormatOption
from docling.chunking import HybridChunker


# Use model-free native PDF extraction.
# This works best with text-based (born-digital) PDFs.
converter = DocumentConverter(
    format_options={
        InputFormat.PDF: NativePdfFormatOption(),
    }
)

# Initialize once and reuse across requests.
chunker = HybridChunker()


class DocumentProcessingError(Exception):
    """Raised when Docling cannot process a document."""


def process_document(file_path: Path) -> dict[str, Any]:
    """
    Convert documents and split them into context-aware chunks.
    PDF uses the model-free native pipeline.
    """

    try:
        conversion_result = converter.convert(
            source=file_path,
            raises_on_error=False,
        )

        if conversion_result.status not in (
            ConversionStatus.SUCCESS,
            ConversionStatus.PARTIAL_SUCCESS,
        ):
            errors = [
                getattr(error, "error_message", str(error))
                for error in conversion_result.errors
            ]

            raise DocumentProcessingError(
                f"Document conversion failed: {'; '.join(errors)}"
            )

        document = conversion_result.document
        chunks = []

        for index, chunk in enumerate(chunker.chunk(document)):
            contextualized_text = chunker.contextualize(chunk)

            page_numbers = sorted({
                provenance.page_no
                for item in chunk.meta.doc_items
                for provenance in item.prov
            })

            headings = chunk.meta.headings or []
            captions = chunk.meta.captions or []

            chunks.append({
                "chunk_index": index,
                "text": contextualized_text,
                "raw_text": chunk.text,
                "token_count": chunker.tokenizer.count_tokens(
                    contextualized_text
                ),
                "headings": headings,
                "captions": captions,
                "page_numbers": page_numbers,
                "document_items": [
                    item.self_ref
                    for item in chunk.meta.doc_items
                ],
            })

        return {
            "filename": file_path.name,
            "conversion_status": str(conversion_result.status),
            "total_chunks": len(chunks),
            "chunks": chunks,
        }

    except DocumentProcessingError:
        raise

    except Exception as exc:
        raise DocumentProcessingError(
            f"Unable to process document: {str(exc)}"
        ) from exc
