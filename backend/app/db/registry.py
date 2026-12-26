# Importing models registers their tables with SQLAlchemy metadata.

from app.models import (
    Scan,
    Document,
    DocumentChunk,
)

__all__ = [
    "Scan",
    "Document",
    "DocumentChunk",
]