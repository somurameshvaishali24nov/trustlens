
from fastapi import APIRouter

from app.api.v1.endpoints import analyzers, documents, health, scans
from app.api.v1.endpoints import rag


api_router = APIRouter()

api_router.include_router(
    health.router,
    tags=["Health"],
)

api_router.include_router(
    scans.router,
    prefix="/scans",
    tags=["Scans"],
)

api_router.include_router(
    analyzers.router,
    prefix="/scans",
    tags=["Analyzers"],
)

api_router.include_router(
    rag.router,
    prefix="/rag",
    tags=["RAG"],
)

api_router.include_router(
    documents.router,
    prefix="/documents",
    tags=["Documents"],
)
