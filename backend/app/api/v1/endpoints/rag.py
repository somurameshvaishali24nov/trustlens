
import logging

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.db.dependencies import get_db
from app.schemas.retrieval import (
    RetrievalRequest,
    RetrievalResponse,
)
from app.schemas.rag_answer import (
    RAGAnswerRequest,
    RAGAnswerResponse,
)
from app.services.rag.retrieval_service import (
    RetrievalError,
    retrieve_relevant_chunks,
)
from app.services.ai.generation_service import (
    GenerationError,
    generate_grounded_answer,
)

logger = logging.getLogger(__name__)

router = APIRouter()


@router.post(
    "/retrieve",
    response_model=RetrievalResponse,
)
def retrieve_knowledge(
    request: RetrievalRequest,
    db: Session = Depends(get_db),
):
    try:
        results = retrieve_relevant_chunks(
            db=db,
            query=request.query,
            limit=request.limit,
            document_id=request.document_id,
        )

        return RetrievalResponse(
            query=request.query,
            total_results=len(results),
            results=results,
        )

    except ValueError as exc:
        raise HTTPException(
            status_code=422,
            detail=str(exc),
        ) from exc

    except RetrievalError as exc:
        logger.exception("Knowledge retrieval failed.")

        raise HTTPException(
            status_code=502,
            detail="Knowledge retrieval is temporarily unavailable.",
        ) from exc


@router.post(
    "/answer",
    response_model=RAGAnswerResponse,
)
def answer_question(
    request: RAGAnswerRequest,
    db: Session = Depends(get_db),
):
    """
    Retrieve relevant knowledge and generate a grounded answer.
    """

    try:
        # Step 1: Retrieve relevant evidence.
        retrieved_chunks = retrieve_relevant_chunks(
            db=db,
            query=request.question,
            limit=request.limit,
            document_id=request.document_id,
        )

        if not retrieved_chunks:
            raise HTTPException(
                status_code=404,
                detail="No relevant evidence was found for this question.",
            )

        # Step 2: Generate and validate the grounded answer.
        answer = generate_grounded_answer(
            question=request.question,
            retrieved_chunks=retrieved_chunks,
        )

        # Step 3: Return the structured response.
        return RAGAnswerResponse(
            question=request.question,
            total_evidence_chunks=len(retrieved_chunks),
            answer=answer,
        )

    except HTTPException:
        raise

    except ValueError as exc:
        raise HTTPException(
            status_code=422,
            detail=str(exc),
        ) from exc

    except RetrievalError as exc:
        logger.exception("RAG answer retrieval failed.")

        raise HTTPException(
            status_code=502,
            detail="Knowledge retrieval is temporarily unavailable.",
        ) from exc

    except GenerationError as exc:
        logger.exception("RAG answer generation failed.")

        raise HTTPException(
            status_code=502,
            detail="Answer generation is temporarily unavailable.",
        ) from exc
