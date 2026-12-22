"""Domain-Locked AI Civic Chatbot API (Guardrails #3, #9, #10)."""

from __future__ import annotations

from fastapi import APIRouter, Depends

from app.core.security import enforce_rate_limit
from app.schemas import ChatRequest, ChatbotStructuredResponse
from app.services.ai_service import answer_civic_chat

router = APIRouter(prefix="/api/ai", tags=["ai"])


@router.post(
    "/chat",
    response_model=ChatbotStructuredResponse,
    dependencies=[Depends(enforce_rate_limit("ai_chat", max_requests=20, window_seconds=60))],
)
def civic_chatbot(payload: ChatRequest):
    """Read-only domain-locked AI assistant for NagarMitra portal questions only."""
    return answer_civic_chat(payload.message)
