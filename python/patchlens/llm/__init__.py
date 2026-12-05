"""Optional model assistance: reranking and hypothesis cards for top candidates.

Requests carry only the advisory summary, the rule hits and the pseudocode diff of
top candidates. Every cited address and line is checked before a card is saved.
"""

from patchlens.llm._cards import (
    Card,
    Claim,
    Discarded,
    Evidence,
    InvalidResponse,
    validate_card,
)
from patchlens.llm._explain import (
    Explanation,
    Failure,
    Hypothesis,
    explain,
    llm_order,
    pending_requests,
    plan_requests,
    read_hypotheses,
)
from patchlens.llm._prompt import LLMRequest
from patchlens.llm._provider import OpenAICompatible, Provider, make_provider
from patchlens.llm._rerank import (
    Reranking,
    RerankRequest,
    rerank,
    rerank_requests,
    stored_reranking,
)
from patchlens.llm.config import (
    LLMNotConfigured,
    LLMSettings,
    resolve_llm_settings,
)

__all__ = [
    "Card",
    "Claim",
    "Discarded",
    "Evidence",
    "Explanation",
    "Failure",
    "Hypothesis",
    "InvalidResponse",
    "LLMNotConfigured",
    "LLMRequest",
    "LLMSettings",
    "OpenAICompatible",
    "Provider",
    "RerankRequest",
    "Reranking",
    "explain",
    "llm_order",
    "make_provider",
    "pending_requests",
    "plan_requests",
    "read_hypotheses",
    "rerank",
    "rerank_requests",
    "resolve_llm_settings",
    "stored_reranking",
    "validate_card",
]
