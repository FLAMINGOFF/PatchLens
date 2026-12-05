"""Optional model explanations: hypothesis cards for a session's top candidates.

Requests carry only the advisory summary, the rule hits and the pseudocode diff of
each top candidate. Every cited address and line is checked before a card is saved.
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
    pending_requests,
    plan_requests,
    read_hypotheses,
)
from patchlens.llm._prompt import LLMRequest
from patchlens.llm._provider import OpenAICompatible, Provider, make_provider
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
    "explain",
    "make_provider",
    "pending_requests",
    "plan_requests",
    "read_hypotheses",
    "resolve_llm_settings",
    "validate_card",
]
