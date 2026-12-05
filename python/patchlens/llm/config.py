"""Model settings from the [llm] table of the configuration and the environment."""

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from patchlens.config import LLM_SECTION, ConfigError, load_config
from patchlens.errors import PatchLensError

DEFAULT_PROVIDER = "openai"
DEFAULT_TOP = 5
DEFAULT_TIMEOUT_S = 120.0
DEFAULT_RERANK_TOP = 20
DEFAULT_BATCH_SIZE = 10
DEFAULT_PASSES = 5
DEFAULT_REFINE_RATIO = 0.5
_KEYS = {
    "provider": "PATCHLENS_LLM_PROVIDER",
    "base_url": "PATCHLENS_LLM_BASE_URL",
    "model": "PATCHLENS_LLM_MODEL",
    "api_key": "PATCHLENS_LLM_API_KEY",
    "api_key_env": None,
    "top": "PATCHLENS_LLM_TOP",
    "timeout_s": "PATCHLENS_LLM_TIMEOUT_S",
    "rerank_top": "PATCHLENS_LLM_RERANK_TOP",
    "batch_size": "PATCHLENS_LLM_BATCH_SIZE",
    "passes": "PATCHLENS_LLM_PASSES",
    "refine_ratio": "PATCHLENS_LLM_REFINE_RATIO",
}
NOT_CONFIGURED = (
    "No model is configured for --llm. Set base_url and model in the [llm] table "
    "of the configuration file, or set PATCHLENS_LLM_BASE_URL and "
    "PATCHLENS_LLM_MODEL"
)
NOT_CONFIGURED_ZH = (
    "--llm 需要先配置模型：在配置文件的 [llm] 表中设置 base_url 和 model，"
    "或设置环境变量 PATCHLENS_LLM_BASE_URL 和 PATCHLENS_LLM_MODEL"
)


class LLMNotConfigured(PatchLensError):
    """--llm was requested without a model."""

    def __init__(self) -> None:
        super().__init__(NOT_CONFIGURED, exit_code=1)


@dataclass(frozen=True)
class LLMSettings:
    """Where model requests go. The key never appears in repr or previews.

    `top` candidates get hypothesis cards. Reranking orders the first
    `rerank_top` candidates in batches of `batch_size`, repeats each round
    `passes` times, and refines the best `refine_ratio` of each round again.
    A `rerank_top` below 2 turns reranking off.
    """

    model: str
    base_url: str | None = None
    api_key: str | None = field(default=None, repr=False)
    provider: str = DEFAULT_PROVIDER
    top: int = DEFAULT_TOP
    timeout_s: float = DEFAULT_TIMEOUT_S
    rerank_top: int = DEFAULT_RERANK_TOP
    batch_size: int = DEFAULT_BATCH_SIZE
    passes: int = DEFAULT_PASSES
    refine_ratio: float = DEFAULT_REFINE_RATIO


def resolve_llm_settings(
    config: str | Path | Mapping[str, object] | None = None,
) -> LLMSettings:
    """Read model settings, with environment variables over the [llm] table."""
    try:
        raw, _ = load_config(config)
        table = raw.get(LLM_SECTION, {})
        if not isinstance(table, Mapping):
            raise ConfigError("llm must be a configuration table")
        unknown = sorted(repr(key) for key in table if key not in _KEYS)
        if unknown:
            raise ConfigError(f"Unknown llm settings: {', '.join(unknown)}")
        values: dict[str, object] = {}
        for key, variable in _KEYS.items():
            if variable is not None and os.environ.get(variable, "").strip():
                values[key] = os.environ[variable].strip()
            elif key in table:
                values[key] = table[key]
        return _settings(values)
    except ConfigError as error:
        raise PatchLensError(str(error), exit_code=1) from error


def _settings(values: dict[str, object]) -> LLMSettings:
    provider = _text(values.get("provider", DEFAULT_PROVIDER), "llm.provider")
    model = values.get("model")
    base_url = values.get("base_url")
    if model is None or (provider == DEFAULT_PROVIDER and base_url is None):
        raise LLMNotConfigured()
    if base_url is not None:
        base_url = _text(base_url, "llm.base_url")
        parts = urlsplit(base_url)
        if parts.scheme not in ("http", "https") or not parts.netloc:
            raise ConfigError("llm.base_url must be an http or https URL")
    api_key = values.get("api_key")
    if "api_key_env" in values:
        name = _text(values["api_key_env"], "llm.api_key_env")
        if api_key is None:
            api_key = os.environ.get(name)
            if not api_key:
                raise ConfigError(f"llm.api_key_env names {name}, which is not set")
    return LLMSettings(
        model=_text(model, "llm.model"),
        base_url=base_url,
        api_key=None if api_key is None else _text(api_key, "llm.api_key"),
        provider=provider,
        top=int(_number(values.get("top", DEFAULT_TOP), "llm.top", integer=True)),
        timeout_s=_number(values.get("timeout_s", DEFAULT_TIMEOUT_S), "llm.timeout_s"),
        rerank_top=int(
            _number(
                values.get("rerank_top", DEFAULT_RERANK_TOP),
                "llm.rerank_top",
                integer=True,
                zero=True,
            )
        ),
        batch_size=_batch_size(values.get("batch_size", DEFAULT_BATCH_SIZE)),
        passes=int(
            _number(values.get("passes", DEFAULT_PASSES), "llm.passes", integer=True)
        ),
        refine_ratio=_ratio(values.get("refine_ratio", DEFAULT_REFINE_RATIO)),
    )


def _batch_size(value: object) -> int:
    size = int(_number(value, "llm.batch_size", integer=True))
    if size < 2:
        raise ConfigError("llm.batch_size must be at least 2")
    return size


def _ratio(value: object) -> float:
    ratio = _number(value, "llm.refine_ratio", zero=True)
    if ratio >= 1:
        raise ConfigError("llm.refine_ratio must be at least 0 and below 1")
    return float(ratio)


def _text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{label} must be a nonempty string")
    return value.strip()


def _number(
    value: object, label: str, *, integer: bool = False, zero: bool = False
) -> float:
    if isinstance(value, str):
        try:
            value = int(value) if integer else float(value)
        except ValueError as error:
            raise ConfigError(f"{label} must be a number") from error
    if (
        isinstance(value, bool)
        or not isinstance(value, int | float)
        or (integer and not isinstance(value, int))
        or not (0 <= value if zero else 0 < value)
        or not value < float("inf")
    ):
        kind = "integer" if integer else "number"
        kind = f"a {'nonnegative' if zero else 'positive'} {kind}"
        raise ConfigError(f"{label} must be {kind}")
    return value
