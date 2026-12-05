"""Send requests to an OpenAI-compatible service or a provider plugin."""

import json
from collections.abc import Callable, Mapping, Sequence
from importlib.metadata import entry_points
from typing import Any, Protocol

from patchlens.errors import PatchLensError
from patchlens.llm._cards import InvalidResponse
from patchlens.llm.config import DEFAULT_PROVIDER, LLMSettings

ENTRY_POINT_GROUP = "patchlens.llm"
_INSTALL_HINT = "Install the model extra: pip install 'patchlens[llm]'"
# Headers the client may send. Others, such as the OpenAI-Organization header that
# the SDK fills from OPENAI_ORG_ID, never reach a configured endpoint.
_HEADERS = frozenset(
    {
        "host",
        "accept",
        "accept-encoding",
        "connection",
        "content-type",
        "content-length",
        "user-agent",
    }
)


class Provider(Protocol):
    """A model service. `complete` returns the JSON object the model answered."""

    def complete(
        self, messages: Sequence[Mapping[str, str]], json_schema: Mapping[str, object]
    ) -> dict[str, Any]: ...


ProviderFactory = Callable[[LLMSettings], Provider]


class OpenAICompatible:
    """Chat completions with structured output, at the configured base URL only."""

    def __init__(self, settings: LLMSettings, *, http_client: Any = None) -> None:
        try:
            import openai
        except ImportError as error:
            raise PatchLensError(_INSTALL_HINT, exit_code=1) from error
        if settings.base_url is None:
            raise PatchLensError("llm.base_url is required", exit_code=1)
        self._openai = openai
        self._settings = settings
        # Model names the service reported, which can carry a version.
        self.served_models: set[str] = set()
        key = settings.api_key

        def scrub(request: Any) -> None:
            for name in list(request.headers):
                lower = name.lower()
                if lower not in _HEADERS and not lower.startswith("x-stainless-"):
                    del request.headers[name]
            if key is not None:
                request.headers["Authorization"] = f"Bearer {key}"

        if http_client is None:
            http_client = openai.DefaultHttpxClient()
        hooks = http_client.event_hooks
        http_client.event_hooks = {**hooks, "request": [*hooks["request"], scrub]}
        self._client = openai.OpenAI(
            base_url=settings.base_url,
            # The SDK requires a key. A local service without one gets no
            # Authorization header, because the hook above removes it.
            api_key=key or "unused",
            timeout=settings.timeout_s,
            max_retries=0,
            http_client=http_client,
        )

    def complete(
        self, messages: Sequence[Mapping[str, str]], json_schema: Mapping[str, object]
    ) -> dict[str, Any]:
        openai = self._openai
        where = self._settings.base_url
        # The schema's title names the response format and is not sent itself.
        schema = dict(json_schema)
        name = str(schema.pop("title", None) or "patchlens_response")
        # Untyped, so that plain role and content mappings are accepted.
        completions: Any = self._client.chat.completions
        try:
            response = completions.create(
                model=self._settings.model,
                messages=[dict(message) for message in messages],
                temperature=0,
                response_format={
                    "type": "json_schema",
                    "json_schema": {"name": name, "strict": True, "schema": schema},
                },
            )
        except openai.APITimeoutError as error:
            raise PatchLensError(
                f"The model at {where} did not answer within "
                f"{self._settings.timeout_s:g} s",
                exit_code=4,
            ) from error
        except openai.APIConnectionError as error:
            raise PatchLensError(
                f"Could not reach the model at {where}: {error}", exit_code=4
            ) from error
        except openai.APIStatusError as error:
            code = 1 if error.status_code in (401, 403) else 4
            raise PatchLensError(
                f"The model at {where} answered HTTP {error.status_code}: "
                f"{_brief(error.message)}",
                exit_code=code,
            ) from error
        except openai.OpenAIError as error:
            raise PatchLensError(
                f"The model request failed: {_brief(str(error))}", exit_code=4
            ) from error
        if isinstance(response.model, str) and response.model:
            self.served_models.add(response.model)
        if not response.choices:
            raise InvalidResponse("the response has no choices")
        choice = response.choices[0]
        refusal = getattr(choice.message, "refusal", None)
        if refusal:
            raise InvalidResponse(f"the model refused: {_brief(str(refusal))}")
        if choice.finish_reason == "length":
            raise InvalidResponse("the answer was cut off at the token limit")
        return parse_answer(choice.message.content)


def parse_answer(content: object) -> dict[str, Any]:
    """Read a JSON object from a model's text answer."""
    if not isinstance(content, str) or not content.strip():
        raise InvalidResponse("the answer is empty")
    text = content.strip()
    # Some local servers wrap structured output in a Markdown code fence.
    if text.startswith("```") and text.endswith("```"):
        text = text.strip("`").removeprefix("json").strip()
    try:
        value = json.loads(text)
    except (ValueError, RecursionError) as error:
        raise InvalidResponse("the answer is not JSON") from error
    if not isinstance(value, dict):
        raise InvalidResponse("the answer is not a JSON object")
    return value


def _brief(text: str, limit: int = 300) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def make_provider(settings: LLMSettings) -> Provider:
    """Build the configured provider: built-in "openai" or a plugin entry point."""
    if settings.provider == DEFAULT_PROVIDER:
        return OpenAICompatible(settings)
    found = [
        point
        for point in entry_points(group=ENTRY_POINT_GROUP)
        if point.name == settings.provider
    ]
    if not found:
        raise PatchLensError(
            f"Unknown LLM provider {settings.provider!r}. Use openai or install a "
            f"plugin that registers it in the {ENTRY_POINT_GROUP} entry point group",
            exit_code=1,
        )
    try:
        factory = found[0].load()
        provider = factory(settings)
    except PatchLensError:
        raise
    except Exception as error:
        raise PatchLensError(
            f"Could not load LLM provider {settings.provider!r}: {error}", exit_code=1
        ) from error
    if not callable(getattr(provider, "complete", None)):
        raise PatchLensError(
            f"LLM provider {settings.provider!r} has no complete method", exit_code=1
        )
    return provider  # type: ignore[no-any-return]
