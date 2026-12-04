"""Load the confidence and scoring weights shipped with PatchLens."""

import json
import math
from collections.abc import Mapping
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Any

from patchlens.errors import PatchLensError

SCHEMA = "patchlens.weights/v1"
DEFAULT_PATH = Path(__file__).with_name("data") / "weights.json"
# Logistic confidence: one intercept per matching stage, then three slopes.
STAGES = (
    "plugin",
    "anchor_name",
    "anchor_hash",
    "anchor_ref",
    "propagation",
    "assignment",
)
CONFIDENCE_KEYS = (*STAGES, "similarity", "margin", "neighbor_agreement")
# Score terms other than rules, whose weights live in the rule files.
SCORING_KEYS = ("magnitude", "reach", "advisory", "noise")


@dataclass(frozen=True, slots=True)
class Weights:
    """Coefficients for match confidence and candidate scoring."""

    confidence: dict[str, float]
    scoring: dict[str, float]
    source: str
    fit: dict[str, Any] | None = None

    def to_json(self) -> dict[str, Any]:
        return {
            "schema": SCHEMA,
            "source": self.source,
            "confidence": dict(sorted(self.confidence.items())),
            "scoring": dict(sorted(self.scoring.items())),
            "fit": self.fit,
        }


def parse_weights(data: object, label: str = "weights") -> Weights:
    """Validate a `patchlens.weights/v1` object."""
    if not isinstance(data, Mapping) or data.get("schema") != SCHEMA:
        raise _invalid(label, f"expected a {SCHEMA} object")
    unknown = set(data) - {"schema", "source", "confidence", "scoring", "fit"}
    if unknown:
        raise _invalid(label, f"unknown fields {', '.join(sorted(unknown))}")
    source = data.get("source")
    if source not in ("manual", "fit"):
        raise _invalid(label, "source must be manual or fit")
    fit = data.get("fit")
    if fit is not None and not isinstance(fit, Mapping):
        raise _invalid(label, "fit must be an object or null")
    return Weights(
        confidence=_numbers(data.get("confidence"), CONFIDENCE_KEYS, label, unit=False),
        scoring=_numbers(data.get("scoring"), SCORING_KEYS, label, unit=True),
        source=source,
        fit=dict(fit) if fit is not None else None,
    )


def load_weights(path: str | Path | None = None) -> Weights:
    """Read a weights file, by default the one shipped with this version."""
    if path is None:
        return _default()
    return _read(Path(path).expanduser())


@cache
def _default() -> Weights:
    return _read(DEFAULT_PATH)


def _read(path: Path) -> Weights:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as error:
        raise PatchLensError(
            f"Cannot read weights {path}: {error}", exit_code=2
        ) from error
    except (UnicodeDecodeError, ValueError, RecursionError) as error:
        raise _invalid(str(path), f"not valid JSON: {error}") from error
    return parse_weights(data, str(path))


def _numbers(
    value: object, keys: tuple[str, ...], label: str, *, unit: bool
) -> dict[str, float]:
    if not isinstance(value, Mapping) or set(value) != set(keys):
        raise _invalid(label, f"expected the keys {', '.join(keys)}")
    result = {}
    for key in keys:
        number = value[key]
        if (
            isinstance(number, bool)
            or not isinstance(number, (int, float))
            or not math.isfinite(number)
            or (unit and not 0.0 <= number <= 1.0)
        ):
            bound = "between 0 and 1" if unit else "finite"
            raise _invalid(label, f"{key} must be a number {bound}")
        result[key] = float(number)
    return result


def _invalid(label: str, detail: str) -> PatchLensError:
    return PatchLensError(f"Invalid weights {label}: {detail}", exit_code=2)
