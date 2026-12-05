"""Benchmark the native PatchLens workflow on generated synthetic pairs."""

import json
import math
import os
import signal
import sqlite3
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter
from typing import Any

from patchlens.api import diff_files
from patchlens.backends.base import BackendError
from patchlens.bench.metrics import Match, measure
from patchlens.bench.runner import BenchmarkResult
from patchlens.bench.synth import SyntheticPair
from patchlens.config import Settings, resolve_settings
from patchlens.errors import PatchLensError
from patchlens.llm.config import LLMSettings
from patchlens.session import _read_database
from patchlens.weights import SCORING_KEYS, STAGES


@dataclass(frozen=True, slots=True)
class _Observation:
    matches: list[Match]
    ranking: list[tuple[int | None, int | None]]
    features: dict[str, list[dict[str, Any]]] | None = None
    llm: dict[str, Any] | None = None


@dataclass
class LLMUsage:
    """What a benchmark run with model reranking sent and which model answered."""

    calls: int = 0
    served_models: set[str] = field(default_factory=set)
    failed_cases: list[str] = field(default_factory=list)


def run_patchlens(
    pairs: Sequence[SyntheticPair],
    *,
    timeout_s: float,
    settings: Settings | None = None,
    features: list[dict[str, Any]] | None = None,
    llm: LLMSettings | None = None,
    usage: LLMUsage | None = None,
) -> list[BenchmarkResult]:
    """Run comparison and triage with a per-pair wall deadline and a shared export cache.

    With `features`, append labeled rows for weight fitting: the unweighted score
    terms of each candidate and the confidence inputs of each match in scope.
    With `llm`, the model reranks each case's top candidates and the Top-k
    metrics use its order; `usage` collects the calls and the model names.
    A case whose reranking fails keeps the deterministic order.
    """
    if not math.isfinite(timeout_s) or timeout_s <= 0:
        raise ValueError("Benchmark timeout must be finite and positive")
    if settings is None:
        settings = resolve_settings()
    analysis_timeout = min(settings.analysis_timeout_s, math.ceil(timeout_s))
    results: list[BenchmarkResult] = []
    with TemporaryDirectory(prefix="patchlens-bench-") as scratch:
        for index, pair in enumerate(pairs):
            output = Path(scratch) / str(index) / "comparison.pldb"
            case_settings = replace(
                settings,
                analysis_timeout_s=analysis_timeout,
                symbols="none" if pair.symbols == "stripped" else settings.symbols,
            )
            start = perf_counter()
            try:
                observation = _run(
                    pair.old,
                    pair.new,
                    output,
                    case_settings,
                    timeout_s,
                    features=features is not None,
                    llm=llm,
                )
            except BackendError as error:
                raise BackendError(
                    f"{pair.case_id} ({pair.target}, {pair.symbols}): {error}",
                    exit_code=error.exit_code,
                ) from error
            elapsed = perf_counter() - start
            if usage is not None and observation.llm is not None:
                usage.calls += observation.llm.get("calls", 0)
                usage.served_models.update(observation.llm.get("served_models", ()))
                if "failed" in observation.llm:
                    usage.failed_cases.append(pair.case_id)
            if features is not None:
                features.extend(_labeled_features(pair, observation))
            metrics = measure(
                [
                    match
                    for match in observation.matches
                    if _in_scope(pair, match.old_rva, match.new_rva)
                ],
                pair.expected,
                pair.fixed_new,
                ranked_new=[
                    new for old, new in observation.ranking if _in_scope(pair, old, new)
                ],
            )
            results.append(
                BenchmarkResult(
                    pair.case_id, pair.target, pair.symbols, metrics, elapsed
                )
            )
    return results


def _in_scope(pair: SyntheticPair, old: int | None, new: int | None) -> bool:
    return (old is not None and old in pair.old_labels) or (
        new is not None and new in pair.new_labels
    )


def _labeled_features(
    pair: SyntheticPair, observation: _Observation
) -> list[dict[str, Any]]:
    """Label the rows in the benchmark scope with the reference fixes and pairs."""
    if observation.features is None:
        raise ValueError("The PatchLens worker returned no features")
    source = {"case": pair.case_id, "target": pair.target, "symbols": pair.symbols}
    rows: list[dict[str, Any]] = []
    for row in observation.features["candidates"]:
        old, new = _rva(row["old_rva"]), _rva(row["new_rva"])
        if not _in_scope(pair, old, new):
            continue
        match_id = row["match_id"]
        if isinstance(match_id, bool) or not isinstance(match_id, int):
            raise ValueError("Invalid PatchLens benchmark match ID")
        terms = {key: _unit(row[key]) for key in SCORING_KEYS}
        rows.append(
            {
                "kind": "candidate",
                **source,
                "match_id": match_id,
                "old_rva": old,
                "new_rva": new,
                "label": new is not None and new in pair.fixed_new,
                "rules": _number(row["rules"], minimum=0.0),
                "terms": terms,
            }
        )
    for row in observation.features["matches"]:
        old, new = _rva(row["old_rva"]), _rva(row["new_rva"])
        if old is None or new is None or not _in_scope(pair, old, new):
            continue
        if row["stage"] not in STAGES:
            raise ValueError("Invalid PatchLens benchmark match stage")
        rows.append(
            {
                "kind": "match",
                **source,
                "old_rva": old,
                "new_rva": new,
                "label": (old, new) in pair.expected,
                "stage": row["stage"],
                "similarity": _unit(row["similarity"]),
                "margin": _number(row["margin"], minimum=-1.0, maximum=1.0),
                "neighbor_agreement": _unit(row["neighbor_agreement"]),
            }
        )
    return rows


def _number(
    value: object, *, minimum: float = -math.inf, maximum: float = math.inf
) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or not minimum <= value <= maximum
    ):
        raise ValueError("Invalid PatchLens benchmark feature")
    return float(value)


def _unit(value: object) -> float:
    # Allow rounding just above 1 in products of unit factors.
    return min(1.0, _number(value, minimum=0.0, maximum=1.0 + 1e-9))


def _run(
    old: Path,
    new: Path,
    output: Path,
    settings: Settings,
    timeout_s: float,
    *,
    features: bool = False,
    llm: LLMSettings | None = None,
) -> _Observation:
    deadline = perf_counter() + timeout_s
    command = [
        sys.executable,
        "-m",
        "patchlens.bench.patchlens",
        str(old),
        str(new),
        str(output),
        *(["--features"] if features else []),
    ]
    # The worker reads the settings, including any model key, from its stdin.
    config = json.dumps(
        {**asdict(settings), "llm": None if llm is None else asdict(llm)},
        default=os.fspath,
        allow_nan=False,
    )
    with subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        start_new_session=sys.platform != "win32",
    ) as worker:
        try:
            stdout, stderr = worker.communicate(
                config, timeout=max(0.0, deadline - perf_counter())
            )
        except subprocess.TimeoutExpired as error:
            _terminate(worker)
            raise BackendError(
                f"PatchLens comparison timed out after {timeout_s:g} seconds"
            ) from error
        except KeyboardInterrupt:
            _terminate(worker)
            raise
    if worker.returncode:
        details = (
            stderr.strip()[-4000:] or f"worker exited with status {worker.returncode}"
        )
        code = worker.returncode if worker.returncode in (1, 2, 3, 4, 5, 10) else 10
        raise BackendError(details, exit_code=code)
    return _decode(stdout)


def _terminate(worker: subprocess.Popen[str]) -> None:
    if sys.platform != "win32":
        # Ghidra children inherit the benchmark worker's private process group.
        try:
            os.killpg(worker.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    else:
        try:
            subprocess.run(
                ["taskkill", "/pid", str(worker.pid), "/t", "/f"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            pass
        if worker.poll() is None:
            worker.kill()
    worker.communicate()


def _decode(stdout: str) -> _Observation:
    response = json.loads(stdout)
    if not isinstance(response, dict) or not all(
        isinstance(response.get(field), list) for field in ("matches", "ranking")
    ):
        raise ValueError("Invalid PatchLens benchmark response")
    matches: list[Match] = []
    for row in response["matches"]:
        if not isinstance(row, list) or len(row) != 3:
            raise ValueError("Invalid PatchLens benchmark match")
        old, new, similarity = row
        if (
            _rva(old) is None
            or _rva(new) is None
            or type(similarity) not in (int, float)
            or not 0.0 <= similarity <= 1.0
        ):
            raise ValueError("Invalid PatchLens benchmark match")
        matches.append(Match(old, new, similarity))
    ranking: list[tuple[int | None, int | None]] = []
    for row in response["ranking"]:
        if not isinstance(row, list) or len(row) != 2:
            raise ValueError("Invalid PatchLens benchmark ranking row")
        old, new = (_rva(value) for value in row)
        if old is None and new is None:
            raise ValueError("PatchLens benchmark candidate has no endpoints")
        ranking.append((old, new))
    features = response.get("features")
    if features is not None and not (
        isinstance(features, dict)
        and all(
            isinstance(features.get(key), list) for key in ("candidates", "matches")
        )
    ):
        raise ValueError("Invalid PatchLens benchmark features")
    llm = response.get("llm")
    if llm is not None and not (
        isinstance(llm, dict)
        and type(llm.get("calls", 0)) is int
        and isinstance(llm.get("served_models", []), list)
        and all(isinstance(name, str) for name in llm.get("served_models", []))
    ):
        raise ValueError("Invalid PatchLens benchmark model usage")
    return _Observation(matches, ranking, features, llm)


def _rva(value: object) -> int | None:
    if value is None:
        return None
    if type(value) is not int or value < 0:
        raise ValueError("Invalid PatchLens benchmark RVA")
    return value


def _worker() -> int:
    try:
        arguments = sys.argv[1:]
        collect = arguments[3:] == ["--features"]
        if collect:
            arguments = arguments[:3]
        old, new, output = (Path(argument) for argument in arguments)
        config = json.load(sys.stdin)
        llm = config.pop("llm", None)
        for key in ("cache_dir", "ghidra_install_dir"):
            if config[key] is not None:
                config[key] = Path(config[key])
        if config["symbols"] not in ("auto", "none"):
            config["symbols"] = Path(config["symbols"])
        session, _ = diff_files(old, new, Settings(**config), out=output)
        features = _features(session.path) if collect else None
        candidates = session.triage()
        usage = None
        if llm is not None:
            candidates, usage = _rerank(session, LLMSettings(**llm), candidates)
        with _read_database(session.path) as db:
            matches = db.execute(
                """SELECT old_rva, new_rva, similarity FROM function_match
                   WHERE kind = 'matched' ORDER BY pair_id, id"""
            ).fetchall()
    except PatchLensError as error:
        print(error, file=sys.stderr)
        return error.exit_code
    except (OSError, ValueError, TypeError, KeyError, sqlite3.Error) as error:
        print(error, file=sys.stderr)
        return 10
    response: dict[str, object] = {
        "matches": matches,
        "ranking": [(candidate.old.rva, candidate.new.rva) for candidate in candidates],
    }
    if features is not None:
        response["features"] = features
    if usage is not None:
        response["llm"] = usage
    print(json.dumps(response, allow_nan=False))
    return 0


def _rerank(
    session: Any, settings: LLMSettings, candidates: list[Any]
) -> tuple[list[Any], dict[str, Any]]:
    """Rerank with the model and return the candidates in its order."""
    from patchlens.llm import InvalidResponse, llm_order, make_provider, rerank

    provider = make_provider(settings)
    try:
        done = rerank(session, settings, provider=provider)
    except InvalidResponse as error:
        served = sorted(getattr(provider, "served_models", ()))
        return candidates, {"failed": str(error), "served_models": served}
    ordered = sorted(session.candidates(len(candidates)), key=llm_order)
    usage = {"calls": done.calls, "served_models": list(done.served_models)}
    return (ordered if candidates else candidates), usage


def _features(path: Path) -> dict[str, list[dict[str, Any]]]:
    """Read unweighted score terms and the confidence inputs of each match."""
    from patchlens.session.triage import triage_session

    unit = dict.fromkeys(SCORING_KEYS, 1.0)
    candidates = [
        {
            "match_id": candidate.match_id,
            "old_rva": candidate.old.rva,
            "new_rva": candidate.new.rva,
            **{key: candidate.breakdown[key] for key in ("rules", *SCORING_KEYS)},
            # Noise is stored as a negative contribution.
            "noise": 0.0 - candidate.breakdown["noise"],
        }
        for candidate in triage_session(path, scoring=unit)
    ]
    matches = []
    with _read_database(path) as db:
        rows = db.execute(
            """SELECT old_rva, new_rva, stage, similarity, evidence FROM function_match
               WHERE kind = 'matched' ORDER BY pair_id, id"""
        ).fetchall()
    for old_rva, new_rva, stage, similarity, evidence in rows:
        inputs = next(
            (
                item
                for item in json.loads(evidence)
                if isinstance(item, dict) and item.get("kind") == "confidence_inputs"
            ),
            None,
        )
        if inputs is not None:
            matches.append(
                {
                    "old_rva": old_rva,
                    "new_rva": new_rva,
                    "stage": stage,
                    "similarity": similarity,
                    "margin": inputs["margin"],
                    "neighbor_agreement": inputs["neighbor_agreement"],
                }
            )
    return {"candidates": candidates, "matches": matches}


if __name__ == "__main__":
    raise SystemExit(_worker())
