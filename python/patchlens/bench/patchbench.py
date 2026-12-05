"""Read PatchBench manifests, fetch their samples and turn them into benchmark pairs.

A manifest records hashes and versions only. `fetch` downloads each Windows
sample from Microsoft's symbol server, finding its timestamp and image size in
Winbindex, and stores the verified files in a local cache:

    <cache>/patchbench/sha256/<first two digits>/<digest>   verified objects
    <cache>/patchbench/cases/<id>/<old|new>/<file>          links to the objects
    <cache>/patchbench/cases/<id>/<old|new>/<stem>.pdb      the file's PDB
    <cache>/patchbench/cases/<id>/fetch.json                where each came from

Nothing under the cache is ever committed or redistributed.
"""

import hashlib
import json
import os
import re
import shutil
import stat
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from yaml.constructor import ConstructorError
from yaml.nodes import MappingNode

from patchlens import _core
from patchlens.bench._symbols import read_label_rvas
from patchlens.bench.synth import SyntheticPair
from patchlens.fetch import pe, winbindex
from patchlens.fetch._http import (
    CachedClient,
    FetchError,
    NotFound,
    Transport,
    _write_atomic,
)
from patchlens.fetch.windows import SYMBOL_SERVER

SCHEMA_VERSION = 0
PLATFORMS = ("windows", "linux", "firmware")
PLACEHOLDER_REVIEWERS = re.compile(r"^(?:draft|pending):", re.IGNORECASE)
_SHA256 = re.compile(r"[0-9A-Fa-f]{64}")
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
_CONTROL = re.compile(r"control-[a-z0-9]+(?:-[a-z0-9]+)*")
_KB = re.compile(r"KB[0-9]+|BASE")
_FILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*")
_SYMBOL_HEADERS = {"User-Agent": "Microsoft-Symbol-Server/10.0.0.0"}
_MSF = b"Microsoft C/C++ MSF 7.00\r\n"
FETCH_SCHEMA = "patchlens.bench-fetch/v1"


class ManifestError(ValueError):
    """A PatchBench manifest that cannot be used."""


@dataclass(frozen=True, slots=True)
class Artifact:
    version: str
    sha256: str
    kb: str | None = None


@dataclass(frozen=True, slots=True)
class Sample:
    id: str
    platform: str
    component: str
    arch: str
    os: str | None
    old: Artifact
    new: Artifact
    fixed_functions: tuple[str, ...]
    sources: tuple[str, ...]
    labeled_by: tuple[str, ...]
    negative: bool

    @property
    def reviewed(self) -> bool:
        """True when two named people, not placeholders, confirmed the truth."""
        return self.negative or (
            len(self.labeled_by) == 2
            and not any(PLACEHOLDER_REVIEWERS.match(name) for name in self.labeled_by)
        )


class _Loader(yaml.SafeLoader):
    """Safe YAML loader that rejects duplicate and non-string mapping keys."""

    def construct_mapping(
        self, node: MappingNode, deep: bool = False
    ) -> dict[Any, Any]:
        self.flatten_mapping(node)
        values: dict[str, Any] = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str):
                problem = "mapping keys must be strings"
            elif key in values:
                problem = f"duplicate key {key!r}"
            else:
                values[key] = self.construct_object(value_node, deep=deep)
                continue
            raise ConstructorError(
                "while reading a manifest mapping",
                node.start_mark,
                problem,
                key_node.start_mark,
            )
        return values


def read_document(path: Path) -> object:
    """Parse manifest YAML, rejecting duplicate keys."""
    try:
        with path.open(encoding="utf-8") as source:
            return yaml.load(source, Loader=_Loader)  # noqa: S506 - SafeLoader subclass
    except yaml.YAMLError as error:
        raise ManifestError(f"{path}: {error}") from error


def is_patchbench(path: Path) -> bool:
    """Tell a PatchBench YAML manifest from a synthetic JSON manifest by its suffix."""
    return path.suffix.lower() in (".yaml", ".yml")


def load_manifest(path: Path) -> list[Sample]:
    """Read and check a PatchBench v0 manifest.

    The JSON schema in schemas/patchbench-v0.schema.json is the full contract
    and scripts/check_patchbench.py applies it; this reader checks the fields
    that fetching and benchmarking rely on, so that it needs no schema library.
    """
    document = read_document(path)
    if not isinstance(document, dict) or document.get("schema_version") != 0:
        raise ManifestError(f"{path}: expected a mapping with schema_version: 0")
    if set(document) != {"schema_version", "samples"}:
        raise ManifestError(f"{path}: expected only schema_version and samples")
    entries = document["samples"]
    if not isinstance(entries, list):
        raise ManifestError(f"{path}: samples must be a list")
    samples: list[Sample] = []
    seen: set[str] = set()
    for index, entry in enumerate(entries):
        where = f"{path}: samples[{index}]"
        sample = _sample(entry, where)
        if sample.id in seen:
            raise ManifestError(f"{where}: duplicate ID {sample.id}")
        seen.add(sample.id)
        samples.append(sample)
    return samples


def _text(entry: Mapping[str, Any], key: str, where: str) -> str:
    value = entry.get(key)
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise ManifestError(f"{where}: {key} must be non-empty text")
    return value


def _artifact(value: object, where: str, *, windows: bool) -> Artifact:
    if not isinstance(value, dict) or not set(value) <= {"kb", "version", "sha256"}:
        raise ManifestError(f"{where}: expected kb, version and sha256")
    digest = value.get("sha256")
    if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
        raise ManifestError(f"{where}: sha256 must be 64 hexadecimal digits")
    kb = value.get("kb")
    if kb is not None and (not isinstance(kb, str) or not _KB.fullmatch(kb)):
        raise ManifestError(f"{where}: kb must look like KB1234567 or be BASE")
    if windows and kb is None:
        raise ManifestError(f"{where}: Windows samples need a KB number")
    return Artifact(_text(value, "version", where), digest.lower(), kb)


def _strings(value: object, where: str) -> tuple[str, ...]:
    if not isinstance(value, list) or any(
        not isinstance(item, str) or not item.strip() for item in value
    ):
        raise ManifestError(f"{where}: expected a list of text")
    if len(set(value)) != len(value):
        raise ManifestError(f"{where}: entries must be unique")
    return tuple(value)


def _sample(entry: object, where: str) -> Sample:
    allowed = {"id", "platform", "component", "arch", "os", "old", "new", "truth"}
    if not isinstance(entry, dict) or not set(entry) <= allowed | {"negative"}:
        raise ManifestError(f"{where}: unexpected sample fields")
    identifier = _text(entry, "id", where)
    negative = entry.get("negative")
    if type(negative) is not bool:
        raise ManifestError(f"{where}: negative must be true or false")
    pattern = _CONTROL if negative else _CVE
    if not pattern.fullmatch(identifier):
        expected = "control-<slug>" if negative else "CVE-YYYY-NNNN"
        raise ManifestError(f"{where}: ID {identifier!r} must look like {expected}")
    platform = entry.get("platform")
    if platform not in PLATFORMS:
        raise ManifestError(f"{where}: platform must be one of {', '.join(PLATFORMS)}")
    windows = platform == "windows"
    component = _text(entry, "component", where)
    os_name = entry.get("os")
    if windows:
        os_name = _text(entry, "os", where)
    elif os_name is not None:
        os_name = _text(entry, "os", where)
    truth = entry.get("truth")
    fixed: tuple[str, ...] = ()
    sources: tuple[str, ...] = ()
    labeled: tuple[str, ...] = ()
    if negative:
        if truth is not None and (
            not isinstance(truth, dict) or any(truth.get(key) for key in truth)
        ):
            raise ManifestError(f"{where}: negative controls leave truth empty")
    else:
        if not isinstance(truth, dict) or set(truth) != {
            "fixed_functions",
            "sources",
            "labeled_by",
        }:
            raise ManifestError(
                f"{where}: truth needs fixed_functions, sources and labeled_by"
            )
        fixed = _strings(truth["fixed_functions"], f"{where}.truth.fixed_functions")
        sources = _strings(truth["sources"], f"{where}.truth.sources")
        labeled = _strings(truth["labeled_by"], f"{where}.truth.labeled_by")
        if not fixed or not sources or len(labeled) != 2:
            raise ManifestError(
                f"{where}: truth needs fixed functions, a source and two reviewers"
            )
        if any(not re.match(r"https?://", source) for source in sources):
            raise ManifestError(f"{where}: truth sources must be http(s) links")
    return Sample(
        identifier,
        platform,
        component,
        _text(entry, "arch", where),
        os_name,
        _artifact(entry.get("old"), f"{where}.old", windows=windows),
        _artifact(entry.get("new"), f"{where}.new", windows=windows),
        fixed,
        sources,
        labeled,
        negative,
    )


def select(samples: Sequence[Sample], cases: Sequence[str] | None) -> list[Sample]:
    """Keep the samples named by --case, in manifest order."""
    if not cases:
        return list(samples)
    known = {sample.id for sample in samples}
    unknown = sorted(set(cases) - known)
    if unknown:
        raise ManifestError(f"Unknown PatchBench sample IDs: {', '.join(unknown)}")
    wanted = set(cases)
    return [sample for sample in samples if sample.id in wanted]


# Fetching -------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class FetchOutcome:
    id: str
    status: str  # fetched, cached, skipped or failed
    detail: str = ""


def store_root(cache_dir: Path) -> Path:
    return cache_dir.expanduser() / "patchbench"


def object_path(root: Path, digest: str) -> Path:
    return root / "sha256" / digest[:2] / digest


def case_dir(root: Path, sample_id: str) -> Path:
    return root / "cases" / sample_id


def _sha256_file(path: Path) -> str | None:
    try:
        if not stat.S_ISREG(path.lstat().st_mode):
            return None
        with path.open("rb") as stream:
            return hashlib.file_digest(stream, "sha256").hexdigest()
    except OSError:
        return None


def _link(source: Path, target: Path) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    target.unlink(missing_ok=True)
    try:
        os.link(source, target)
    except OSError:
        shutil.copyfile(source, target)


def _side_ready(root: Path, sample: Sample, side: str, artifact: Artifact) -> bool:
    directory = case_dir(root, sample.id) / side
    binary = directory / sample.component
    pdb = directory / f"{Path(sample.component).stem}.pdb"
    return (
        _sha256_file(object_path(root, artifact.sha256)) == artifact.sha256
        and _sha256_file(binary) == artifact.sha256
        and pdb.is_file()
    )


def fetch_samples(
    samples: Sequence[Sample],
    cache_dir: Path,
    *,
    transport: Transport | None = None,
    refresh: bool = False,
) -> list[FetchOutcome]:
    """Download and verify every Windows sample, continuing past failures."""
    root = store_root(cache_dir)
    client = CachedClient(cache_dir, transport, refresh=refresh)
    indexes: dict[str, dict[str, Any]] = {}
    outcomes: list[FetchOutcome] = []
    for sample in samples:
        if sample.platform != "windows":
            outcomes.append(
                FetchOutcome(
                    sample.id,
                    "skipped",
                    f"bench fetch downloads Windows samples only; place {sample.platform} "
                    "files in the cache by hand and check them with scripts/check_patchbench.py",
                )
            )
            continue
        if not refresh and all(
            _side_ready(root, sample, side, artifact)
            for side, artifact in (("old", sample.old), ("new", sample.new))
        ):
            outcomes.append(FetchOutcome(sample.id, "cached"))
            continue
        try:
            record = _fetch_windows(client, indexes, root, sample)
        except FetchError as error:
            outcomes.append(FetchOutcome(sample.id, "failed", str(error)))
            continue
        _write_atomic(
            case_dir(root, sample.id) / "fetch.json",
            (json.dumps(record, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        )
        outcomes.append(FetchOutcome(sample.id, "fetched"))
    return outcomes


def _fetch_windows(
    client: CachedClient,
    indexes: dict[str, dict[str, Any]],
    root: Path,
    sample: Sample,
) -> dict[str, Any]:
    name = sample.component
    if not _FILE_NAME.fullmatch(name) or ".." in name:
        raise FetchError(f"{sample.id}: {name!r} is not a plain file name")
    if name not in indexes:
        try:
            indexes[name] = winbindex.load_index(client, name)
        except ValueError as error:
            raise FetchError(f"{sample.id}: {error}") from error
    sides: dict[str, Any] = {}
    for side, artifact in (("old", sample.old), ("new", sample.new)):
        try:
            sides[side] = _fetch_side(
                client, indexes[name], root, sample, side, artifact
            )
        except FetchError as error:
            raise FetchError(f"{sample.id} {side}: {error}") from error
    return {
        "schema": FETCH_SCHEMA,
        "patchlens_version": _core.version(),
        "id": sample.id,
        "component": name,
        "arch": sample.arch,
        "os": sample.os,
        "old": sides["old"],
        "new": sides["new"],
    }


def _fetch_side(
    client: CachedClient,
    index: Mapping[str, Any],
    root: Path,
    sample: Sample,
    side: str,
    artifact: Artifact,
) -> dict[str, Any]:
    entry = index.get(artifact.sha256)
    info = entry.get("fileInfo") if isinstance(entry, dict) else None
    if (
        not isinstance(info, dict)
        or type(info.get("timestamp")) is not int
        or type(info.get("virtualSize")) is not int
    ):
        raise NotFound(
            f"Winbindex has no timestamp and image size for {sample.component} "
            f"{artifact.sha256}"
        )
    timestamp, size = info["timestamp"], info["virtualSize"]
    machine = winbindex.MACHINE_TYPES.get(sample.arch)
    if machine is not None and info.get("machineType") not in (None, machine):
        raise FetchError(f"Winbindex lists {artifact.sha256} for another architecture")
    url = (
        f"{SYMBOL_SERVER}/{sample.component}/{timestamp:08X}{size:x}/{sample.component}"
    )
    obj = object_path(root, artifact.sha256)
    if _sha256_file(obj) == artifact.sha256:
        body = obj.read_bytes()
    else:
        body = client.get(url, _SYMBOL_HEADERS, cache=False, sha256=artifact.sha256)
        _write_atomic(obj, body)
    try:
        image = pe.parse(body)
    except pe.PeError as error:
        raise FetchError(f"{url} is not a PE image: {error}") from error
    if (image.timestamp, image.size_of_image) != (timestamp, size):
        raise FetchError(f"{url} does not match its Winbindex timestamp and size")
    directory = case_dir(root, sample.id) / side
    _link(obj, directory / sample.component)
    result: dict[str, Any] = {
        "path": f"{side}/{sample.component}",
        "sha256": artifact.sha256,
        "version": artifact.version,
        "kb": artifact.kb,
        "url": url,
        "pdb": None,
    }
    if image.pdb is None:
        raise FetchError(f"{url} names no PDB, so its functions cannot be labeled")
    pdb_name = image.pdb.name
    if not _FILE_NAME.fullmatch(pdb_name) or ".." in pdb_name:
        raise FetchError(f"{url} names an unexpected PDB {pdb_name!r}")
    pdb_url = f"{SYMBOL_SERVER}/{pdb_name}/{image.pdb.key}/{pdb_name}"
    stored = root / "pdb" / pdb_name.lower() / image.pdb.key / pdb_name.lower()
    if stored.is_file() and stored.read_bytes()[: len(_MSF)] == _MSF:
        pdb = stored.read_bytes()
    else:
        pdb = client.get(pdb_url, _SYMBOL_HEADERS, cache=False)
        if not pdb.startswith(_MSF):
            raise FetchError(f"{pdb_url} is not an MSF 7.0 PDB")
        _write_atomic(stored, pdb)
    local = f"{Path(sample.component).stem}.pdb"
    if local.lower() == sample.component.lower():
        raise FetchError(f"{sample.component} cannot be stored beside its own PDB")
    _link(stored, directory / local)
    result["pdb"] = {
        "path": f"{side}/{local}",
        "sha256": hashlib.sha256(pdb).hexdigest(),
        "name": pdb_name,
        "guid": str(image.pdb.guid).upper(),
        "age": image.pdb.age,
        "url": pdb_url,
    }
    return result


# Benchmark pairs -------------------------------------------------------------


def resolve_function(name: str, labels: Mapping[str, int]) -> set[int]:
    """Find a labeled function by its plain or C++ name in PDB public symbols.

    Manifests name functions as analysts write them: `Srv2DecompressData`,
    `CClass::Method` or `Method`. Public symbols of C++ code are decorated, as
    in `?Method@CClass@@...`, so a plain name also matches the decorated forms.
    """
    if name in labels:
        return {labels[name]}
    parts = name.split("::")
    decorated = "?" + "@".join(reversed(parts)) + "@"
    found = {
        address for label, address in labels.items() if label.startswith(decorated)
    }
    if not found and len(parts) == 1:
        # An unqualified method name matches every class that defines it.
        found = {
            address
            for label, address in labels.items()
            if label.startswith(f"?{name}@") and not label.startswith(f"?{name}@@")
        }
    return found


def load_pairs(
    samples: Sequence[Sample],
    cache_dir: Path,
    *,
    allow_unreviewed: bool = False,
) -> list[SyntheticPair]:
    """Turn fetched Windows samples into pairs with PDB-derived labels.

    Match F1 compares against functions whose public names are unique on both
    sides. The fixed functions are looked up in the new build's PDB.
    """
    root = store_root(cache_dir)
    pairs: list[SyntheticPair] = []
    for sample in samples:
        if sample.platform != "windows":
            raise ManifestError(
                f"{sample.id}: only Windows PatchBench samples can be benchmarked yet"
            )
        if not sample.reviewed and not allow_unreviewed:
            raise ManifestError(
                f"{sample.id}: ground truth is not reviewed by two people yet; "
                "pass --allow-unreviewed to measure against the draft labels"
            )
        directory = case_dir(root, sample.id)
        paths = {}
        labels: dict[str, dict[str, int]] = {}
        for side, artifact in (("old", sample.old), ("new", sample.new)):
            path = directory / side / sample.component
            if _sha256_file(path) != artifact.sha256:
                raise ManifestError(
                    f"{sample.id}: {side} file is missing or changed; run "
                    "`patchlens bench fetch` first"
                )
            paths[side] = path
            labels[side] = read_label_rvas(path, "pe-x64")
        fixed: set[int] = set()
        missing = []
        for name in sample.fixed_functions:
            found = resolve_function(name, labels["new"])
            if found:
                fixed |= found
            else:
                missing.append(name)
        if missing:
            raise ManifestError(
                f"{sample.id}: the new PDB has no function named {', '.join(missing)}"
            )
        old_labels, new_labels = labels["old"], labels["new"]
        pairs.append(
            SyntheticPair(
                sample.id,
                "pe-x64",
                "debug",
                paths["old"],
                paths["new"],
                set(old_labels.values()),
                set(new_labels.values()),
                {
                    (old_labels[name], new_labels[name])
                    for name in old_labels.keys() & new_labels.keys()
                },
                fixed,
            )
        )
    return pairs
