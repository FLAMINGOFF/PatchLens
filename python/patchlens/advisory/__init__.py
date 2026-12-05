"""Load the advisory that a triage run compares changed functions against."""

import json
import posixpath
import re
from collections.abc import Mapping
from dataclasses import dataclass
from os import PathLike
from pathlib import Path
from typing import TYPE_CHECKING, Any

from patchlens.errors import PatchLensError

if TYPE_CHECKING:
    from patchlens.fetch._http import Transport

__all__ = ["Advisory", "IMPACTS", "SCHEMA", "load_advisory"]

SCHEMA = "patchlens.advisory/v1"
IMPACTS = ("rce", "eop", "info_disclosure", "dos", "bypass", "spoofing", "tampering")
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}", re.I)
_CWE = re.compile(r"CWE-[1-9][0-9]*")
_TEXT_FIELDS = ("title", "description", "impact", "component")
_LIST_FIELDS = ("cwe", "keywords", "files")
_MAX_FILE_BYTES = 1 << 20


@dataclass(frozen=True, slots=True)
class Advisory:
    """CVE details used for the advisory term of the score."""

    id: str
    source: str
    title: str | None = None
    description: str | None = None
    impact: str | None = None
    cwe: tuple[str, ...] = ()
    component: str | None = None
    keywords: tuple[str, ...] = ()
    files: tuple[str, ...] = ()

    def to_json(self) -> dict[str, Any]:
        """Return the `patchlens.advisory/v1` form of this advisory."""
        return {
            "schema": SCHEMA,
            "id": self.id,
            "source": self.source,
            "title": self.title,
            "description": self.description,
            "impact": self.impact,
            "cwe": list(self.cwe),
            "component": self.component,
            "keywords": list(self.keywords),
            "files": list(self.files),
        }

    @classmethod
    def from_json(cls, data: object, label: str = "advisory") -> "Advisory":
        """Read a `patchlens.advisory/v1` object or a `patchlens.fetch/v1` manifest."""
        if not isinstance(data, Mapping):
            raise _invalid(label, "expected a JSON object")
        if data.get("schema") == "patchlens.fetch/v1":
            return cls._from_manifest(data, label)
        if data.get("schema") != SCHEMA:
            raise _invalid(label, f"expected schema {SCHEMA} or patchlens.fetch/v1")
        unknown = set(data) - {"schema", "id", "source", *_TEXT_FIELDS, *_LIST_FIELDS}
        if unknown:
            raise _invalid(label, f"unknown fields {', '.join(sorted(unknown))}")
        identifier = data.get("id")
        source = data.get("source", "local")
        if not isinstance(identifier, str) or not identifier.strip():
            raise _invalid(label, "id must be a nonempty string")
        if not isinstance(source, str) or not source.strip():
            raise _invalid(label, "source must be a nonempty string")
        text: dict[str, str | None] = {}
        for name in _TEXT_FIELDS:
            value = data.get(name)
            if value is not None and not isinstance(value, str):
                raise _invalid(label, f"{name} must be a string or null")
            text[name] = value.strip() or None if isinstance(value, str) else None
        lists: dict[str, tuple[str, ...]] = {}
        for name in _LIST_FIELDS:
            value = data.get(name, [])
            if not isinstance(value, list) or not all(
                isinstance(item, str) and item.strip() for item in value
            ):
                raise _invalid(label, f"{name} must be a list of nonempty strings")
            lists[name] = tuple(dict.fromkeys(item.strip() for item in value))
        if text["impact"] is not None and text["impact"] not in IMPACTS:
            raise _invalid(label, f"impact must be one of {', '.join(IMPACTS)}")
        bad = [item for item in lists["cwe"] if not _CWE.fullmatch(item)]
        if bad:
            raise _invalid(label, f"invalid CWE identifier {bad[0]!r}")
        return cls(
            id=identifier.strip(),
            source=source.strip(),
            title=text["title"],
            description=text["description"],
            impact=text["impact"],
            cwe=tuple(sorted(lists["cwe"])),
            component=text["component"],
            keywords=lists["keywords"],
            files=lists["files"],
        )

    @classmethod
    def _from_manifest(cls, data: Mapping[str, Any], label: str) -> "Advisory":
        details = data.get("advisory")
        if not isinstance(details, Mapping):
            raise _invalid(label, "the fetch manifest has no advisory")
        if isinstance(data.get("file"), str):
            files = [data["file"]]
        else:
            # Linux manifests list every fetched ELF file by package path.
            files = [
                posixpath.basename(item["path"])
                for item in data.get("files", [])
                if isinstance(item, Mapping) and isinstance(item.get("path"), str)
            ]
        return cls.from_json(
            {
                "schema": SCHEMA,
                "id": data.get("cve"),
                "source": details.get("source", "msrc"),
                "title": details.get("title"),
                "description": details.get("description"),
                "impact": details.get("impact"),
                "cwe": details.get("cwe", []),
                "component": details.get("component"),
                "files": files,
            },
            label,
        )


def load_advisory(
    value: "str | PathLike[str] | Advisory",
    *,
    cache_dir: Path | None = None,
    transport: "Transport | None" = None,
    refresh: bool = False,
) -> Advisory:
    """Resolve a CVE ID, an advisory JSON file or a fetch.json manifest."""
    if isinstance(value, Advisory):
        return value
    if not isinstance(value, (str, PathLike)):
        raise PatchLensError(
            "Expected a CVE ID, an advisory JSON file or an Advisory", exit_code=1
        )
    text = str(value).strip()
    if isinstance(value, str) and _CVE.fullmatch(text):
        return _lookup(text.upper(), cache_dir, transport, refresh)
    path = Path(text).expanduser()
    if not path.is_file():
        raise PatchLensError(
            f"Expected a CVE ID such as CVE-2025-29824 or an advisory JSON file, "
            f"got {text!r}",
            exit_code=1,
        )
    try:
        with path.open("rb") as stream:
            body = stream.read(_MAX_FILE_BYTES + 1)
    except OSError as error:
        raise PatchLensError(f"Cannot read {path}: {error}", exit_code=2) from error
    if len(body) > _MAX_FILE_BYTES:
        raise _invalid(str(path), "the file is larger than 1 MiB")
    try:
        data = json.loads(body.decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError, RecursionError) as error:
        raise _invalid(str(path), f"not valid JSON: {error}") from error
    return Advisory.from_json(data, str(path))


def _lookup(
    cve: str, cache_dir: Path | None, transport: "Transport | None", refresh: bool
) -> Advisory:
    """Read a CVE from MSRC, then from NVD when MSRC does not describe it."""
    from patchlens.fetch import msrc, nvd
    from patchlens.fetch._http import CachedClient, FetchError, NotFound

    if cache_dir is None:
        from patchlens.config import resolve_settings

        cache_dir = resolve_settings().cache_dir
    client = CachedClient(cache_dir, transport, refresh=refresh)
    failures: list[FetchError] = []
    try:
        record = msrc.lookup(client, cve)
        return Advisory(
            id=cve,
            source="msrc",
            title=record.title,
            impact=record.impact,
            cwe=record.cwe,
            component=record.component,
        )
    except FetchError as error:
        failures.append(error)
    try:
        found = nvd.lookup(client, cve)
        return Advisory(
            id=cve,
            source="nvd",
            description=found.description,
            impact=found.impact,
            cwe=found.cwe,
            component=found.component,
        )
    except FetchError as error:
        failures.append(error)
    if all(isinstance(error, NotFound) for error in failures):
        raise NotFound(f"Neither MSRC nor NVD describes {cve}")
    raise FetchError("; ".join(str(error) for error in failures))


def _invalid(label: str, detail: str) -> PatchLensError:
    return PatchLensError(f"Invalid advisory {label}: {detail}", exit_code=2)
