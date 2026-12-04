"""Read CVE descriptions and weaknesses from the NVD CVE API 2.0."""

import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

from patchlens.fetch._http import CachedClient, FetchError, NotFound

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_JSON = {"Accept": "application/json"}
_CWE = re.compile(r"CWE-[1-9][0-9]*")

# Description phrases for each impact, checked in this order.
_IMPACT_PHRASES = (
    ("rce", ("remote code execution", "execute arbitrary code", "code execution")),
    (
        "eop",
        (
            "elevation of privilege",
            "escalate privileges",
            "privilege escalation",
            "gain privileges",
            "gain elevated privileges",
            "gain root",
        ),
    ),
    (
        "info_disclosure",
        (
            "information disclosure",
            "obtain sensitive information",
            "information leak",
            "memory leak of sensitive",
            "disclose",
        ),
    ),
    ("dos", ("denial of service", "crash", "kernel panic")),
    ("bypass", ("bypass",)),
    ("spoofing", ("spoof",)),
    ("tampering", ("tamper",)),
)
_LINUX_PREFIX = re.compile(
    r"the following vulnerability has been resolved:\s*(?P<line>[^\n]+)", re.I
)


@dataclass(frozen=True, slots=True)
class NvdRecord:
    cve: str
    description: str | None
    impact: str | None
    cwe: tuple[str, ...]
    component: str | None


def lookup(client: CachedClient, cve: str) -> NvdRecord:
    """Fetch one CVE from NVD and read its description, CWE IDs and product."""
    body = client.get(f"{API}?cveId={quote(cve)}", _JSON)
    try:
        data = json.loads(body.decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError, RecursionError) as error:
        raise FetchError(f"NVD data for {cve} is not valid JSON: {error}") from error
    record = parse(data, cve)
    if record is None:
        raise NotFound(f"NVD has no record for {cve}")
    return record


def parse(data: object, cve: str) -> NvdRecord | None:
    """Return one CVE's details from an NVD CVE API 2.0 response."""
    if not isinstance(data, dict):
        raise FetchError(f"NVD data for {cve} is not a JSON object")
    item = next(
        (
            entry["cve"]
            for entry in _list(data.get("vulnerabilities"))
            if isinstance(entry, dict)
            and isinstance(entry.get("cve"), dict)
            and str(entry["cve"].get("id", "")).upper() == cve
        ),
        None,
    )
    if item is None:
        return None
    description = next(
        (
            text.strip()
            for entry in _list(item.get("descriptions"))
            if isinstance(entry, dict)
            and entry.get("lang") == "en"
            and isinstance(text := entry.get("value"), str)
            and text.strip()
        ),
        None,
    )
    cwe = tuple(
        sorted(
            {
                value
                for weakness in _list(item.get("weaknesses"))
                if isinstance(weakness, dict)
                for entry in _list(weakness.get("description"))
                if isinstance(entry, dict)
                and isinstance(value := entry.get("value"), str)
                and _CWE.fullmatch(value)
            }
        )
    )
    return NvdRecord(
        cve=cve,
        description=description,
        impact=impact_from_text(description or ""),
        cwe=cwe,
        component=_component(item, description or ""),
    )


def impact_from_text(text: str) -> str | None:
    """Infer the impact type from the wording of a CVE description."""
    lower = text.lower()
    for impact, phrases in _IMPACT_PHRASES:
        if any(phrase in lower for phrase in phrases):
            return impact
    return None


def _component(item: dict[str, Any], description: str) -> str | None:
    # Linux kernel records start with "<subsystem>: <summary>".
    match = _LINUX_PREFIX.search(description)
    if match is not None:
        *parts, _ = match["line"].split(": ")
        if parts:
            return " ".join(parts).strip() or None
    for configuration in _list(item.get("configurations")):
        for node in _list(_dict(configuration).get("nodes")):
            for entry in _list(_dict(node).get("cpeMatch")):
                fields = str(_dict(entry).get("criteria", "")).split(":")
                if len(fields) > 4 and fields[4] not in ("", "*", "-"):
                    return fields[4].replace("_", " ")
    return None


def _list(value: object) -> list[object]:
    return value if isinstance(value, list) else []


def _dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}
