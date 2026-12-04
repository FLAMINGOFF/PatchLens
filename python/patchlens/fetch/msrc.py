"""Read CVE details and Windows update numbers from the MSRC CVRF 3.0 API."""

import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

from patchlens.fetch._http import CachedClient, FetchError, NotFound

API = "https://api.msrc.microsoft.com/cvrf/v3.0"
CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
_JSON = {"Accept": "application/json"}

# CVRF threat type 0 carries the impact. These are the Security Update Guide labels.
IMPACTS = {
    "remote code execution": "rce",
    "elevation of privilege": "eop",
    "information disclosure": "info_disclosure",
    "denial of service": "dos",
    "security feature bypass": "bypass",
    "spoofing": "spoofing",
    "tampering": "tampering",
}
_THREAT_IMPACT = 0
_NOTE_TAG = 7
_REMEDIATION_VENDOR_FIX = 2
_PRODUCT = re.compile(
    r"Windows (?P<major>10|11)(?: Version (?P<version>[0-9]{2}H[12]|[0-9]{4}))?"
    r" for (?P<arch>x64|ARM64|32-bit)-based Systems"
)
_ARCHES = {"x64": "x64", "ARM64": "arm64", "32-bit": "x86"}


@dataclass(frozen=True, slots=True)
class AffectedProduct:
    """A Windows client release that a security update fixes."""

    name: str
    os: str
    arch: str
    kbs: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class MsrcRecord:
    cve: str
    document: str
    title: str | None
    impact: str | None
    impact_label: str | None
    cwe: tuple[str, ...]
    component: str | None
    products: tuple[AffectedProduct, ...]
    vulnerability: dict[str, Any]


def lookup(client: CachedClient, cve: str) -> MsrcRecord:
    """Find the monthly CVRF document for a CVE and read its Windows products."""
    cve = cve.strip().upper()
    if not CVE_PATTERN.fullmatch(cve):
        raise ValueError(f"Expected a CVE ID such as CVE-2025-29824, got {cve!r}")
    updates = _json(
        client.get(f"{API}/updates('{quote(cve)}')", _JSON), f"MSRC updates for {cve}"
    )
    documents = updates.get("value") if isinstance(updates, dict) else None
    if not isinstance(documents, list) or not documents:
        raise NotFound(f"MSRC has no security update for {cve}")
    # Revised CVEs can appear in several months; the earliest one holds the fix.
    ids = sorted(
        (
            str(item["ID"])
            for item in documents
            if isinstance(item, dict) and "ID" in item
        ),
        key=_month_key,
    )
    if not ids:
        raise FetchError(f"MSRC returned no document ID for {cve}")
    for document in ids:
        cvrf = _json(
            client.get(f"{API}/cvrf/{quote(document)}", _JSON),
            f"MSRC document {document}",
        )
        record = parse_document(cvrf, cve, document)
        if record is not None:
            return record
    raise NotFound(f"MSRC documents {', '.join(ids)} do not describe {cve}")


def parse_document(cvrf: object, cve: str, document: str) -> MsrcRecord | None:
    """Return one CVE's details from a CVRF JSON document, if it is present."""
    if not isinstance(cvrf, dict):
        raise FetchError(f"MSRC document {document} is not a JSON object")
    vulnerability = next(
        (
            item
            for item in _list(cvrf.get("Vulnerability"))
            if isinstance(item, dict) and str(item.get("CVE", "")).upper() == cve
        ),
        None,
    )
    if vulnerability is None:
        return None
    names = {
        str(item.get("ProductID")): str(item.get("Value"))
        for item in _list(_dict(cvrf.get("ProductTree")).get("FullProductName"))
        if isinstance(item, dict)
    }
    impact_label = next(
        (
            _value(threat.get("Description"))
            for threat in _list(vulnerability.get("Threats"))
            if isinstance(threat, dict) and threat.get("Type") == _THREAT_IMPACT
        ),
        None,
    )
    kbs: dict[str, set[str]] = {}
    for remediation in _list(vulnerability.get("Remediations")):
        if not isinstance(remediation, dict):
            continue
        number = _value(remediation.get("Description")) or ""
        if remediation.get("Type") != _REMEDIATION_VENDOR_FIX or not number.isdigit():
            continue
        for product in _list(remediation.get("ProductID")):
            kbs.setdefault(str(product), set()).add(f"KB{number}")
    products = []
    for product_id, found in sorted(kbs.items()):
        name = names.get(product_id)
        match = _PRODUCT.fullmatch(name) if name else None
        if name is None or match is None:
            continue
        version = match["version"] or "1507"
        os_key = f"11-{version}" if match["major"] == "11" else version
        products.append(
            AffectedProduct(name, os_key, _ARCHES[match["arch"]], tuple(sorted(found)))
        )
    cwe = tuple(
        sorted(
            {
                str(item.get("ID"))
                for item in _list(vulnerability.get("CWE"))
                if isinstance(item, dict)
                and re.fullmatch(r"CWE-[1-9][0-9]*", str(item.get("ID")))
            }
        )
    )
    component = next(
        (
            _text(note.get("Value"))
            for note in _list(vulnerability.get("Notes"))
            if isinstance(note, dict) and note.get("Type") == _NOTE_TAG
        ),
        None,
    )
    return MsrcRecord(
        cve=cve,
        document=document,
        title=_value(vulnerability.get("Title")),
        impact=IMPACTS.get((impact_label or "").strip().lower()),
        impact_label=impact_label,
        cwe=cwe,
        component=component,
        products=tuple(products),
        vulnerability=vulnerability,
    )


def _month_key(document: str) -> tuple[int, int, str]:
    months = "jan feb mar apr may jun jul aug sep oct nov dec".split()
    match = re.fullmatch(r"([0-9]{4})-([A-Za-z]{3})", document)
    if match is None or match[2].lower() not in months:
        return (9999, 99, document)
    return (int(match[1]), months.index(match[2].lower()), document)


def _json(body: bytes, label: str) -> Any:
    try:
        return json.loads(body.decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError, RecursionError) as error:
        raise FetchError(f"{label} is not valid JSON: {error}") from error


def _list(value: object) -> list[object]:
    return value if isinstance(value, list) else []


def _dict(value: object) -> dict[str, object]:
    return value if isinstance(value, dict) else {}


def _text(value: object) -> str | None:
    return value.strip() or None if isinstance(value, str) else None


def _value(value: object) -> str | None:
    return _text(value.get("Value")) if isinstance(value, dict) else _text(value)
