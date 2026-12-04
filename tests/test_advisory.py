import json
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from patchlens.advisory import Advisory, load_advisory
from patchlens.advisory.matching import (
    advisory_terms,
    combine,
    families,
    match_parts,
    name_tokens,
)
from patchlens.errors import PatchLensError
from patchlens.fetch import FetchError, NotFound, nvd

ROOT = Path(__file__).resolve().parents[1]
HTTP = ROOT / "testdata" / "fixtures" / "http"
SCHEMA = json.loads((ROOT / "schemas/advisory-v1.schema.json").read_text())
MSRC = "https://api.msrc.microsoft.com/cvrf/v3.0"
CLFS = Advisory(
    id="CVE-2025-29824",
    source="msrc",
    title="Windows Common Log File System Driver Elevation of Privilege Vulnerability",
    impact="eop",
    cwe=("CWE-416",),
    component="Windows Common Log File System Driver",
)


class Replay:
    def __init__(self, responses: Mapping[str, bytes | Exception]) -> None:
        self.responses = dict(responses)
        self.calls: list[str] = []

    def get(self, url: str, headers: Mapping[str, str]) -> bytes:
        self.calls.append(url)
        response = self.responses.get(url)
        if response is None:
            raise NotFound(f"Not found: {url}")
        if isinstance(response, Exception):
            raise response
        return response


def _msrc() -> dict[str, bytes | Exception]:
    return {
        f"{MSRC}/updates('CVE-2025-29824')": (
            HTTP / "msrc/updates-CVE-2025-29824.json"
        ).read_bytes(),
        f"{MSRC}/cvrf/2025-Apr": (HTTP / "msrc/cvrf-2025-Apr.json").read_bytes(),
    }


def _nvd() -> dict[str, bytes | Exception]:
    return {
        f"{nvd.API}?cveId=CVE-2099-0002": (HTTP / "nvd/CVE-2099-0002.json").read_bytes()
    }


def test_cve_ids_come_from_msrc_then_nvd(tmp_path: Path) -> None:
    replay = Replay({**_msrc(), **_nvd()})
    found = load_advisory("CVE-2025-29824", cache_dir=tmp_path, transport=replay)
    assert found == CLFS
    Draft202012Validator(SCHEMA).validate(found.to_json())

    linux = load_advisory("cve-2099-0002", cache_dir=tmp_path, transport=replay)
    assert (linux.id, linux.source, linux.impact, linux.cwe, linux.component) == (
        "CVE-2099-0002",
        "nvd",
        "eop",
        ("CWE-416",),
        "ksmbd",
    )
    assert linux.description is not None
    assert linux.description.startswith("In the Linux kernel")
    # MSRC was asked first and answered that it does not know the CVE.
    assert f"{MSRC}/updates('CVE-2099-0002')" in replay.calls

    with pytest.raises(NotFound, match="Neither MSRC nor NVD") as missing:
        load_advisory("CVE-2099-0003", cache_dir=tmp_path, transport=replay)
    assert missing.value.exit_code == 4
    offline = Replay(
        {f"{MSRC}/updates('CVE-2099-0003')": FetchError("Could not reach MSRC")}
    )
    with pytest.raises(FetchError, match="Could not reach MSRC") as failure:
        load_advisory("CVE-2099-0003", cache_dir=tmp_path, transport=offline)
    assert failure.value.exit_code == 4


def test_local_advisories_and_fetch_manifests(tmp_path: Path) -> None:
    local = tmp_path / "advisory.json"
    local.write_text(
        json.dumps(
            {
                "schema": "patchlens.advisory/v1",
                "id": "VENDOR-2099-1",
                "title": "Parser overflow",
                "cwe": ["CWE-787", "CWE-125"],
                "keywords": ["ParseRecord"],
            }
        ),
        encoding="utf-8",
    )
    advisory = load_advisory(local)
    assert (advisory.source, advisory.cwe, advisory.keywords) == (
        "local",
        ("CWE-125", "CWE-787"),
        ("ParseRecord",),
    )
    assert Advisory.from_json(advisory.to_json()) == advisory
    Draft202012Validator(SCHEMA).validate(advisory.to_json())

    manifest = tmp_path / "fetch.json"
    manifest.write_text(
        json.dumps(
            {
                "schema": "patchlens.fetch/v1",
                "cve": "CVE-2025-29824",
                "file": "clfs.sys",
                "advisory": {
                    "source": "msrc",
                    "document": "2025-Apr",
                    "title": CLFS.title,
                    "impact": "eop",
                    "impact_label": "Elevation of Privilege",
                    "cwe": ["CWE-416"],
                    "component": CLFS.component,
                },
            }
        ),
        encoding="utf-8",
    )
    assert load_advisory(str(manifest)) == replace(CLFS, files=("clfs.sys",))

    for content, message in (
        ("[]", "expected a JSON object"),
        ('{"schema": "other/v1"}', "expected schema"),
        ('{"schema": "patchlens.advisory/v1", "id": "x", "extra": 1}', "unknown"),
        ('{"schema": "patchlens.advisory/v1", "id": "x", "impact": "x"}', "impact"),
        ('{"schema": "patchlens.advisory/v1", "id": "x", "cwe": ["416"]}', "CWE"),
        ('{"schema": "patchlens.advisory/v1", "id": "x", "keywords": [""]}', "list"),
        ("{", "not valid JSON"),
    ):
        local.write_text(content, encoding="utf-8")
        with pytest.raises(PatchLensError, match=message) as failure:
            load_advisory(local)
        assert failure.value.exit_code == 2
    with pytest.raises(PatchLensError, match="Expected a CVE ID") as usage:
        load_advisory(tmp_path / "missing.json")
    assert usage.value.exit_code == 1


def test_advisory_terms_find_acronyms_identifiers_and_components() -> None:
    terms = advisory_terms(CLFS)
    assert {"clfs", "clf"} <= terms.keywords
    assert not terms.identifiers
    assert "windows" not in terms.keywords | terms.words

    linux = advisory_terms(
        Advisory(
            id="CVE-2099-0002",
            source="nvd",
            description="ksmbd: fix use-after-free in smb2_open() and SMB2 locks",
            component="ksmbd",
            keywords=("ksmbd_conn",),
        )
    )
    assert linux.identifiers == {"smb2_open", "ksmbd_conn"}
    assert {"ksmbd", "smb2", "conn"} <= linux.keywords
    assert name_tokens("CClfsBaseFilePersisted::AddContainer") >= {
        "clfs",
        "base",
        "persisted",
        "add",
        "container",
    }
    assert name_tokens("__x64_sys_openat") == {"x64", "sys", "openat"}


def test_match_parts_follow_the_documented_weights() -> None:
    terms = advisory_terms(CLFS)
    exact = match_parts(
        terms,
        names=("CClfsBaseFilePersisted::AddContainer",),
        hit_cwes=[("CWE-416", "CWE-362")],
        file_names=("clfs.sys",),
    )
    assert exact == {"cwe": 1.0, "impact": 1.0, "name": 0.7, "component": 1.0}
    assert combine(exact) == pytest.approx(0.40 + 0.20 + 0.25 * 0.7 + 0.15)

    # CWE-415 (double free) is in the same lifetime family as CWE-416.
    related = match_parts(
        terms, names=("memcpy_s",), hit_cwes=[("CWE-415",)], file_names=("ntfs.sys",)
    )
    assert related == {"cwe": 0.6, "impact": 1.0, "name": 0.0, "component": 0.0}
    # A null check fixes denial of service or elevation, but not information leaks.
    leak = advisory_terms(Advisory(id="x", source="local", impact="info_disclosure"))
    assert (
        match_parts(leak, names=(), hit_cwes=[("CWE-476",)], file_names=())["impact"]
        == 0.0
    )
    # Rules without a CWE, such as feature flags, count half for the impact.
    flag = match_parts(terms, names=(), hit_cwes=[()], file_names=())
    assert flag == {"cwe": 0.0, "impact": 0.5, "name": 0.0, "component": 0.0}
    generic = advisory_terms(Advisory(id="x", source="local", cwe=("CWE-20",)))
    assert (
        match_parts(generic, names=(), hit_cwes=[("CWE-787",)], file_names=())["cwe"]
        == 0.3
    )
    # No rule hit: CWE and impact cannot agree.
    assert match_parts(terms, names=(None,), hit_cwes=[], file_names=(None,)) == {
        "cwe": 0.0,
        "impact": 0.0,
        "name": 0.0,
        "component": 0.0,
    }

    win32k = advisory_terms(
        Advisory(id="x", source="local", component="Windows Win32K - GRFX")
    )
    assert (
        match_parts(win32k, names=(), hit_cwes=[], file_names=("win32kfull.sys",))[
            "component"
        ]
        == 0.7
    )
    named = advisory_terms(
        Advisory(id="x", source="local", description="Fix CmpParseKey() handling")
    )
    assert (
        match_parts(named, names=("_CmpParseKey@40",), hit_cwes=[], file_names=())[
            "name"
        ]
        == 1.0
    )
    assert families(416) == {"lifetime"} and families(9999) == frozenset()
