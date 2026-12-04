"""Describe ranked changes as a SARIF 2.1.0 log."""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from urllib.parse import quote

from patchlens import _core
from patchlens.rules.model import Rule
from patchlens.session import Candidate, CandidateEndpoint, SessionSummary

SCHEMA_URI = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/"
    "sarif-schema-2.1.0.json"
)
INFORMATION_URI = "https://github.com/FLAMINGOFF/PatchLens"
CHANGED_RULE = "patchlens.changed-function"
_CWE = re.compile(r"CWE-([1-9][0-9]*)")
_MESSAGES = {
    "en": {
        "changed_rule": "Changed function",
        "changed_help": "A function that differs between the old and new builds.",
        "rule_help": "A structural rule matched the change.",
        "matched": "Changed function {name}",
        "added": "Added function {name}",
        "removed": "Removed function {name}",
        "rank": "Rank {rank}, score {score}.",
        "rules": "Rules: {rules}.",
        "no_rules": "No structural rule matched.",
        "old": "Old function {name}",
        "unnamed": "unnamed function",
    },
    "zh-CN": {
        "changed_rule": "变更函数",
        "changed_help": "新旧两版之间有差异的函数。",
        "rule_help": "结构规则命中了这处变化。",
        "matched": "变更函数 {name}",
        "added": "新增函数 {name}",
        "removed": "删除函数 {name}",
        "rank": "名次 {rank}，分数 {score}。",
        "rules": "命中规则：{rules}。",
        "no_rules": "没有命中结构规则。",
        "old": "旧版函数 {name}",
        "unnamed": "未命名函数",
    },
}


@dataclass(frozen=True, slots=True)
class SideInfo:
    """One compared file as SARIF records it."""

    side: str
    file_name: str
    sha256: str
    image_base: int


def render_sarif(
    *,
    session_name: str,
    summary: SessionSummary,
    sides: Sequence[SideInfo],
    candidates: Sequence[Candidate],
    rules: Mapping[str, Rule],
    advisory: str | None = None,
    lang: str = "en",
) -> dict[str, object]:
    """Return one run whose results follow the saved candidate ranking."""
    if lang not in _MESSAGES:
        raise ValueError(f"Unsupported report language {lang!r}")
    text = _MESSAGES[lang]
    hit_ids = sorted(
        {hit.rule_id for candidate in candidates for hit in candidate.rules}
    )
    descriptors = [
        {
            "id": CHANGED_RULE,
            "name": "ChangedFunction",
            "shortDescription": {"text": text["changed_rule"]},
            "fullDescription": {"text": text["changed_help"]},
            "defaultConfiguration": {"level": "note"},
            "properties": {"tags": ["patch-diff"]},
        },
        *(_descriptor(rule_id, rules.get(rule_id), text, lang) for rule_id in hit_ids),
    ]
    index = {
        rule_id: position for position, rule_id in enumerate((CHANGED_RULE, *hit_ids))
    }
    by_side = {side.side: position for position, side in enumerate(sides)}
    results = [
        _result(candidate, sides, by_side, index, text) for candidate in candidates
    ]
    run_properties: dict[str, object] = {"session": session_name, "summary": summary}
    if advisory is not None:
        run_properties["advisory"] = advisory
    return {
        "$schema": SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "PatchLens",
                        "semanticVersion": _core.version(),
                        "informationUri": INFORMATION_URI,
                        "rules": descriptors,
                    }
                },
                "artifacts": [
                    {
                        "location": {"uri": quote(side.file_name)},
                        "hashes": {"sha-256": side.sha256},
                        "roles": ["analysisTarget"],
                        "properties": {"side": side.side, "imageBase": side.image_base},
                    }
                    for side in sides
                ],
                "language": lang,
                "results": results,
                "properties": run_properties,
            }
        ],
    }


def _descriptor(
    rule_id: str, rule: Rule | None, text: Mapping[str, str], lang: str
) -> dict[str, object]:
    descriptor: dict[str, object] = {"id": rule_id}
    if rule is None:
        descriptor["defaultConfiguration"] = {"level": "warning"}
        descriptor["properties"] = {"tags": ["security", "patch-diff"]}
        return descriptor
    title = rule.title if isinstance(rule.title, str) else rule.title.get(lang)
    if title is None and not isinstance(rule.title, str):
        title = rule.title.get("en")
    tags = ["security", "patch-diff"]
    tags += [
        f"external/cwe/cwe-{match[1]}"
        for cwe in rule.cwe
        if (match := _CWE.fullmatch(cwe))
    ]
    if title:
        descriptor["shortDescription"] = {"text": title}
    descriptor["fullDescription"] = {"text": text["rule_help"]}
    descriptor["defaultConfiguration"] = {"level": "warning"}
    descriptor["properties"] = {
        "tags": tags,
        "cwe": list(rule.cwe),
        "weight": rule.weight,
    }
    return descriptor


def _result(
    candidate: Candidate,
    sides: Sequence[SideInfo],
    by_side: Mapping[str, int],
    index: Mapping[str, int],
    text: Mapping[str, str],
) -> dict[str, object]:
    strongest = max(
        candidate.rules,
        key=lambda hit: (hit.strength, hit.rule_id),
        default=None,
    )
    rule_id = CHANGED_RULE if strongest is None else strongest.rule_id
    present = candidate.new if _exists(candidate.new) else candidate.old
    side = "new" if _exists(candidate.new) else "old"
    kind = (
        "matched"
        if _exists(candidate.old) and _exists(candidate.new)
        else "added"
        if side == "new"
        else "removed"
    )
    name = present.name or text["unnamed"]
    message = [text[kind].format(name=name)]
    message.append(
        text["rank"].format(rank=candidate.rank, score=f"{candidate.score:.4g}")
    )
    if candidate.rules:
        hits = ", ".join(hit.rule_id for hit in candidate.rules)
        message.append(text["rules"].format(rules=hits))
    else:
        message.append(text["no_rules"])
    result: dict[str, object] = {
        "ruleId": rule_id,
        "ruleIndex": index[rule_id],
        "level": "note" if strongest is None else "warning",
        "rank": round(100 * min(1.0, max(0.0, candidate.score)), 4),
        "message": {"text": " ".join(message)},
        "locations": [_location(0, present, sides[by_side[side]], by_side[side])],
        "partialFingerprints": {
            "patchlensFunction/v1": f"{_hex(candidate.old.rva)}:{_hex(candidate.new.rva)}"
        },
        "properties": {
            "matchId": candidate.match_id,
            "score": candidate.score,
            "breakdown": dict(candidate.breakdown),
            "cwe": list(candidate.cwe),
            "rules": [
                {"id": hit.rule_id, "strength": hit.strength} for hit in candidate.rules
            ],
            **(
                {"noiseRatio": candidate.noise_ratio}
                if candidate.noise_ratio is not None
                else {}
            ),
        },
    }
    if kind == "matched":
        old = _location(1, candidate.old, sides[by_side["old"]], by_side["old"])
        old["message"] = {
            "text": text["old"].format(name=candidate.old.name or text["unnamed"])
        }
        result["relatedLocations"] = [old]
    return result


def _location(
    identifier: int, end: CandidateEndpoint, side: SideInfo, artifact: int
) -> dict[str, object]:
    physical: dict[str, object] = {
        "artifactLocation": {"uri": quote(side.file_name), "index": artifact}
    }
    if end.rva is not None:
        address: dict[str, object] = {
            "absoluteAddress": side.image_base + end.rva,
            "kind": "function",
            "properties": {"rva": end.rva},
        }
        if end.name:
            address["name"] = end.name
        physical["address"] = address
    location: dict[str, object] = {"id": identifier, "physicalLocation": physical}
    if end.name:
        location["logicalLocations"] = [{"name": end.name, "kind": "function"}]
    return location


def _exists(end: CandidateEndpoint) -> bool:
    return end.rva is not None or end.name is not None


def _hex(value: int | None) -> str:
    return "-" if value is None else f"0x{value:x}"
