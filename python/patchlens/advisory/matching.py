"""Measure how well a changed function agrees with an advisory."""

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import PureWindowsPath

from patchlens.advisory import Advisory

# adv(f) = 0.40 cwe + 0.20 impact + 0.25 name + 0.15 component, each part in [0, 1].
PART_WEIGHTS = {"cwe": 0.40, "impact": 0.20, "name": 0.25, "component": 0.15}
SAME_CWE = 1.0
RELATED_CWE = 0.6
GENERIC_CWE = 0.3
UNCLASSIFIED_RULE = 0.5
IDENTIFIER_MATCH = 1.0
KEYWORD_MATCH = 0.7
WORD_MATCH = 0.3
PREFIX_MATCH = 0.7

_ALL = frozenset(
    {"rce", "eop", "info_disclosure", "dos", "bypass", "spoofing", "tampering"}
)
_MEMORY = frozenset({"rce", "eop", "info_disclosure", "dos"})
# Weakness families and the impacts their fixes commonly address.
FAMILIES: dict[str, tuple[frozenset[int], frozenset[str]]] = {
    "bounds": (
        frozenset(
            {119, 120, 121, 122, 123, 124, 125, 126, 127, 129, 130, 131, 170, 193}
            | {242, 676, 786, 787, 788, 805, 806, 1284}
        ),
        _MEMORY,
    ),
    "integer": (
        frozenset({128, 189, 190, 191, 192, 194, 195, 196, 197, 369, 680, 681, 682}),
        _MEMORY,
    ),
    "lifetime": (
        frozenset({415, 416, 562, 590, 672, 761, 762, 763, 825, 911, 1341}),
        _MEMORY,
    ),
    "concurrency": (
        frozenset({362, 364, 366, 367, 412, 413, 414, 662, 667, 820, 821, 833}),
        _MEMORY,
    ),
    "null": (frozenset({476, 690}), frozenset({"dos", "eop"})),
    "initialization": (
        frozenset({456, 457, 665, 824, 908, 909}),
        frozenset({"info_disclosure", "eop", "rce"}),
    ),
    "exposure": (
        frozenset({200, 201, 203, 209, 212, 226, 497, 532}),
        frozenset({"info_disclosure"}),
    ),
    "access": (
        frozenset({250, 264, 266, 268, 269, 272, 276, 280, 281, 284, 285, 639})
        | frozenset({668, 732, 749, 862, 863, 1220}),
        frozenset({"eop", "bypass", "info_disclosure", "tampering", "spoofing"}),
    ),
    "path": (
        frozenset({22, 23, 36, 41, 59, 61, 62, 64, 65, 73, 610, 706}),
        frozenset({"eop", "info_disclosure", "tampering", "bypass", "dos"}),
    ),
    "pointer": (frozenset({781, 782, 822, 823}), _MEMORY),
    "type": (frozenset({588, 704, 843}), frozenset({"rce", "eop"})),
    "resource": (
        frozenset({400, 401, 404, 674, 770, 772, 789, 834, 835}),
        frozenset({"dos"}),
    ),
    "authentication": (
        frozenset({287, 288, 290, 294, 295, 306, 345, 346, 347, 352, 1390}),
        frozenset({"spoofing", "bypass", "eop"}),
    ),
}
# Broad weaknesses that do not name a fix pattern, such as improper input validation.
GENERIC_CWES = frozenset({16, 20, 664, 691, 693, 703, 707, 710, 754, 755})

_IMPACT_PHRASE = re.compile(
    r"\b(?:remote code execution|elevation of privilege|information disclosure|"
    r"denial of service|security feature bypass|spoofing|tampering)\b.*$",
    re.I,
)
_VENDOR = re.compile(r"^(?:microsoft|windows)\s+", re.I)
_WORD = re.compile(r"[A-Za-z][A-Za-z0-9]*")
_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_~][A-Za-z0-9_]*)*(\(\))?")
_CAMEL = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+[0-9]*|[A-Z]+[0-9]*|[0-9]+")
_STOP_ACRONYMS = frozenset(
    {"api", "cve", "cwe", "dll", "eop", "exe", "msrc", "nvd", "rce", "sys", "url"}
)
# Words that occur in many advisories or function names and identify nothing.
STOPWORDS = frozenset(
    """
    access accessing affected after allow allows already alloc allocate and another
    any application applications arbitrary attack attacker attackers base before
    buffer bypass call calls certain check checks client close code common component
    components condition confusion could crafted create data denial dereference
    disclosure does driver drivers due elevation entry error execute execution
    exploit exploited exploitation feature file files fix fixed fixes flaw following
    for free from function functions gain get handle handler handling heap improper
    incorrect information init input integer issue kernel lead leads length library
    linux local log manager memory microsoft mode module network null object objects
    open out overflow packet packets pointer prior privilege privileges process
    processes protocol query race read remote request requests resolved security
    server service services set size spoofing stack successfully system systems
    tampering that the this thread threads type update use user users validation
    value values version versions via vulnerability vulnerabilities when which
    windows with write
    """.split()
)


@dataclass(frozen=True, slots=True)
class AdvisoryTerms:
    """Tokens extracted once from an advisory."""

    advisory: Advisory
    cwes: frozenset[int]
    identifiers: frozenset[str]
    keywords: frozenset[str]
    words: frozenset[str]
    files: frozenset[str]


def advisory_terms(advisory: Advisory) -> AdvisoryTerms:
    """Split an advisory into identifiers, distinctive keywords and plain words."""
    named = [text for text in (advisory.title, advisory.component) if text]
    identifiers: set[str] = set()
    keywords: set[str] = set()
    words: set[str] = set()
    for text in named:
        subject = _VENDOR.sub("", _IMPACT_PHRASE.sub("", text)).strip()
        keywords |= _acronyms(subject)
        for word in _WORD.findall(subject):
            lower = word.lower()
            if lower in STOPWORDS or len(lower) < 3:
                continue
            distinctive = (
                word.isupper()
                or any(character.isdigit() for character in word)
                or any(character.isupper() for character in word[1:])
                or text is advisory.component
            )
            (keywords if distinctive else words).add(lower)
    for text in [*named, advisory.description or "", *advisory.keywords]:
        for match in _IDENTIFIER.finditer(text):
            name = match[0].removesuffix("()")
            if _is_identifier(name, called=match[1] is not None):
                identifiers.add(_bare(name))
                keywords |= {
                    token
                    for token in name_tokens(name)
                    if len(token) >= 3 and token not in STOPWORDS
                }
        keywords |= {
            word.lower()
            for word in _WORD.findall(text)
            if word.isupper() and len(word) >= 3 and word.lower() not in STOPWORDS
        }
    for keyword in advisory.keywords:
        keywords |= {token for token in name_tokens(keyword) if len(token) >= 3}
        keywords.add(keyword.lower())
    keywords -= _STOP_ACRONYMS
    files = frozenset(_stem(name) for name in advisory.files if _stem(name))
    return AdvisoryTerms(
        advisory=advisory,
        cwes=frozenset(int(item.removeprefix("CWE-")) for item in advisory.cwe),
        identifiers=frozenset(identifiers),
        keywords=frozenset(keywords | files),
        words=frozenset(words - keywords),
        files=files,
    )


def name_tokens(name: str) -> frozenset[str]:
    """Lowercase pieces of a symbol name, split at separators and case changes."""
    tokens = set()
    for piece in re.split(r"[^A-Za-z0-9]+", name):
        if not piece:
            continue
        tokens.add(piece.lower())
        tokens.update(part.lower() for part in _CAMEL.findall(piece))
    return frozenset(tokens)


def match_parts(
    terms: AdvisoryTerms,
    *,
    names: Iterable[str | None],
    hit_cwes: Sequence[Sequence[str]],
    file_names: Iterable[str | None],
) -> dict[str, float]:
    """Score the four advisory parts for one changed function."""
    return {
        "cwe": _cwe_part(terms, hit_cwes),
        "impact": _impact_part(terms, hit_cwes),
        "name": _name_part(terms, names),
        "component": _component_part(terms, file_names),
    }


def combine(parts: dict[str, float]) -> float:
    """Weight the parts into adv(f), which stays within [0, 1]."""
    total = sum(PART_WEIGHTS[name] * value for name, value in parts.items())
    return round(min(1.0, max(0.0, total)), 6)


def families(cwe: int) -> frozenset[str]:
    return frozenset(name for name, (members, _) in FAMILIES.items() if cwe in members)


def _cwe_part(terms: AdvisoryTerms, hit_cwes: Sequence[Sequence[str]]) -> float:
    found = {int(item.removeprefix("CWE-")) for cwes in hit_cwes for item in cwes}
    if not terms.cwes or not found:
        return 0.0
    if terms.cwes & found:
        return SAME_CWE
    hit_families = set().union(*(families(cwe) for cwe in found))
    if any(families(cwe) & hit_families for cwe in terms.cwes):
        return RELATED_CWE
    return GENERIC_CWE if terms.cwes & GENERIC_CWES else 0.0


def _impact_part(terms: AdvisoryTerms, hit_cwes: Sequence[Sequence[str]]) -> float:
    impact = terms.advisory.impact
    if impact is None or not hit_cwes:
        return 0.0
    best = 0.0
    for cwes in hit_cwes:
        allowed: set[str] = set()
        classified = False
        for item in cwes:
            number = int(item.removeprefix("CWE-"))
            for family in families(number):
                classified = True
                allowed |= FAMILIES[family][1]
            if number in GENERIC_CWES:
                classified = True
                allowed |= _ALL
        if not classified:
            best = max(best, UNCLASSIFIED_RULE)
        elif impact in allowed:
            return 1.0
    return best


def _name_part(terms: AdvisoryTerms, names: Iterable[str | None]) -> float:
    best = 0.0
    for name in names:
        if not name:
            continue
        if _bare(name) in terms.identifiers:
            return IDENTIFIER_MATCH
        tokens = name_tokens(name)
        if tokens & terms.keywords:
            best = max(best, KEYWORD_MATCH)
        elif tokens & terms.words:
            best = max(best, WORD_MATCH)
    return best


def _component_part(terms: AdvisoryTerms, file_names: Iterable[str | None]) -> float:
    best = 0.0
    for file_name in file_names:
        stem = _stem(file_name)
        if not stem:
            continue
        if stem in terms.files or stem in terms.keywords:
            return 1.0
        if any(
            len(keyword) >= 3 and (stem.startswith(keyword) or keyword.startswith(stem))
            for keyword in terms.keywords
            if len(stem) >= 3
        ):
            best = max(best, PREFIX_MATCH)
        elif stem in terms.words:
            best = max(best, WORD_MATCH)
    return best


def _acronyms(subject: str) -> set[str]:
    """Initials of capitalized word runs, such as CLFS for Common Log File System."""
    found = set()
    run: list[str] = []
    for word in [*_WORD.findall(subject), ""]:
        if word[:1].isupper():
            run.append(word)
            continue
        # Prefixes of the run name the component; suffixes are usually "Driver".
        for end in range(3, len(run) + 1):
            found.add("".join(part[0] for part in run[:end]).lower())
        run = []
    return found


def _is_identifier(name: str, *, called: bool) -> bool:
    if len(name) < 3:
        return False
    return (
        called
        or "_" in name.strip("_")
        or "::" in name
        or bool(re.search(r"[a-z][A-Z]", name))
    )


def _bare(name: str) -> str:
    """The function name without class, arguments or leading underscores."""
    method = name.split("(", 1)[0].rsplit("::", 1)[-1]
    # x86 stdcall names carry the argument size, as in _CmpParseKey@40.
    return re.sub(r"@[0-9]+$", "", method).lstrip("_").lower()


def _stem(file_name: str | None) -> str:
    if not file_name:
        return ""
    name = PureWindowsPath(file_name).name.lower()
    return name.rsplit(".", 1)[0] if "." in name else name
