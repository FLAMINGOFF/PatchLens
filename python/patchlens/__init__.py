"""PatchLens binary patch diffing tools."""

from patchlens.api import diff as diff
from patchlens.reports import report as report
from patchlens.session import Candidate as Candidate
from patchlens.session import CandidateEndpoint as CandidateEndpoint
from patchlens.session import Session as Session
from patchlens.session import open_session as open
from patchlens.session.function_diff import FunctionDiff as FunctionDiff
from patchlens.session.function_diff import PseudocodeDiff as PseudocodeDiff

__all__ = [
    "Candidate",
    "CandidateEndpoint",
    "FunctionDiff",
    "PseudocodeDiff",
    "Session",
    "diff",
    "open",
    "report",
]
