"""Errors carrying the PatchLens command-line exit code."""


class PatchLensError(RuntimeError):
    """An expected failure in a PatchLens operation."""

    def __init__(self, message: str, *, exit_code: int) -> None:
        super().__init__(message)
        self.exit_code = exit_code
