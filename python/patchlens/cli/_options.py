"""Resolve global configuration after command-specific options are known."""

from dataclasses import dataclass
from pathlib import Path

from patchlens.config import Settings, resolve_settings


@dataclass(frozen=True)
class GlobalOptions:
    config: Path | None = None
    cache_dir: Path | None = None
    lang: str | None = None
    json_output: bool | None = None
    verbosity: int | None = None

    def resolve(
        self,
        *,
        backend: str | None = None,
        symbols: str | None = None,
        json_output: bool | None = None,
    ) -> Settings:
        return resolve_settings(
            config=self.config,
            cache_dir=self.cache_dir,
            lang=self.lang,
            json_output=self.json_output if json_output is None else json_output,
            verbosity=self.verbosity,
            backend=backend,
            symbols=symbols,
        )
