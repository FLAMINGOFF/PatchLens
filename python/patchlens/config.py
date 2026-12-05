"""Resolve PatchLens settings shared by the command line and Python API."""

import json
import os
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from patchlens.backends.base import DEFAULT_ANALYSIS_TIMEOUT_S

_FILE_KEYS = {
    "cache_dir": "PATCHLENS_CACHE_DIR",
    "lang": "PATCHLENS_LANG",
    "json": "PATCHLENS_JSON",
    "verbosity": "PATCHLENS_VERBOSITY",
    "backend": "PATCHLENS_BACKEND",
    "symbols": "PATCHLENS_SYMBOLS",
    "ghidra_install_dir": "GHIDRA_INSTALL_DIR",
    "analysis_timeout_s": "PATCHLENS_ANALYSIS_TIMEOUT_S",
}
_CORE_SECTIONS = ("features", "matcher", "differ")
# Read by patchlens.llm.config, so that model settings never reach Settings.
LLM_SECTION = "llm"
_UNSET = object()


class ConfigError(ValueError):
    """A selected configuration source or setting is invalid."""


@dataclass(frozen=True)
class Settings:
    cache_dir: Path
    lang: str
    json_output: bool
    verbosity: int
    backend: str
    symbols: str | Path
    ghidra_install_dir: Path | None
    analysis_timeout_s: int
    core: dict[str, object]


@dataclass(frozen=True)
class _Value:
    value: object
    label: str
    directory: Path | None = None
    from_environment: bool = False


def resolve_settings(
    *,
    config: str | Path | Mapping[str, object] | None = None,
    cache_dir: Path | None = None,
    lang: str | None = None,
    json_output: bool | None = None,
    verbosity: int | None = None,
    backend: str | None = None,
    symbols: str | Path | None = None,
) -> Settings:
    """Apply explicit settings over environment, TOML or mapping, and defaults.

    Relative paths declared in a TOML file are based on its directory. Other
    relative paths are based on the working directory. All paths expand ``~``.
    """
    raw, directory = load_config(config)
    unknown = sorted(
        repr(key)
        for key in raw
        if key not in _FILE_KEYS and key not in _CORE_SECTIONS and key != LLM_SECTION
    )
    if unknown:
        raise ConfigError(f"Unknown configuration settings: {', '.join(unknown)}")

    def select(key: str, default: object, explicit: object = None) -> _Value:
        if explicit is not None:
            return _Value(explicit, key)
        env_key = _FILE_KEYS[key]
        if env_key in os.environ:
            return _Value(os.environ[env_key], env_key, from_environment=True)
        if key in raw:
            return _Value(raw[key], key, directory)
        return _Value(default, key)

    cache = select("cache_dir", _UNSET, cache_dir)
    language = select("lang", "en", lang)
    if language.value not in ("en", "zh-CN"):
        raise ConfigError(f"{language.label} must be en or zh-CN")
    symbol_setting = select("symbols", "auto", symbols)
    symbol_value = symbol_setting.value
    install = select("ghidra_install_dir", None)
    return Settings(
        cache_dir=_default_cache() if cache.value is _UNSET else _path(cache),
        lang=_text(language),
        json_output=_boolean(select("json", False, json_output)),
        verbosity=_integer(select("verbosity", 0, verbosity), minimum=-1),
        backend=_text(select("backend", "ghidra", backend)),
        symbols=symbol_value
        if isinstance(symbol_value, str) and symbol_value in ("auto", "none")
        else _path(symbol_setting),
        ghidra_install_dir=None if install.value is None else _path(install),
        analysis_timeout_s=_integer(
            select("analysis_timeout_s", DEFAULT_ANALYSIS_TIMEOUT_S), minimum=1
        ),
        core=_core_settings(raw),
    )


def load_config(
    config: str | Path | Mapping[str, object] | None,
) -> tuple[Mapping[str, object], Path | None]:
    """Read the selected TOML file or mapping and the directory it came from."""
    if isinstance(config, Mapping):
        return config, None
    if config is None:
        config = os.environ.get("PATCHLENS_CONFIG")
    required = config is not None
    selected = (
        _home() / ".config" / "patchlens" / "config.toml" if config is None else config
    )
    path = _path(_Value(selected, "configuration path"))
    try:
        with path.open("rb") as file:
            return tomllib.load(file), path.parent
    except FileNotFoundError as error:
        if not required:
            return {}, None
        raise ConfigError(f"Configuration file not found: {path}") from error
    except (OSError, UnicodeError, tomllib.TOMLDecodeError) as error:
        raise ConfigError(f"Cannot load configuration file {path}: {error}") from error


def _home() -> Path:
    try:
        return Path.home()
    except RuntimeError as error:
        raise ConfigError("Cannot determine the home directory") from error


def _default_cache() -> Path:
    xdg = os.environ.get("XDG_CACHE_HOME")
    root = Path(xdg) if xdg and Path(xdg).is_absolute() else _home() / ".cache"
    return _path(_Value(root / "patchlens", "cache_dir"))


def _path(option: _Value) -> Path:
    value = option.value
    if not isinstance(value, (str, Path)) or (
        isinstance(value, str) and not value.strip()
    ):
        raise ConfigError(f"{option.label} must be a nonempty path")
    try:
        path = Path(value).expanduser()
        if not path.is_absolute() and option.directory is not None:
            path = option.directory / path
        return path.resolve()
    except (OSError, RuntimeError, ValueError) as error:
        raise ConfigError(f"Invalid path for {option.label}: {value!s}") from error


def _text(option: _Value) -> str:
    if not isinstance(option.value, str) or not option.value.strip():
        raise ConfigError(f"{option.label} must be a nonempty string")
    return option.value.strip()


def _boolean(option: _Value) -> bool:
    value = option.value
    if option.from_environment and isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in ("1", "true", "yes", "on"):
            return True
        if normalized in ("0", "false", "no", "off"):
            return False
    if isinstance(value, bool):
        return value
    raise ConfigError(f"{option.label} must be a boolean")


def _integer(option: _Value, *, minimum: int) -> int:
    value = option.value
    if option.from_environment and isinstance(value, str):
        try:
            value = int(value)
        except ValueError as error:
            raise ConfigError(f"{option.label} must be an integer") from error
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ConfigError(
            f"{option.label} must be an integer greater than or equal to {minimum}"
        )
    return value


def _core_settings(raw: Mapping[str, object]) -> dict[str, object]:
    core = {}
    for name in _CORE_SECTIONS:
        if name in raw:
            section = raw[name]
            if not isinstance(section, Mapping):
                raise ConfigError(f"{name} must be a configuration table")
            core[name] = dict(section)
    try:
        # Copy nested containers and reject values that cannot be passed to Rust.
        result: dict[str, object] = json.loads(json.dumps(core, allow_nan=False))
    except (TypeError, ValueError) as error:
        raise ConfigError(
            f"Core configuration must contain JSON-compatible values: {error}"
        ) from error
    return result
