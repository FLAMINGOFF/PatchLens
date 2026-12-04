from pathlib import Path

import pytest
from patchlens.config import ConfigError, Settings, resolve_settings


@pytest.fixture(autouse=True)
def isolated_home(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    home = tmp_path / "home"

    def path_home() -> Path:
        return home

    monkeypatch.setattr(Path, "home", path_home)
    monkeypatch.chdir(tmp_path)
    for key in (
        "PATCHLENS_CONFIG",
        "PATCHLENS_CACHE_DIR",
        "PATCHLENS_LANG",
        "PATCHLENS_JSON",
        "PATCHLENS_VERBOSITY",
        "PATCHLENS_BACKEND",
        "PATCHLENS_SYMBOLS",
        "PATCHLENS_ANALYSIS_TIMEOUT_S",
        "GHIDRA_INSTALL_DIR",
        "XDG_CACHE_HOME",
    ):
        monkeypatch.delenv(key, raising=False)
    return home


def test_defaults_and_absolute_xdg_cache(
    isolated_home: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    defaults = Settings(
        cache_dir=isolated_home / ".cache" / "patchlens",
        lang="en",
        json_output=False,
        verbosity=0,
        backend="ghidra",
        symbols="auto",
        ghidra_install_dir=None,
        analysis_timeout_s=1800,
        core={},
    )
    assert resolve_settings() == defaults
    monkeypatch.setenv("XDG_CACHE_HOME", "relative-xdg")
    assert resolve_settings().cache_dir == defaults.cache_dir
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg"))
    assert resolve_settings().cache_dir == tmp_path / "xdg" / "patchlens"


def test_default_toml_resolves_paths_against_the_file(isolated_home: Path) -> None:
    directory = isolated_home / ".config" / "patchlens"
    directory.mkdir(parents=True)
    (directory / "config.toml").write_text(
        'cache_dir = "fixture cache"\nlang = "zh-CN"\njson = true\n'
        'verbosity = 2\nbackend = "fixture"\nsymbols = "symbols"\n'
        'ghidra_install_dir = "ghidra"\nanalysis_timeout_s = 45\n'
        "[features]\nngram_size = 2\n[matcher]\nseed_pairs = [[1, 2]]\n"
        "[differ]\ntop_k = 7\n",
        encoding="utf-8",
    )
    assert resolve_settings() == Settings(
        cache_dir=directory / "fixture cache",
        lang="zh-CN",
        json_output=True,
        verbosity=2,
        backend="fixture",
        symbols=directory / "symbols",
        ghidra_install_dir=directory / "ghidra",
        analysis_timeout_s=45,
        core={
            "features": {"ngram_size": 2},
            "matcher": {"seed_pairs": [[1, 2]]},
            "differ": {"top_k": 7},
        },
    )


def test_explicit_settings_override_environment_and_selected_toml(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    configuration = tmp_path / "selected.toml"
    configuration.write_text(
        'lang = "en"\njson = true\nbackend = "file"\n', encoding="utf-8"
    )
    for key, value in {
        "PATCHLENS_CONFIG": configuration.name,
        "PATCHLENS_CACHE_DIR": "env cache",
        "PATCHLENS_LANG": "zh-CN",
        "PATCHLENS_JSON": "on",
        "PATCHLENS_VERBOSITY": "-1",
        "PATCHLENS_BACKEND": "env",
        "PATCHLENS_SYMBOLS": "env symbols",
        "PATCHLENS_ANALYSIS_TIMEOUT_S": "90",
        "GHIDRA_INSTALL_DIR": "env ghidra",
    }.items():
        monkeypatch.setenv(key, value)

    assert resolve_settings() == Settings(
        cache_dir=tmp_path / "env cache",
        lang="zh-CN",
        json_output=True,
        verbosity=-1,
        backend="env",
        symbols=tmp_path / "env symbols",
        ghidra_install_dir=tmp_path / "env ghidra",
        analysis_timeout_s=90,
        core={},
    )
    monkeypatch.setenv("PATCHLENS_JSON", "invalid-but-overridden")
    monkeypatch.setenv("PATCHLENS_CONFIG", "not-used.toml")
    assert resolve_settings(
        config=configuration,
        cache_dir=Path("explicit cache"),
        lang="en",
        json_output=False,
        verbosity=0,
        backend="explicit",
        symbols="none",
    ) == Settings(
        cache_dir=tmp_path / "explicit cache",
        lang="en",
        json_output=False,
        verbosity=0,
        backend="explicit",
        symbols="none",
        ghidra_install_dir=tmp_path / "env ghidra",
        analysis_timeout_s=90,
        core={},
    )


def test_a_mapping_replaces_toml_and_copies_core_settings(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("PATCHLENS_CONFIG", "not-used.toml")
    seed_pairs = [[1, 2]]
    settings = resolve_settings(
        config={"symbols": Path("auto"), "matcher": {"seed_pairs": seed_pairs}}
    )
    seed_pairs[0][0] = 9
    assert settings.symbols == tmp_path / "auto"
    assert settings.core == {"matcher": {"seed_pairs": [[1, 2]]}}


def test_explicitly_selected_missing_or_malformed_file_is_a_config_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("PATCHLENS_CONFIG", "missing.toml")
    with pytest.raises(ConfigError, match="Configuration file not found"):
        resolve_settings()

    bad = tmp_path / "bad.toml"
    bad.write_text("[features", encoding="utf-8")
    with pytest.raises(ConfigError, match="Cannot load configuration file"):
        resolve_settings(config=bad)


@pytest.mark.parametrize(
    ("config", "message"),
    [
        ({"lang": "de"}, "lang must be"),
        ({"json": "true"}, "json must be a boolean"),
        ({"verbosity": True}, "verbosity must be an integer"),
        ({"analysis_timeout_s": 0}, "analysis_timeout_s must be an integer"),
        ({"cache_dir": None}, "cache_dir must be a nonempty path"),
        ({"features": [1, 2]}, "features must be a configuration table"),
        ({"matcher": {"min_similarity": float("nan")}}, "JSON-compatible values"),
        ({"backned": "typo"}, "Unknown configuration settings"),
    ],
)
def test_invalid_config_values(config: dict[str, object], message: str) -> None:
    with pytest.raises(ConfigError, match=message):
        resolve_settings(config=config)
