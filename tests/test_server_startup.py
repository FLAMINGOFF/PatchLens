import json
import os
import sqlite3
import subprocess
import sys
from collections.abc import Callable
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path
from queue import Empty, Queue
from threading import Thread
from time import monotonic, sleep
from urllib.parse import urlsplit

import pytest
from jsonschema import Draft202012Validator, ValidationError
from patchlens import _core
from patchlens.cli import app
from patchlens.session import Session
from typer.testing import CliRunner

_SCHEMA_PATH = Path(__file__).resolve().parents[1] / "schemas/serve-v1.schema.json"


@pytest.fixture(autouse=True)
def isolated_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config = tmp_path / "config.toml"
    config.write_text("", encoding="utf-8")
    for key in tuple(os.environ):
        if key.startswith("PATCHLENS_"):
            monkeypatch.delenv(key)
    monkeypatch.setenv("PATCHLENS_CONFIG", str(config))


def test_serve_passes_validated_session_and_global_settings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "local session.pldb"
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.executescript(_core._PLDB_V1_SQL)
        connection.executemany(
            "INSERT INTO meta VALUES (?, ?)",
            [
                ("schema_version", "1"),
                ("patchlens_version", "0.1.0"),
                ("matcher_version", "0.1.0"),
                ("created_at", "2026-12-04T00:00:00Z"),
                ("config_json", "{}"),
            ],
        )
    cache_dir = tmp_path / "cache"

    def serve(
        session: Session | None,
        *,
        port: int,
        announce: Callable[[str, str], None],
        cache_dir: Path | None,
        install_dir: Path | None,
    ) -> None:
        assert session is not None
        assert session.path == path
        assert session.cache_dir == cache_dir == tmp_path / "cache"
        assert session.install_dir == install_dir
        assert port == 8765
        announce("http://127.0.0.1:8765", "test-placeholder")

    monkeypatch.setattr("patchlens.server.serve.run_server", serve)
    result = CliRunner().invoke(
        app, ["--lang", "zh-CN", "--cache-dir", str(cache_dir), "serve", str(path)]
    )
    assert result.exit_code == 0, result.exception
    assert result.stdout.strip() == "http://127.0.0.1:8765"
    assert result.stderr.strip() == "访问令牌：test-placeholder"


def test_serve_rejects_missing_session_before_binding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(*args: object, **kwargs: object) -> None:
        pytest.fail("The server tried to start without validating the session path")

    monkeypatch.setattr("patchlens.server.serve.run_server", fail)
    result = CliRunner().invoke(app, ["serve", str(tmp_path / "missing.pldb")])
    assert result.exit_code == 2
    assert result.stdout == ""


def _next_line(lines: Queue[str]) -> str:
    try:
        return lines.get(timeout=15)
    except Empty:
        pytest.fail("The serve command did not announce its local API", pytrace=False)


def _request_openapi(port: int, headers: dict[str, str]) -> tuple[int, bytes]:
    deadline = monotonic() + 10
    while True:
        with closing(HTTPConnection("127.0.0.1", port, timeout=2)) as connection:
            try:
                connection.request("GET", "/openapi.json", headers=headers)
                response = connection.getresponse()
                return response.status, response.read()
            except OSError:
                if monotonic() >= deadline:
                    pytest.fail("The loopback API did not become ready", pytrace=False)
        sleep(0.05)


def test_serve_binds_ipv4_loopback_and_protects_openapi_without_session() -> None:
    validator = Draft202012Validator(
        json.loads(_SCHEMA_PATH.read_text(encoding="utf-8"))
    )
    lines: Queue[str] = Queue()
    command = [
        sys.executable,
        "-c",
        "from patchlens.cli import app; app()",
        "--json",
        "serve",
        "--port",
        "0",
    ]
    with subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        encoding="utf-8",
    ) as process:
        output = process.stdout
        assert output is not None

        def read() -> None:
            for line in output:
                lines.put(line.strip())

        reader = Thread(target=read, daemon=True)
        reader.start()
        try:
            try:
                address = json.loads(_next_line(lines))
                validator.validate(address)
            except (ValueError, ValidationError):
                pytest.fail(
                    "The serve command returned an invalid startup record",
                    pytrace=False,
                )
            url = urlsplit(address["url"])
            assert url.hostname == "127.0.0.1" and url.port is not None
            label, separator, token = _next_line(lines).partition(": ")
            if label != "Access token" or not separator or not token:
                pytest.fail(
                    "The serve command did not announce its token", pytrace=False
                )

            status, _ = _request_openapi(url.port, {})
            assert status == 401
            status, body = _request_openapi(
                url.port, {"Authorization": f"Bearer {token}"}
            )
            assert status == 200
            assert json.loads(body)["paths"]
        finally:
            if process.poll() is None:
                process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
            reader.join(timeout=1)
