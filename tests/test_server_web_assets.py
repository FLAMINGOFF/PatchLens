from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from patchlens import server

_INDEX = (
    '<main>PatchLens</main><script type="module" src="/assets/index-test.js"></script>'
)
_SCRIPT = 'document.title = "PatchLens";'


def test_only_web_shell_and_bundled_assets_are_public(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    web = tmp_path / "web"
    assets = web / "assets"
    assets.mkdir(parents=True)
    (web / "index.html").write_text(_INDEX, encoding="utf-8")
    (assets / "index-test.js").write_text(_SCRIPT, encoding="utf-8")
    (assets / "local.txt").write_text("outside the web asset types", encoding="utf-8")
    monkeypatch.setattr(server, "_WEB_DIR", web.resolve())
    app = server.create_app()

    with TestClient(app, base_url="http://127.0.0.1") as client:
        for path, expected, media_type in (
            ("/", _INDEX, "text/html"),
            ("/assets/index-test.js", _SCRIPT, "text/javascript"),
        ):
            response = client.get(path)
            assert response.status_code == 200
            assert response.text == expected
            assert response.headers["Content-Type"].startswith(media_type)
            assert response.headers["Cache-Control"] == "no-store"
            head = client.head(path)
            assert head.status_code == 200
            assert head.content == b""
            assert client.post(path).status_code == 401

        for path in (
            "/openapi.json",
            "/api/session",
            "/api/candidates",
            "/index.html",
            "/assets/local.txt",
            "/assets/folder/index-test.js",
            "/assets/%2e%2e%2findex.html",
        ):
            assert client.get(path).status_code == 401
        assert client.get("/assets/unbuilt.js").status_code == 404
        assert client.get("/", headers={"Host": "example.test"}).status_code == 400


def test_unbuilt_web_shell_leaves_authenticated_api_available(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(server, "_WEB_DIR", tmp_path / "unbuilt")
    cache_dir, install_dir = tmp_path / "cache", tmp_path / "ghidra"
    app = server.create_app(cache_dir=cache_dir, install_dir=install_dir)
    assert app.state.cache_dir == cache_dir
    assert app.state.install_dir == install_dir

    with TestClient(app, base_url="http://127.0.0.1") as client:
        response = client.get("/")
        assert response.status_code == 503
        assert "just build-web" in response.text
        response = client.get(
            "/openapi.json",
            headers={"Authorization": f"Bearer {app.state.access_token}"},
        )
        assert response.status_code == 200
