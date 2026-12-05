import re
from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient
from patchlens.server import create_app

_ENDPOINTS = {
    "/api/session": ("get", "post"),
    "/api/candidates": ("get",),
    "/api/functions/{match_id}/diff": ("get",),
    "/api/functions/{match_id}/cfg": ("get",),
    "/api/functions/{match_id}/instructions": ("get",),
    "/api/functions/{match_id}/pseudocode": ("get", "post"),
    "/api/functions/{match_id}/callgraph": ("get",),
    "/api/functions/{match_id}/annotations": ("get", "post"),
    "/api/link/sides": ("get",),
    "/api/link/coloring": ("get",),
    "/api/link/cursor": ("get", "post"),
}


@pytest.fixture
def api() -> Iterator[tuple[TestClient, str]]:
    app = create_app()
    with TestClient(app, base_url="http://127.0.0.1") as client:
        yield client, app.state.access_token


@pytest.mark.parametrize(
    ("method", "path"),
    [
        (method, path.replace("{match_id}", "1"))
        for path, methods in _ENDPOINTS.items()
        for method in methods
    ]
    + [("get", "/openapi.json"), ("get", "/unknown")],
)
def test_every_route_authenticates_before_routing_or_body_validation(
    api: tuple[TestClient, str], method: str, path: str
) -> None:
    client, _ = api
    response = client.request(
        method,
        path,
        content="invalid json",
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"


def test_openapi_describes_all_protected_endpoints(api: tuple[TestClient, str]) -> None:
    client, token = api
    assert re.fullmatch(r"[A-Za-z0-9_-]{43}", token)
    assert create_app().state.access_token != token
    response = client.get("/openapi.json", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    assert token not in response.text
    schema = response.json()
    assert schema["components"]["securitySchemes"]["PatchLensToken"] == {
        "type": "http",
        "scheme": "bearer",
    }
    assert set(schema["paths"]) == set(_ENDPOINTS)
    for path, methods in _ENDPOINTS.items():
        for method in methods:
            operation = schema["paths"][path][method]
            assert operation["security"] == [{"PatchLensToken": []}]
            assert "401" in operation["responses"]


def test_rejects_wrong_and_ambiguous_credentials(api: tuple[TestClient, str]) -> None:
    client, token = api
    for authorization in (f"Basic {token}", "Bearer wrong", "Bearer"):
        result = client.get("/openapi.json", headers={"Authorization": authorization})
        assert result.status_code == 401
    result = client.get(
        "/openapi.json",
        headers=[
            ("Authorization", f"Bearer {token}"),
            ("Authorization", "Bearer wrong"),
        ],
    )
    assert result.status_code == 401
    result = client.get("/openapi.json", params={"token": token})
    assert result.status_code == 401


def test_authorized_requests_require_loopback_host_and_session(
    api: tuple[TestClient, str],
) -> None:
    client, token = api
    headers = {"Authorization": f"Bearer {token}"}
    result = client.get("/api/session", headers=headers)
    assert result.status_code == 409
    result = client.get("/openapi.json", headers={**headers, "Host": "example.test"})
    assert result.status_code == 400
