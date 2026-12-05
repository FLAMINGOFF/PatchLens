"""The bearer-authenticated PatchLens local analysis API."""

import re
import secrets
from pathlib import Path

from fastapi import FastAPI, Request, Security
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response
from fastapi.security import HTTPBearer
from starlette.middleware.base import RequestResponseEndpoint
from starlette.middleware.trustedhost import TrustedHostMiddleware

from patchlens import _core
from patchlens.errors import PatchLensError
from patchlens.session import Session

_WEB_DIR = Path(__file__).resolve().with_name("_web")
_ASSET = re.compile(r"[A-Za-z0-9_-]+\.(?:js|css|png|svg|webp|woff2)")
_WEB_HEADERS = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}
_WEB_MEDIA_TYPES = {".html": "text/html", ".js": "text/javascript", ".css": "text/css"}
_ERRORS = {
    1: (422, "Invalid session request / 会话请求无效"),
    2: (404, "Session data not found / 未找到会话数据"),
}


def _web_file(path: Path) -> FileResponse | None:
    resolved = path.resolve()
    if resolved.parent != path.parent or not resolved.is_file():
        return None
    return FileResponse(
        resolved, media_type=_WEB_MEDIA_TYPES.get(path.suffix), headers=_WEB_HEADERS
    )


def create_app(
    session: Session | None = None,
    *,
    cache_dir: Path | None = None,
    install_dir: Path | None = None,
) -> FastAPI:
    """Create an isolated app and generate an access token for this instance."""
    from patchlens.server.annotations import annotation_router
    from patchlens.server.detail import detail_router
    from patchlens.server.link import link_router
    from patchlens.server.read import read_router

    bearer = HTTPBearer(auto_error=False, scheme_name="PatchLensToken")
    app = FastAPI(
        title="PatchLens Local API",
        version=_core.version(),
        openapi_url=None,
        docs_url=None,
        redoc_url=None,
        dependencies=[Security(bearer)],
        responses={401: {"description": "Missing or invalid access token"}},
    )
    token = secrets.token_urlsafe(32)
    app.state.access_token = token
    app.state.session = session
    if session is not None:
        cache_dir = cache_dir or session.cache_dir
        install_dir = install_dir or session.install_dir
    app.state.cache_dir = cache_dir
    app.state.install_dir = install_dir
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1"])

    @app.middleware("http")
    async def require_token(
        request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        path = request.url.path
        if request.method in {"GET", "HEAD"} and (
            path == "/"
            or path.startswith("/assets/")
            and _ASSET.fullmatch(path.removeprefix("/assets/"))
        ):
            return await call_next(request)
        # Authenticate before routing or parsing request bodies, including OpenAPI.
        credentials = await bearer(request)
        if (
            credentials is None
            or len(request.headers.getlist("authorization")) != 1
            or not secrets.compare_digest(
                credentials.credentials.encode("utf-8"), token.encode("ascii")
            )
        ):
            return JSONResponse(
                {"detail": "Valid access token required / 需要有效的访问令牌"},
                status_code=401,
                headers={"WWW-Authenticate": "Bearer", "Cache-Control": "no-store"},
            )
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(PatchLensError)
    async def session_error(request: Request, error: PatchLensError) -> JSONResponse:
        status, detail = _ERRORS.get(
            error.exit_code, (500, "Session operation failed / 会话操作失败")
        )
        return JSONResponse({"detail": detail}, status_code=status)

    app.include_router(read_router())
    app.include_router(detail_router())
    app.include_router(annotation_router())
    app.include_router(link_router())

    @app.api_route("/", methods=["GET", "HEAD"], include_in_schema=False)
    def web_index() -> Response:
        return _web_file(_WEB_DIR / "index.html") or PlainTextResponse(
            "The web interface has not been built. Run just build-web.\n"
            "网页界面尚未构建。请运行 just build-web。\n",
            status_code=503,
            headers=_WEB_HEADERS,
        )

    @app.api_route("/assets/{name}", methods=["GET", "HEAD"], include_in_schema=False)
    def web_asset(name: str) -> Response:
        if _ASSET.fullmatch(name):
            response = _web_file(_WEB_DIR / "assets" / name)
            if response is not None:
                return response
        return Response(status_code=404, headers=_WEB_HEADERS)

    @app.get("/openapi.json", include_in_schema=False)
    def openapi_document() -> JSONResponse:
        return JSONResponse(app.openapi())

    return app
