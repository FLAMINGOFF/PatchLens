"""The bearer-authenticated PatchLens local analysis API."""

import secrets

from fastapi import FastAPI, Request, Security
from fastapi.responses import JSONResponse, Response
from fastapi.security import HTTPBearer
from starlette.middleware.base import RequestResponseEndpoint
from starlette.middleware.trustedhost import TrustedHostMiddleware

from patchlens import _core
from patchlens.errors import PatchLensError
from patchlens.session import Session

_ERRORS = {
    1: (422, "Invalid session request / 会话请求无效"),
    2: (404, "Session data not found / 未找到会话数据"),
}


def create_app(session: Session | None = None) -> FastAPI:
    """Create an isolated app and generate an access token for this instance."""
    from patchlens.server.annotations import annotation_router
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
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1"])

    @app.middleware("http")
    async def require_token(
        request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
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
    app.include_router(annotation_router())

    @app.get("/openapi.json", include_in_schema=False)
    def openapi_document() -> JSONResponse:
        return JSONResponse(app.openapi())

    return app
