"""Shared inputs for session-backed API routes."""

from typing import Annotated

from fastapi import Depends, HTTPException, Path, Request

from patchlens.session import Session


def require_session(request: Request) -> Session:
    session = getattr(request.app.state, "session", None)
    if not isinstance(session, Session):
        raise HTTPException(409, "No session is open / 尚未打开会话")
    return session


SessionParam = Annotated[Session, Depends(require_session)]
MatchIdParam = Annotated[int, Path(gt=0, le=2**63 - 1)]
