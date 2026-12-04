"""HTTP routes for annotations on one function relation."""

from typing import Annotated, Literal

from fastapi import APIRouter, Body, status
from pydantic import BaseModel, ConfigDict, StringConstraints

from patchlens.server._dependencies import MatchIdParam, SessionParam
from patchlens.session import Annotation
from patchlens.session._annotations import Verdict

_Text = Annotated[str, StringConstraints(pattern=r"\S")]


class _AnnotationBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    author: _Text | None = None


class CreateNote(_AnnotationBody):
    kind: Literal["note"]
    value: _Text


class CreateVerdict(_AnnotationBody):
    kind: Literal["verdict"]
    value: Verdict


def annotation_router() -> APIRouter:
    router = APIRouter(tags=["annotations"])

    @router.get("/api/functions/{match_id}/annotations")
    def annotations(match_id: MatchIdParam, session: SessionParam) -> list[Annotation]:
        return session.annotations(match_id)

    @router.post(
        "/api/functions/{match_id}/annotations", status_code=status.HTTP_201_CREATED
    )
    def annotate(
        match_id: MatchIdParam,
        session: SessionParam,
        annotation: Annotated[CreateNote | CreateVerdict, Body(discriminator="kind")],
    ) -> Annotation:
        return session.annotate(
            f"match:{match_id}",
            annotation.kind,
            annotation.value,
            author=annotation.author,
        )

    return router
