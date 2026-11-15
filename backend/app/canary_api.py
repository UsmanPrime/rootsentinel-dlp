"""HTTP routes of the canary tokens. Visitors are denied by the default-deny route allowlist (visitors.py)."""
from typing import Annotated
from uuid import UUID

from fastapi import Depends

from . import canaries
from .auth import Principal


def install_canary_routes(app, principal):
    db, gateway = app.state.db, app.state.gateway
    Actor = Annotated[Principal, Depends(principal)]

    @app.post("/api/v1/canaries", response_model=canaries.CanaryCreated, status_code=201)
    def create_canary(body: canaries.CanaryInput, actor: Actor):
        """The token and the plain-text decoy are in this response only. Responses are never cached."""
        with db.transaction() as s:
            row, token, decoy = canaries.create(s, actor, body.label, gateway.audit)
            return canaries.CanaryCreated(**canaries.view(row).model_dump(), token=token, decoy=decoy)

    @app.get("/api/v1/canaries", response_model=canaries.CanaryPage)
    def list_canaries(actor: Actor):
        with db.transaction() as s:
            return canaries.CanaryPage(items=canaries.listing(s, actor))

    @app.post("/api/v1/canaries/{canary_id}/revoke", response_model=canaries.CanaryView)
    def revoke_canary(canary_id: UUID, actor: Actor):
        with db.transaction() as s:
            return canaries.revoke(s, actor, str(canary_id), gateway.audit)
