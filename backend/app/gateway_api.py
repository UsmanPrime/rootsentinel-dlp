"""Authenticated controlled downloads and investigation routes."""
import asyncio
import json
from collections import OrderedDict
from threading import BoundedSemaphore, Lock
import time
from typing import Annotated
from uuid import UUID, uuid4

import anyio
from fastapi import Depends, Header, Path as FastPath, Query, Request
from starlette.responses import Response
from starlette.concurrency import run_in_threadpool
from sqlalchemy import select

from . import receipts
from .audit import MAX_EVENTS, canonical
from .audit_export import PAGE_MAX, export_page
from .auth import Principal
from .errors import DomainError
from .gateway_models import AuditEvent, Incident, Transfer, TransparencyHead
from .models import User
from .visitors import visitor_user_ids
from .gateway_schemas import (AuditPage, AuditVerification, ConsistencyProofView, IncidentPage, IncidentPatch, IncidentView, InclusionProofView,
                              ReceiptVerification, TransferPage, TransferReceipt, TransferView, TransferSummary, TransparencyKeyView, TreeHeadView)
from .db import now
from .incidents import export_incident, incident_view, update_incident
from .intake import FrozenInput
from .registry import lock_state
from .schemas import Label, Schema
from .transparency import head_view
from typing import Literal


class FixtureChoice(Schema):
    fixture: Literal["benign", "protected"]


class TransferLimiter:
    """Single-worker fixed windows; both global and per-account bounds."""
    def __init__(self, clock=time.monotonic, per_account=30, globally=120):
        self.clock, self.lock, self.buckets = clock, Lock(), OrderedDict()
        self.per_account, self.globally = per_account, globally

    def check(self, actor_id):
        with self.lock:
            current = self.clock()
            for key, maximum in (("global", self.globally), (actor_id, self.per_account)):
                start, count = self.buckets.get(key, (current, 0))
                if current - start >= 60:
                    start, count = current, 0
                if count >= maximum:
                    raise DomainError("TRANSFER_RATE_LIMIT", 429)
                self.buckets[key] = start, count + 1
                self.buckets.move_to_end(key)
            while len(self.buckets) > 2048:
                self.buckets.popitem(last=False)


class VerifiedResponse(Response):
    """Only the immutable preflight buffer is sent. Completion is server-side."""
    def __init__(self, data, gateway, identifier, limiter, borrower):
        super().__init__(data, media_type="application/octet-stream", headers={
            "Content-Disposition": f'attachment; filename="transfer-{identifier}.bin"',
            "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})
        self.gateway, self.identifier, self.limiter, self.borrower = gateway, identifier, limiter, borrower

    async def __call__(self, scope, receive, send):
        completed = False

        async def deliver():
            await send({"type": "http.response.start", "status": 200, "headers": self.raw_headers})
            for offset in range(0, len(self.body), 65536):
                await send({"type": "http.response.body", "body": self.body[offset:offset + 65536], "more_body": True})
            await send({"type": "http.response.body", "body": b"", "more_body": False})

        async def disconnected():
            while True:
                if (await receive())["type"] == "http.disconnect":
                    return

        tasks = [asyncio.create_task(deliver()), asyncio.create_task(disconnected())]
        try:
            done, _ = await asyncio.wait(tasks, timeout=60, return_when=asyncio.FIRST_COMPLETED)
            if tasks[0] in done:
                tasks[0].result()
                completed = True
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
            with anyio.CancelScope(shield=True):
                await asyncio.gather(*tasks, return_exceptions=True)
                try:
                    await run_in_threadpool(self.gateway.finish, self.identifier, completed)
                except Exception:
                    # Persisted RELEASE_STARTED remains uncertain; recovery never retries it.
                    pass
                self.limiter.release_on_behalf_of(self.borrower)


def install_routes(app, principal, intake):
    export_slot = BoundedSemaphore(1)
    gateway, db = app.state.gateway, app.state.db
    limiter = TransferLimiter(per_account=app.state.settings.transfer_rate_per_minute)
    receipt_limiter = TransferLimiter(per_account=app.state.settings.transfer_rate_per_minute)
    receipt_slot = anyio.CapacityLimiter(1)
    receipt_keys = receipts.load_keys(app.state.settings, gateway.audit.keys)
    Actor = Annotated[Principal, Depends(principal)]
    Limit = Annotated[int, Query(ge=1, le=100)]
    Offset = Annotated[int, Query(ge=0, le=100000)]
    Retry = Annotated[UUID, Header(alias="Idempotency-Key")]

    @app.post("/api/v1/transfers", response_model=TransferView, status_code=201,
        openapi_extra={"requestBody": {"required": True, "content": {"application/octet-stream": {"schema": {"type": "string", "format": "binary"}}}}})
    async def submit(request: Request, actor: Actor, idempotency_key: Retry, filename: Label = "candidate.bin"):
        limiter.check(actor.id)
        return await intake(request, lambda snapshot: gateway.submit(actor, filename, snapshot, str(idempotency_key)), actor)

    @app.post("/api/v1/transfers/fixtures", response_model=TransferView, status_code=201)
    async def fixture(body: FixtureChoice, actor: Actor, idempotency_key: Retry):
        limiter.check(actor.id)
        # Local authenticated path only; RequestGuard denies public mode until isolation ships.
        data = b"RootSentinel synthetic benign delivery\n" if body.fixture == "benign" else b"SYNTHETIC-PROTECTED-" * 128
        borrower = object()
        try:
            app.state.intake_slots.acquire_on_behalf_of_nowait(borrower)
        except anyio.WouldBlock:
            raise DomainError("TRANSFER_CAPACITY", 503)
        try:
            return await run_in_threadpool(gateway.submit, actor, body.fixture + ".txt", FrozenInput(str(uuid4()), data), str(idempotency_key))
        finally:
            app.state.intake_slots.release_on_behalf_of(borrower)

    @app.get("/api/v1/transfers", response_model=TransferPage)
    def listing(actor: Actor, limit: Limit = 25, offset: Offset = 0, include_visitors: bool = False):
        query = select(Transfer)
        if include_visitors:
            actor.require("ADMIN")  # visitor sandboxes are hidden from real users unless an administrator asks
        if actor.own_only:
            query = query.where(Transfer.actor_id == actor.id)
        elif not include_visitors:
            query = query.where(Transfer.actor_id.not_in(visitor_user_ids()))
        with db.transaction() as s:
            rows = s.scalars(query.order_by(Transfer.created_at.desc(), Transfer.id).offset(offset).limit(limit)).all()
            return TransferPage(items=[TransferSummary(**{k: getattr(t, k) for k in TransferSummary.model_fields if k != "release_eligible"},
                release_eligible=t.state == "ALLOWED" and t.expires_at > now() and t.actor_id == actor.id) for t in rows], offset=offset, limit=limit)

    @app.get("/api/v1/transfers/{identifier}", response_model=TransferView)
    def detail(identifier: UUID, actor: Actor):
        with db.transaction() as s:
            return gateway.view(s, actor, str(identifier))

    def allow_receipt(actor, identifier):
        with db.transaction() as s:
            receipts.authorized_transfer(gateway, s, actor, identifier)
        receipt_limiter.check(actor.id)
        receipts.require_keys(receipt_keys)

    async def receipt_work(function, *args):
        try:
            receipt_slot.acquire_nowait()
        except anyio.WouldBlock:
            raise DomainError("RECEIPT_CAPACITY", 503) from None
        try:
            return await run_in_threadpool(function, *args)
        finally:
            receipt_slot.release()

    @app.get("/api/v1/transfers/{identifier}/receipt", response_model=TransferReceipt)
    async def download_receipt(identifier: UUID, actor: Actor):
        transfer_id = str(identifier)
        await run_in_threadpool(allow_receipt, actor, transfer_id)
        receipt = await receipt_work(receipts.issue, gateway, actor, transfer_id, receipt_keys)
        return Response(canonical(receipt.model_dump()), media_type="application/json", headers={
            "Content-Disposition": f'attachment; filename="rootsentinel-receipt-{transfer_id}.json"',
            "Cache-Control": "no-store"})

    @app.post("/api/v1/transfers/{identifier}/receipt/verify", response_model=ReceiptVerification,
              openapi_extra={"requestBody": {"required": True, "content": {"application/json": {
                  "schema": {"$ref": "#/components/schemas/TransferReceipt"}}}}})
    async def verify_receipt(identifier: UUID, actor: Actor, request: Request):
        transfer_id = str(identifier)
        await run_in_threadpool(allow_receipt, actor, transfer_id)
        if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json":
            raise DomainError("INVALID_REQUEST", 422)
        body = bytearray()
        try:
            with anyio.fail_after(10):
                async for chunk in request.stream():
                    if len(body) + len(chunk) > receipts.MAX_RECEIPT_BYTES:
                        raise DomainError("RECEIPT_TOO_LARGE", 413)
                    body.extend(chunk)
        except TimeoutError:
            raise DomainError("INVALID_REQUEST", 408) from None
        receipt = receipts.parse_receipt(body)
        valid = await receipt_work(receipts.verify, gateway, actor, transfer_id, receipt_keys, receipt)
        return ReceiptVerification(valid=valid)

    @app.post("/api/v1/transfers/{identifier}/release", response_class=Response,
              responses={200: {"content": {"application/octet-stream": {"schema": {"type": "string", "format": "binary"}}}}})
    async def release(identifier: UUID, actor: Actor):
        limiter.check(actor.id)
        if actor.role == "VISITOR":
            await run_in_threadpool(app.state.visitors.consume_release_attempt, actor)
        borrower = object()
        try:
            app.state.intake_slots.acquire_on_behalf_of_nowait(borrower)
        except anyio.WouldBlock:
            raise DomainError("TRANSFER_CAPACITY", 503)
        try:
            data = await run_in_threadpool(gateway.release, actor, str(identifier))
            return VerifiedResponse(data, gateway, str(identifier), app.state.intake_slots, borrower)
        except BaseException:
            app.state.intake_slots.release_on_behalf_of(borrower)
            raise

    @app.get("/api/v1/incidents", response_model=IncidentPage)
    def incidents(actor: Actor, limit: Limit = 25, offset: Offset = 0, status: Literal["OPEN", "INVESTIGATING", "RESOLVED"] | None = None,
                  severity: Literal["HIGH", "MEDIUM"] | None = None, order: Literal["newest", "oldest"] = "newest",
                  include_visitors: bool = False):
        actor.require("ADMIN", "ANALYST")
        if include_visitors:
            actor.require("ADMIN")
        query = select(Incident)
        if not include_visitors:
            query = query.where(Incident.transfer_id.not_in(select(Transfer.id).where(Transfer.actor_id.in_(visitor_user_ids()))))
        if status:
            query = query.where(Incident.status == status)
        if severity:
            query = query.where(Incident.severity == severity)
        with db.transaction() as s:
            rows = s.scalars(query.order_by(Incident.created_at.desc() if order == "newest" else Incident.created_at.asc(), Incident.id).offset(offset).limit(limit))
            return IncidentPage(items=[{k: getattr(row, k) for k in ("id", "transfer_id", "severity", "status", "revision", "created_at")} for row in rows], offset=offset, limit=limit)

    @app.get("/api/v1/incidents/{identifier}", response_model=IncidentView)
    def incident(identifier: UUID, actor: Actor):
        with db.transaction() as s:
            return incident_view(s, actor, str(identifier))

    @app.patch("/api/v1/incidents/{identifier}", response_model=IncidentView)
    def investigate(identifier: UUID, body: IncidentPatch, actor: Actor):
        with db.transaction() as s:
            return update_incident(s, actor, str(identifier), body, gateway.audit)

    @app.get("/api/v1/exports/incidents/{identifier}")
    def export(identifier: UUID, actor: Actor):
        with db.transaction() as s:
            lock_state(s)
            return export_incident(s, actor, str(identifier), gateway.audit)

    @app.get("/api/v1/audit/events", response_model=AuditPage)
    def events(actor: Actor, limit: Limit = 25, after: Annotated[int, Query(ge=0, le=20000)] = 0):
        actor.require("ADMIN", "ANALYST")
        with db.transaction() as s:
            rows = s.scalars(select(AuditEvent).where(AuditEvent.sequence > after).order_by(AuditEvent.sequence).limit(limit)).all()
            events = [json.loads(row.canonical) for row in rows]
            # The chain is shown whole (a view with holes would look like tampering); visitor events are labelled.
            actors = {e["actor_id"] for e in events if e["actor_id"]}
            visitors = set(s.scalars(select(User.id).where(User.id.in_(actors), User.role == "VISITOR"))) if actors else set()
            kind = lambda e: "SYSTEM" if not e["actor_id"] else "VISITOR" if e["actor_id"] in visitors else "ACCOUNT"
            return AuditPage(events=[{"event": e, "mac": row.mac, "actor_kind": kind(e)} for e, row in zip(events, rows)], after=after, limit=limit)

    @app.post("/api/v1/audit/export", response_class=Response, responses={
        200: {"description": "A bounded page of ECS audit records", "content": {
            "application/x-ndjson": {"schema": {"type": "string"}},
        }},
    })
    def export_audit(actor: Actor, after: Annotated[int, Query(ge=0, le=MAX_EVENTS)] = 0,
                     through: Annotated[int | None, Query(ge=0, le=MAX_EVENTS)] = None,
                     limit: Annotated[int, Query(ge=1, le=PAGE_MAX)] = PAGE_MAX):
        actor.require("ADMIN")
        if not export_slot.acquire(blocking=False):
            raise DomainError("AUDIT_EXPORT_BUSY", 429)
        try:
            with db.transaction() as s:
                lock_state(s)
                body, watermark, next_after = export_page(s, gateway.audit, actor.id, after, through, limit)
            headers = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
                       "Content-Disposition": 'attachment; filename="rootsentinel-audit.ndjson"',
                       "X-Audit-Through": str(watermark)}
            if next_after is not None:
                headers["X-Audit-Next-After"] = str(next_after)
            return Response(body, media_type="application/x-ndjson", headers=headers)
        finally:
            export_slot.release()

    @app.post("/api/v1/audit/verify", response_model=AuditVerification)
    def verify(actor: Actor):
        actor.require("ADMIN", "ANALYST")
        with db.transaction() as s:
            lock_state(s)
            result = gateway.audit.verify(s)
            if result["valid"]:
                gateway.audit.append(s, "AUDIT_VERIFIED", actor.id, revision=result["through_sequence"])
            return result

    @app.post("/api/v1/audit/checkpoint")
    def checkpoint(actor: Actor):
        actor.require("ADMIN")
        with db.transaction() as s:
            lock_state(s)
            if not gateway.audit.verify(s)["valid"]:
                raise DomainError("AUDIT_VERIFICATION_FAILED", 503)
            gateway.audit.append(s, "CHECKPOINT_CREATED", actor.id)
        with db.transaction() as s:
            return gateway.audit.retain_checkpoint(s)

    # ---- audit transparency log. Readable by the roles that can read the audit events; signing on demand is ADMIN only.
    Size = Annotated[int, Query(ge=1, le=MAX_EVENTS)]

    @app.get("/api/v1/transparency/key", response_model=TransparencyKeyView)
    def transparency_key(actor: Actor):
        actor.require("ADMIN", "ANALYST")
        return gateway.audit.log.keys_view()

    @app.get("/api/v1/transparency/sth", response_model=TreeHeadView)
    def latest_tree_head(actor: Actor):
        actor.require("ADMIN", "ANALYST")
        with db.transaction() as s:
            row = gateway.audit.log.latest(s)
            if row is None:
                raise DomainError("NOT_FOUND", 404)
            return head_view(row)

    @app.post("/api/v1/transparency/sth", response_model=TreeHeadView)
    def sign_tree_head(actor: Actor):
        actor.require("ADMIN")
        with db.transaction() as s:
            lock_state(s)
            return gateway.audit.sign_head(s)

    @app.get("/api/v1/transparency/sth/{size}", response_model=TreeHeadView)
    def tree_head(size: Annotated[int, FastPath(ge=1, le=MAX_EVENTS)], actor: Actor):
        actor.require("ADMIN", "ANALYST")
        with db.transaction() as s:
            row = s.get(TransparencyHead, size)
            if row is None:
                raise DomainError("NOT_FOUND", 404)
            return head_view(row)

    @app.get("/api/v1/transparency/proof/inclusion", response_model=InclusionProofView)
    def inclusion_proof(actor: Actor, leaf_index: Annotated[int, Query(ge=0, le=MAX_EVENTS - 1)], tree_size: Size):
        actor.require("ADMIN", "ANALYST")
        if leaf_index >= tree_size:
            raise DomainError("INVALID_REQUEST", 422)
        with db.transaction() as s:
            gateway.audit.synced(s)
            return gateway.audit.log.inclusion(leaf_index, tree_size)

    @app.get("/api/v1/transparency/proof/consistency", response_model=ConsistencyProofView)
    def consistency_proof(actor: Actor, first: Size, second: Size):
        actor.require("ADMIN", "ANALYST")
        if first > second:
            raise DomainError("INVALID_REQUEST", 422)
        with db.transaction() as s:
            gateway.audit.synced(s)
            return gateway.audit.log.consistency(first, second)

    # ---- the visitor's own audit view. Dedicated routes: the privileged routes above carry no visitor branch.
    @app.get("/api/v1/visitor/audit/events", response_model=AuditPage)
    def visitor_events(actor: Actor, limit: Limit = 25, after: Annotated[int, Query(ge=0, le=20000)] = 0):
        actor.require("VISITOR")
        with db.transaction() as s:
            rows = s.scalars(select(AuditEvent).where(AuditEvent.actor_id == actor.id, AuditEvent.sequence > after)
                             .order_by(AuditEvent.sequence).limit(limit)).all()
            events = [(json.loads(row.canonical), row) for row in rows]
            # Defence in depth: the column is only a filter; the HMAC'd payload decides.
            return AuditPage(events=[{"event": e, "mac": row.mac, "actor_kind": "VISITOR"} for e, row in events
                                     if e["actor_id"] == actor.id], after=after, limit=limit)

    @app.get("/api/v1/visitor/transparency/key", response_model=TransparencyKeyView)
    def visitor_key(actor: Actor):
        actor.require("VISITOR")
        return gateway.audit.log.keys_view()

    @app.get("/api/v1/visitor/transparency/sth", response_model=TreeHeadView)
    def visitor_head(actor: Actor):
        actor.require("VISITOR")
        with db.transaction() as s:
            row = gateway.audit.log.latest(s)
            if row is None:
                raise DomainError("NOT_FOUND", 404)
            return head_view(row)

    @app.get("/api/v1/visitor/transparency/proof/inclusion", response_model=InclusionProofView)
    def visitor_inclusion(actor: Actor, leaf_index: Annotated[int, Query(ge=0, le=MAX_EVENTS - 1)], tree_size: Size):
        actor.require("VISITOR")
        if leaf_index >= tree_size:
            raise DomainError("INVALID_REQUEST", 422)
        with db.transaction() as s:
            # Only an event this visitor produced; any other index looks like a missing one.
            if s.scalar(select(AuditEvent.id).where(AuditEvent.sequence == leaf_index + 1, AuditEvent.actor_id == actor.id)) is None:
                raise DomainError("NOT_FOUND", 404)
            gateway.audit.synced(s)
            return gateway.audit.log.inclusion(leaf_index, tree_size)

    @app.post("/api/v1/transfers-maintenance/expire")
    def expire(actor: Actor):
        actor.require("ADMIN")
        return gateway.recover()
