"""Dedicated tenant HTTP application. The legacy gateway never installs these routes."""

import asyncio
from contextlib import asynccontextmanager
from hashlib import sha256
import json
from pathlib import Path
from time import monotonic
from typing import Annotated, Literal
from urllib.parse import urlsplit
from uuid import UUID

from fastapi import FastAPI, Header, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import func, select
from starlette.concurrency import run_in_threadpool
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.requests import ClientDisconnect
from starlette.staticfiles import StaticFiles

from .auth import csrf_for
from .enterprise_identity import ATTEMPT_SECONDS, SESSION_SECONDS, OidcFlow
from .enterprise_jobs import ROLES, ScanJob, Wake
from .errors import DomainError
from .intake import receive_snapshot
from .connector_delivery import ConnectorDelivery
from .managed_connectors import ManagedConnectors
from .schemas import Label
from .settings import MAX_UPLOAD_BYTES
from .tenant_registry import PROFILE, TenantRegistry
from .tenant_incidents import TenantIncident, TenantIncidents

PREFIX = "/api/v1/enterprise"
BINDING = "__Host-rs-oidc"
SESSION = "__Host-rs-enterprise"
CONTROL_BODY_LIMIT = 4096


class MemberChange(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    role: Literal["TENANT_ADMIN", "ANALYST", "OPERATOR"]
    enabled: bool


class OrganizationChange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: Label


class InspectionChoice(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    profile: Literal["rs-enterprise-exact-v1", "rs-enterprise-structured-v2"]
    expected_revision: int = Field(ge=0)


class IncidentChange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expected_revision: int = Field(ge=1, strict=True)
    state: Literal["OPEN", "INVESTIGATING", "RESOLVED"] | None = None
    assignee: UUID | None = None
    escalation: bool | None = Field(None, strict=True)


class IncidentFilterChange(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    name: Annotated[str, Field(min_length=1, max_length=60, pattern=r"^[A-Za-z0-9][A-Za-z0-9 _-]*$")]
    state: Literal["OPEN", "INVESTIGATING", "RESOLVED"] | None = None
    mine: bool = False
    escalated: bool = False
    remove: bool = False


# The newest entry of the administrator actions that the page showed to the person who decides.
SeenAction = Annotated[int, Field(ge=0, le=2147483647)]


class PolicyProposal(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    allow: bool
    base_revision: int = Field(ge=0)
    seen_action: SeenAction


class PolicyApproval(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    approved: bool
    seen_action: SeenAction


class ConnectorRegistration(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    label: Label
    kind: Literal["BROWSER", "WINDOWS_STAGING", "SMTP", "OBJECT", "DEVELOPER"]


class DeliveryDelegation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    connector_id: UUID
    destination: str = Field(min_length=1, max_length=120)
    operation: Literal["BROWSER_PUBLISH", "WINDOWS_PICKUP", "OBJECT_PUBLISH", "SMTP_SUBMIT"]


class PickupObservation(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    file_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    size: int = Field(ge=0, le=MAX_UPLOAD_BYTES)
    signature: str = Field(pattern=r"^[0-9a-f]{128}$")


class CloudIntake(BaseModel):
    model_config = ConfigDict(extra="forbid")
    object_id: UUID
    version: str = Field(max_length=32)
    size: int = Field(strict=True, ge=1, le=MAX_UPLOAD_BYTES)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    inspection_format: Literal["pdf", "docx", "png", "py"] | None = None


Cursor = Annotated[str | None, Query(max_length=160)]


def paged(response, page):
    """Newest first. The header carries the cursor of the next page and is absent on the last one."""
    if page.next is not None:
        response.headers["X-Next-Cursor"] = page.next
    return page


# What a person sees after a failed sign in. The page knows these words, and nothing from the request is ever passed on.
SIGN_IN_FAILED = "/enterprise?sign_in=failed"
SIGN_IN_RETURNS = {"TENANT_ACCESS_DENIED": "/enterprise?sign_in=not_a_member", "ENTERPRISE_RATE_LIMIT": "/enterprise?sign_in=busy",
                   "OIDC_UNAVAILABLE": "/enterprise?sign_in=unavailable"}


def _job(result):
    from .tenant_history_match import PROFILE as HISTORY_PROFILE

    return dict(id=result.wake.job_id, state=result.state, decision=result.decision,
                matched_asset=result.matched_asset, registry_revision=result.registry_revision,
                profile=HISTORY_PROFILE if result.legacy_version else result.inspection_profile,
                view_id=result.view_id, view_lineage=result.view_lineage,
                created_at=result.admitted_at.isoformat() if result.admitted_at else None,
                uninspected_images=result.uninspected_images,
                legacy_version=result.legacy_version, release_authorized=False)


def create_tenant_app(flow: OidcFlow, scratch: Path, *, frontend: Path | None = None, release=None,
                      structured_enabled=False, document_extractor=None, cdc_backend="python",
                      connectors_enabled=False, connector_routes=None, cloud_source=None, archive=None) -> FastAPI:
    """Install release endpoints only for an explicitly configured tenant delivery service."""
    from .crypto.cdc_native import use_backend, validate_backend

    validate_backend(cdc_backend)
    if release is not None and release.flow is not flow:
        raise ValueError("Delivery requires the same tenant and session service")
    if connector_routes and (release is None or not connectors_enabled):
        raise ValueError("Connector delivery requires enrollment and witnessed release")
    if cloud_source is not None and release is None:
        raise ValueError("Cloud intake requires witnessed release")
    if archive is not None and archive.tenant != flow.tenant:
        raise ValueError("Archive belongs to another tenant")
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=[urlsplit(flow.config.application_origin).hostname])
    jobs = flow.jobs
    registry = TenantRegistry(jobs)
    incidents = TenantIncidents(jobs)
    upload_slots = asyncio.Semaphore(2)
    uploading = set()  # members with an upload in progress in this process
    delivery_slots = asyncio.Semaphore(2)

    @app.middleware("http")
    async def protect_response(request, call_next):
        started = monotonic()
        with use_backend(cdc_backend):
            try:
                result = await call_next(request)
            except Exception:
                jobs.metrics.record("requests", "error", started)
                raise
        status = result.status_code
        jobs.metrics.record("requests", "error" if status >= 500 else "refused" if status >= 400 else "ok", started)
        result.headers["Cache-Control"] = "no-store"
        result.headers["Referrer-Policy"] = "no-referrer"
        result.headers["X-Content-Type-Options"] = "nosniff"
        result.headers["Content-Security-Policy"] = ("default-src 'none'; script-src 'self'; style-src 'self'; "
                                                     "img-src 'self' data:; connect-src 'self'; font-src 'self'; "
                                                     "frame-ancestors 'none'; base-uri 'none'")
        return result

    @app.exception_handler(DomainError)
    async def domain_error(_request, error):
        jobs.metrics.refusal(error.code)
        return JSONResponse({"error": {"code": error.code}}, status_code=error.status)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(_request, _error):
        return JSONResponse({"error": {"code": "INVALID_REQUEST"}}, status_code=422)

    @app.exception_handler(Exception)
    async def unexpected(_request, _error):
        return JSONResponse({"error": {"code": "ENTERPRISE_UNAVAILABLE"}}, status_code=503)

    def peer(request):
        return request.client.host if request.client else "unresolved"

    def principal(request):
        return flow.authenticate(request.cookies.get(SESSION))

    def member(request, roles=ROLES):
        """The user of a request that changes something. Every such route calls this before it reads a body or takes a slot
        or the tenant lock. A failed session check counts as anonymous traffic."""
        user, role = flow.limiter.authenticated(peer(request), flow.tenant, lambda: flow.authenticate(
            request.cookies.get(SESSION), csrf=request.headers.get("x-csrf-token"), origin=request.headers.get("origin"),
            mutation=True))
        if role not in roles:
            raise DomainError("TENANT_ACCESS_DENIED", 403)
        return user

    def charge(purpose, user):
        """What a member may do that takes the tenant lock, counted for this member and this purpose."""
        flow.limiter.admit_identity(account=f"{purpose}:{user}", tenant=flow.tenant, device=None)

    @asynccontextmanager
    async def upload_place(user):
        """One of the upload places, and never two for the same member."""
        if user in uploading:
            raise DomainError("UPLOAD_IN_PROGRESS", 429)
        if upload_slots.locked():
            raise DomainError("SCAN_CAPACITY", 503)
        uploading.add(user)
        try:
            async with upload_slots:
                yield
        finally:
            uploading.discard(user)

    def credentials(request):
        return request.cookies.get(SESSION), request.headers.get("x-csrf-token"), request.headers.get("origin")

    async def control(request, model, roles):
        user = await run_in_threadpool(member, request, roles)
        return user, await control_body(request, model)

    async def control_body(request, model):
        if request.headers.get("content-type") != "application/json":
            raise DomainError("UNSUPPORTED_MEDIA_TYPE", 415)
        payload = bytearray()
        try:
            async with asyncio.timeout(10):
                async for part in request.stream():
                    if len(payload) + len(part) > CONTROL_BODY_LIMIT:
                        raise DomainError("INPUT_TOO_LARGE", 413)
                    payload.extend(part)
            return model.model_validate_json(payload)
        except ValidationError:
            raise DomainError("INVALID_REQUEST", 422) from None
        except (ClientDisconnect, TimeoutError):
            raise DomainError("INCOMPLETE_UPLOAD", 400) from None

    async def with_payload(request: Request, user, operation, *, frozen=False):
        if request.headers.get("content-type") != "application/octet-stream":
            raise DomainError("UNSUPPORTED_MEDIA_TYPE", 415)
        declared = request.headers.get("content-length")
        if declared is not None and (not declared.isascii() or not declared.isdecimal() or len(declared) > 10):
            raise DomainError("INVALID_CONTENT_LENGTH", 400)
        if declared is not None and int(declared) > MAX_UPLOAD_BYTES:
            raise DomainError("INPUT_TOO_LARGE", 413)
        async with upload_place(user):
            try:
                async with asyncio.timeout(20):
                    snapshot = await receive_snapshot(request.stream(), scratch, MAX_UPLOAD_BYTES)
            except (ClientDisconnect, TimeoutError):
                raise DomainError("INCOMPLETE_UPLOAD", 400) from None
            if declared is not None and len(snapshot.data) != int(declared):
                raise DomainError("INCOMPLETE_UPLOAD", 400)
            return await run_in_threadpool(operation, snapshot if frozen else snapshot.data)

    @app.get("/health/live")
    def live():
        return {"status": "alive"}

    @app.get("/health/ready")
    def ready():
        return {"status": "started"}

    @app.post(PREFIX + "/auth/oidc/start")
    def login(request: Request):
        start = flow.begin(request.headers.get("origin"), peer(request))
        result = JSONResponse({"authorization_url": start.authorization_url})
        result.set_cookie(BINDING, start.browser_binding, max_age=ATTEMPT_SECONDS, path="/", secure=True,
                          httponly=True, samesite="lax")
        return result

    @app.get(PREFIX + "/auth/oidc/callback")
    def callback(request: Request):
        params = request.query_params
        try:
            # Never echo authorization parameters and never accept duplicate or response-mix-up fields.
            if set(params) - {"state", "code", "iss", "session_state"} or any(len(params.getlist(key)) != 1 for key in params) \
                    or ("iss" in params and params["iss"] != flow.config.issuer):
                raise DomainError("OIDC_STATE_INVALID", 401)
            session = flow.complete(params.get("state"), params.get("code"), request.cookies.get(BINDING), peer=peer(request))
        except DomainError as error:
            if "text/html" not in request.headers.get("accept", ""):
                raise
            jobs.metrics.refusal(error.code)
            return RedirectResponse(SIGN_IN_RETURNS.get(error.code, SIGN_IN_FAILED), status_code=303)
        result = RedirectResponse("/enterprise", status_code=303)
        result.delete_cookie(BINDING, secure=True, httponly=True, samesite="lax")
        result.set_cookie(SESSION, session.token, max_age=SESSION_SECONDS, path="/", secure=True,
                          httponly=True, samesite="lax")
        return result

    @app.get(PREFIX + "/session")
    def whoami(request: Request):
        user, role = principal(request)
        result = dict(user_id=user, role=role, tenant_id=flow.tenant, csrf_token=csrf_for(request.cookies[SESSION]))
        if release is not None:
            result["tenant_release"] = True
        if connectors_enabled:
            result["managed_connectors"] = True
        if connector_routes:
            result["connector_delivery"] = True
        if structured_enabled:
            result["structured_inspection"] = True
        if archive is not None and role in ("TENANT_ADMIN", "ANALYST"):
            result["historical_archive"] = True
        if cloud_source is not None and role in ("TENANT_ADMIN", "OPERATOR"):
            result["cloud_intake"] = True
        return result

    @app.post(PREFIX + "/logout")
    def logout(request: Request):
        member(request)
        flow.logout(request.cookies.get(SESSION), request.headers.get("x-csrf-token"), request.headers.get("origin"))
        result = JSONResponse({"signed_out": True})
        result.delete_cookie(SESSION, secure=True, httponly=True, samesite="lax")
        return result

    @app.get(PREFIX + "/organization")
    def organization(request: Request):
        user, _ = principal(request)
        return registry.organization(flow.tenant, user)

    @app.patch(PREFIX + "/organization")
    async def rename_organization(request: Request):
        user, change = await control(request, OrganizationChange, ("TENANT_ADMIN",))
        return await run_in_threadpool(registry.rename, flow.tenant, user, change.name)

    if structured_enabled:
        @app.post(PREFIX + "/organization/inspection")
        async def select_inspection(request: Request):
            user, choice = await control(request, InspectionChoice, ("TENANT_ADMIN",))
            await run_in_threadpool(charge, "profile-change", user)
            return await run_in_threadpool(registry.select_inspection, flow.tenant, user, choice.profile,
                                           choice.expected_revision)

        @app.post(PREFIX + "/assets/{asset_id}/indicator/{kind}")
        async def backfill_indicator(asset_id: UUID, kind: Literal["python", "canary", "winnowing", "cdc"], request: Request):
            from .tenant_indicators import backfill

            user = await run_in_threadpool(member, request, ("TENANT_ADMIN",))
            return await with_payload(request, user, lambda raw: backfill(jobs, flow.tenant, user, str(asset_id), raw, kind))

    @app.get(PREFIX + "/members")
    def members(request: Request, response: Response, cursor: Cursor = None):
        user, _ = principal(request)
        return paged(response, registry.members(flow.tenant, user, cursor))

    @app.patch(PREFIX + "/members/{target}")
    async def change_member(target: UUID, request: Request):
        user, change = await control(request, MemberChange, ("TENANT_ADMIN",))
        await run_in_threadpool(charge, "member-change", user)
        return await run_in_threadpool(registry.update_member, flow.tenant, user, str(target), change.role, change.enabled)

    @app.get(PREFIX + "/admin-actions")
    def admin_actions(request: Request, response: Response, cursor: Annotated[int | None, Query(ge=1, le=2147483647)] = None):
        user, _ = principal(request)
        return paged(response, registry.admin_actions(flow.tenant, user, cursor))

    @app.get(PREFIX + "/assets")
    def assets(request: Request, response: Response, cursor: Cursor = None):
        user, _ = principal(request)
        return paged(response, registry.assets(flow.tenant, user, cursor))

    @app.post(PREFIX + "/assets", status_code=201)
    async def protect(label: Label, request: Request):
        user = await run_in_threadpool(member, request, ("TENANT_ADMIN",))
        return await with_payload(request, user, lambda payload: registry.protect(flow.tenant, user, label, payload))

    @app.post(PREFIX + "/assets/{asset_id}/retire")
    def retire(asset_id: UUID, request: Request):
        return registry.retire(flow.tenant, member(request, ("TENANT_ADMIN",)), str(asset_id))

    @app.get(PREFIX + "/jobs")
    def list_jobs(request: Request, response: Response, cursor: Cursor = None):
        user, _ = principal(request)
        return [_job(state) for state in paged(response, registry.job_list(flow.tenant, user, cursor))]

    @app.post(PREFIX + "/jobs", status_code=202)
    async def enqueue(key: Annotated[UUID, Header(alias="Idempotency-Key")], request: Request):
        user = await run_in_threadpool(member, request, ("TENANT_ADMIN", "OPERATOR"))
        await run_in_threadpool(lambda: flow.limiter.admit(account=user, tenant=flow.tenant, device=None, peer=peer(request)))
        return _job(await with_payload(request, user, lambda payload: jobs.admit(
            flow.tenant, user, key, payload, format_hint=request.headers.get("x-inspection-format")), frozen=True))

    @app.get(PREFIX + "/jobs/{job}")
    def job_status(job: UUID, request: Request):
        user, _ = principal(request)
        return _job(jobs.status(Wake(flow.tenant, str(job)), user))

    @app.post(PREFIX + "/jobs/{job}/cancel")
    def cancel(job: UUID, request: Request):
        return _job(jobs.cancel(Wake(flow.tenant, str(job)), member(request, ("TENANT_ADMIN", "OPERATOR"))))

    @app.get(PREFIX + "/incidents")
    def list_incidents(request: Request, response: Response, cursor: Cursor = None,
                       saved: Annotated[str | None, Query(max_length=60)] = None):
        user, _ = principal(request)
        return paged(response, incidents.list(flow.tenant, user, cursor, saved))

    @app.get(PREFIX + "/incident-filters")
    def incident_filters(request: Request):
        user, _ = principal(request)
        return incidents.filters(flow.tenant, user)

    @app.post(PREFIX + "/incident-filters")
    async def change_filter(request: Request):
        user, value = await control(request, IncidentFilterChange, ("TENANT_ADMIN", "ANALYST"))
        await run_in_threadpool(charge, "filter", user)
        return await run_in_threadpool(incidents.save_filter, flow.tenant, user, value.name, value.state, value.mine,
                                       value.escalated, remove=value.remove)

    @app.get(PREFIX + "/incidents/{job}/timeline")
    def incident_timeline(job: UUID, request: Request, offset: Annotated[int, Query(ge=0, le=10000)] = 0):
        user, _ = principal(request)
        return incidents.timeline(flow.tenant, user, str(job), offset)

    @app.patch(PREFIX + "/incidents/{job}")
    async def change_incident(job: UUID, request: Request):
        user, change = await control(request, IncidentChange, ("TENANT_ADMIN", "ANALYST"))
        await run_in_threadpool(incidents.precheck, flow.tenant, user, str(job), change.expected_revision)
        await run_in_threadpool(charge, "incident", user)
        return await run_in_threadpool(incidents.update, flow.tenant, user, str(job), change.expected_revision,
                                       change.state, str(change.assignee) if change.assignee is not None else None,
                                       change_assignee="assignee" in change.model_fields_set, escalation=change.escalation)

    @app.get(PREFIX + "/notifications")
    def notifications(request: Request, offset: Annotated[int, Query(ge=0, le=10000)] = 0):
        user, _ = principal(request)
        return incidents.feed(flow.tenant, user, offset)

    @app.get(PREFIX + "/notifications/replay")
    def replay_notifications(request: Request, after: Annotated[int, Query(ge=0, le=9007199254740991)] = 0):
        user, _ = principal(request)
        return incidents.events_after(flow.tenant, user, after)

    @app.get(PREFIX + "/operations")
    def operations(request: Request):
        user, _ = principal(request)
        with jobs.database.transaction() as s:
            jobs._scope(s, flow.tenant)
            jobs._authorize(s, flow.tenant, user, ("TENANT_ADMIN", "ANALYST"))
            counts = s.execute(select(ScanJob.state, func.count()).where(ScanJob.tenant_id == flow.tenant)
                               .group_by(ScanJob.state))
            states = dict(counts.all())
            outcomes = s.execute(select(ScanJob.decision, func.count()).where(
                ScanJob.tenant_id == flow.tenant, ScanJob.decision.is_not(None)).group_by(ScanJob.decision))
            incident_counts = s.execute(select(TenantIncident.state, func.count()).where(
                TenantIncident.tenant_id == flow.tenant).group_by(TenantIncident.state))
            stale = s.scalar(select(func.count()).select_from(ScanJob).where(
                ScanJob.tenant_id == flow.tenant, ScanJob.state == "LEASED", ScanJob.lease_until <= jobs._time(s)))
            return dict(job_states=states, scan_outcomes=dict(outcomes.all()), expired_leases=stale,
                        incident_states=dict(incident_counts.all()))

    @app.get(PREFIX + "/operations/metrics")
    def process_metrics(request: Request):
        _, role = principal(request)
        if role != "TENANT_ADMIN":
            raise DomainError("TENANT_ACCESS_DENIED", 403)
        return jobs.metrics.snapshot()

    @app.get(PREFIX + "/operations/dependencies")
    def dependencies(request: Request):
        from .dependency_check import check_dependencies

        user, role = principal(request)
        if role != "TENANT_ADMIN":
            raise DomainError("TENANT_ACCESS_DENIED", 403)
        charge("dependencies", user)
        return check_dependencies(jobs, flow.tenant, release=release, parser=document_extractor is not None)

    @app.get(PREFIX + "/exports/incidents")
    def export_incidents(request: Request, offset: Annotated[int, Query(ge=0, le=10000)] = 0):
        user, _ = principal(request)
        return JSONResponse({"format": "rs-tenant-incident-feed-v1", "events": incidents.feed(flow.tenant, user, offset)},
                            headers={"Content-Disposition": 'attachment; filename="incident-events.json"'})

    @app.get(PREFIX + "/exports/incidents/ecs")
    def export_ecs(request: Request, offset: Annotated[int, Query(ge=0, le=10000)] = 0):
        user, _ = principal(request)
        events = incidents.feed(flow.tenant, user, offset)
        rows = [{"@timestamp": event["occurred_at"], "organization": {"id": flow.tenant},
                 "event": {"kind": "event", "category": ["configuration"], "action": event["action"].lower(),
                           "id": f'{event["job_id"]}/{event["sequence"]}', "sequence": event["sequence"]},
                 "rootsentinel": {"incident": {"id": event["job_id"], "state": event["state"],
                                              "escalated": event["escalated"]}}} for event in events]
        return JSONResponse(rows, headers={"Content-Disposition": 'attachment; filename="incident-events-ecs.json"'})

    if release is not None:
        @app.get(PREFIX + "/release-policy")
        def release_policy(request: Request, offset: Annotated[int, Query(ge=0, le=10000)] = 0):
            user, _ = principal(request)
            return release.policy(user, offset)

        @app.get(PREFIX + "/release-witness")
        def release_witness(request: Request):
            user, _ = principal(request)
            return release.witness_status(user)

        @app.post(PREFIX + "/release-policy/proposals", status_code=201)
        async def propose_policy(request: Request):
            _, model = await control(request, PolicyProposal, ("TENANT_ADMIN",))
            return await run_in_threadpool(release.propose, credentials(request), model.allow, model.base_revision, model.seen_action)

        @app.post(PREFIX + "/release-policy/proposals/{proposal}/decision")
        async def decide_policy(proposal: UUID, request: Request):
            _, model = await control(request, PolicyApproval, ("TENANT_ADMIN",))
            return await run_in_threadpool(release.decide, credentials(request), str(proposal), model.approved, model.seen_action)

        @app.post(PREFIX + "/transfers", status_code=202)
        async def transfer(key: Annotated[UUID, Header(alias="Idempotency-Key")], request: Request):
            user = await run_in_threadpool(member, request, ("TENANT_ADMIN", "OPERATOR"))
            await run_in_threadpool(lambda: flow.limiter.admit(account=user, tenant=flow.tenant, device=None, peer=peer(request)))
            return _job(await with_payload(request, user, lambda payload: release.submit(
                user, credentials(request), key, payload, format_hint=request.headers.get("x-inspection-format")), frozen=True))

        @app.get(PREFIX + "/transfers/{job}")
        def transfer_status(job: UUID, request: Request):
            user, _ = principal(request)
            return release.status(user, str(job))

        @app.post(PREFIX + "/transfers/{job}/release")
        async def deliver(job: UUID, request: Request):
            user = await run_in_threadpool(member, request, ("TENANT_ADMIN", "OPERATOR"))
            await run_in_threadpool(release.precheck, str(job), credentials(request))
            await run_in_threadpool(charge, "release", user)  # a refusal here does not use up the transfer
            if delivery_slots.locked():
                raise DomainError("TENANT_RELEASE_CAPACITY", 503)
            async with delivery_slots:
                payload = await run_in_threadpool(release.deliver, str(job), credentials(request))
                return Response(payload, media_type="application/octet-stream",
                                headers={"Content-Disposition": 'attachment; filename="rootsentinel-transfer.bin"'})

    if connectors_enabled:
        connectors = ManagedConnectors(flow)

        @app.get(PREFIX + "/connectors")
        def connector_list(request: Request, offset: Annotated[int, Query(ge=0, le=10000)] = 0):
            user, _ = principal(request)
            return connectors.list(user, offset)

        @app.post(PREFIX + "/connectors", status_code=201)
        async def connector_register(request: Request):
            _, model = await control(request, ConnectorRegistration, ("TENANT_ADMIN",))
            return await run_in_threadpool(connectors.register, credentials(request), model.label, model.kind)

        @app.post(PREFIX + "/connectors/{identifier}/rotate")
        def connector_rotate(identifier: UUID, request: Request):
            member(request, ("TENANT_ADMIN",))
            return connectors.change(credentials(request), str(identifier), revoke=False)

        @app.post(PREFIX + "/connectors/{identifier}/revoke")
        def connector_revoke(identifier: UUID, request: Request):
            member(request, ("TENANT_ADMIN",))
            return connectors.change(credentials(request), str(identifier), revoke=True)

        @app.post(PREFIX + "/connectors/{identifier}/enroll")
        def connector_enroll(identifier: UUID, request: Request):
            return connectors.device(str(identifier), request.headers.get("authorization"), enroll=True, peer=peer(request))

        @app.post(PREFIX + "/connectors/{identifier}/heartbeat")
        def connector_heartbeat(identifier: UUID, request: Request):
            return connectors.device(str(identifier), request.headers.get("authorization"), enroll=False, peer=peer(request))

    if connector_routes:
        delivery = ConnectorDelivery(release, connector_routes, document_extractor)

        @app.post(PREFIX + "/transfers/{job}/connector-options")
        def connector_options(job: UUID, request: Request):
            member(request, ("TENANT_ADMIN", "OPERATOR"))
            return delivery.options(str(job), credentials(request))

        @app.post(PREFIX + "/transfers/{job}/delegate", status_code=201)
        async def delegate(job: UUID, request: Request):
            user, model = await control(request, DeliveryDelegation, ("TENANT_ADMIN", "OPERATOR"))
            await run_in_threadpool(release.precheck, str(job), credentials(request))
            await run_in_threadpool(charge, "delegate", user)
            return await run_in_threadpool(delivery.delegate, str(job), credentials(request), str(model.connector_id),
                                           model.destination, model.operation)

        @app.post(PREFIX + "/transfers/{job}/reconcile")
        async def reconcile_delivery(job: UUID, request: Request):
            user = await run_in_threadpool(member, request, ("TENANT_ADMIN", "OPERATOR"))
            await run_in_threadpool(delivery.precheck_reconcile, str(job), credentials(request))
            await run_in_threadpool(charge, "reconcile", user)
            if delivery_slots.locked():
                raise DomainError("TENANT_RELEASE_CAPACITY", 503)
            async with delivery_slots:
                return await run_in_threadpool(delivery.reconcile, str(job), credentials(request))

        @app.post(PREFIX + "/connectors/{identifier}/deliveries/{job}")
        async def connector_redeem(identifier: UUID, job: UUID, request: Request):
            # Only an authenticated connector may occupy a delivery slot.
            await run_in_threadpool(delivery.admit, str(identifier), request.headers.get("authorization"),
                                    flow.limiter, peer(request))
            if delivery_slots.locked():
                raise DomainError("TENANT_RELEASE_CAPACITY", 503)
            async with delivery_slots:
                result = await run_in_threadpool(delivery.redeem, str(job), str(identifier), request.headers.get("authorization"),
                                                 request.headers.get("x-delivery-grant"), request.headers.get("x-content-sha256"),
                                                 request.headers.get("origin"))
                if isinstance(result, bytes):
                    return Response(result, media_type="application/octet-stream")
                return result

        @app.post(PREFIX + "/connectors/{identifier}/deliveries/{job}/observation")
        async def connector_observation(identifier: UUID, job: UUID, request: Request):
            await run_in_threadpool(delivery.admit, str(identifier), request.headers.get("authorization"),
                                    flow.limiter, peer(request))
            model = await control_body(request, PickupObservation)
            receipt = dict(connector_id=str(identifier), delivery_id=str(job), transfer_id=str(job),
                           file_sha256=model.file_sha256, size=model.size)
            return await run_in_threadpool(delivery.report_pickup, str(job), str(identifier), request.headers.get("authorization"),
                                           request.headers.get("x-delivery-grant"), receipt, bytes.fromhex(model.signature))

        @app.get(PREFIX + "/connectors/{identifier}/deliveries/{job}")
        def connector_receipt(identifier: UUID, job: UUID, request: Request):
            delivery.admit(str(identifier), request.headers.get("authorization"), flow.limiter, peer(request), "receipt")
            return delivery.observe(str(job), str(identifier), request.headers.get("authorization"),
                                    request.headers.get("x-delivery-grant"), request.headers.get("origin"))

    if cloud_source is not None:
        @app.post(PREFIX + "/transfers/cloud", status_code=202)
        async def cloud_intake(request: Request, key: Annotated[UUID, Header(alias="Idempotency-Key")]):
            user, model = await control(request, CloudIntake, ("TENANT_ADMIN", "OPERATOR"))
            await run_in_threadpool(lambda: flow.limiter.admit(account=user, tenant=flow.tenant, device=None, peer=peer(request)))
            async with upload_place(user):
                def stage():
                    identity = str(model.object_id)
                    data = cloud_source.capture(identity, model.version, model.size, model.sha256)
                    source = sha256(json.dumps([cloud_source.namespace, identity, model.version],
                                               separators=(",", ":")).encode("ascii")).hexdigest()
                    return release.submit(user, credentials(request), key, data, source_commitment=source,
                                          format_hint=model.inspection_format)

                return _job(await run_in_threadpool(stage))

    if archive is not None:
        @app.post(PREFIX + "/assets/{asset}/historical-profile/{version}/{enabled}")
        def historical_profile(asset: UUID, version: UUID, enabled: Literal["enable", "disable"], request: Request):
            from .tenant_history_match import select_profile

            user = member(request, ("TENANT_ADMIN",))
            charge("profile-change", user)
            return select_profile(jobs, flow.tenant, user, archive, str(asset), str(version), enabled == "enable")

        def historical_access(request):
            user, _ = principal(request)
            with jobs.database.transaction() as s:
                jobs._scope(s, flow.tenant)
                jobs._authorize(s, flow.tenant, user, ("TENANT_ADMIN", "ANALYST"))

        @app.get(PREFIX + "/history/archive")
        def archive_index(request: Request):
            historical_access(request)
            return archive.index()

        @app.get(PREFIX + "/history/archive/{artifact}")
        def archived_bytes(artifact: UUID, request: Request):
            historical_access(request)
            item, data = archive.capture(str(artifact))
            return Response(data, media_type="application/octet-stream", headers={
                "Content-Disposition": f'attachment; filename="{item.id}.bin"', "X-Content-SHA256": item.sha256,
            })

    if frontend is not None:
        entry = frontend / "enterprise.html"
        if not entry.is_file():
            raise ValueError("The separate enterprise frontend build is required")
        app.mount("/assets", StaticFiles(directory=frontend / "assets"), name="enterprise-frontend-assets")

        @app.get("/enterprise", include_in_schema=False)
        def workspace():
            return FileResponse(entry)

    return app
