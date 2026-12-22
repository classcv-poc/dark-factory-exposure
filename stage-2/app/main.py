"""FastAPI HTTP layer for Exposure Stage 2 enforcing spec §4 strict check order."""
from __future__ import annotations

import os
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from .dashboard import DASHBOARD_HTML
from .state import ServiceState
from .validation import (
    APIError,
    canonical_json,
    parse_json_object,
    validate_advisory_body,
    validate_change_body,
    validate_exploited_body,
    validate_exposures_query,
    validate_freeze_body,
    validate_idempotency_key,
    validate_plan_body,
    validate_release_body,
    validate_reset_body,
    validate_scan_body,
    validate_token_body,
    validate_yank_body,
)


def _error_response(status_code: int, code: str, message: str) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={"error": {"code": code, "message": message}},
    )


def _caller_role(caller_id: str) -> str:
    if caller_id.startswith("team:"):
        return "team"
    return caller_id


def _require_roles(caller_id: str, allowed_roles: set[str]) -> None:
    if _caller_role(caller_id) not in allowed_roles:
        raise APIError(403, "forbidden", "caller is not permitted on this endpoint")


def create_app(data_dir: str | None = None) -> FastAPI:
    resolved_dir = data_dir or os.environ.get("DATA_DIR") or "./data"
    state = ServiceState(resolved_dir)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        try:
            yield
        finally:
            state.close()

    app = FastAPI(title="Exposure Stage 2", lifespan=lifespan)
    app.state.service_state = state

    @app.exception_handler(APIError)
    async def handle_api_error(_request: Request, exc: APIError) -> JSONResponse:
        return _error_response(exc.status_code, exc.code, exc.message)

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        _request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        return _error_response(422, "validation_failed", str(exc))

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_exception(
        _request: Request, exc: StarletteHTTPException
    ) -> JSONResponse:
        if exc.status_code == 404:
            return _error_response(404, "not_found", "resource not found")
        if exc.status_code == 405:
            return _error_response(405, "method_not_allowed", "method not allowed")
        return _error_response(exc.status_code, "error", str(exc.detail))

    @app.exception_handler(Exception)
    async def handle_unexpected_exception(
        _request: Request, _exc: Exception
    ) -> JSONResponse:
        return _error_response(500, "internal_error", "internal server error")

    # ---- Health, Dashboard & Test harness endpoints ------------------------------------

    @app.get("/health")
    async def get_health() -> JSONResponse:
        return JSONResponse(status_code=200, content={"status": "ok"})

    @app.get("/dashboard")
    async def get_dashboard() -> HTMLResponse:
        return HTMLResponse(content=DASHBOARD_HTML, status_code=200)

    @app.post("/_test/reset")
    async def post_test_reset(request: Request) -> Response:
        raw_body = await request.body()
        body = parse_json_object(raw_body)
        validated = validate_reset_body(body)
        state.reset(validated)
        return Response(status_code=204)

    @app.get("/_test/export")
    async def get_test_export() -> JSONResponse:
        return JSONResponse(status_code=200, content=state.export_state())

    @app.post("/_test/import")
    async def post_test_import(request: Request) -> Response:
        raw_body = await request.body()
        doc = parse_json_object(raw_body)
        state.import_state(doc)
        return Response(status_code=204)

    # ---- Callers / Tokens (§5) ---------------------------------------------------------

    @app.post("/tokens")
    async def post_tokens(request: Request) -> JSONResponse:
        raw_body = await request.body()
        auth_header = request.headers.get("authorization")
        with state.lock:
            caller_id = state.authenticate(auth_header)
            _require_roles(caller_id, {"ops"})
            key = validate_idempotency_key(request)
            raw_obj = parse_json_object(raw_body)
            body = validate_token_body(raw_obj)
            status, payload = state.post_tokens(
                caller_id, key, request.url.path, body, canonical_json(raw_obj)
            )
            return JSONResponse(status_code=status, content=payload)

    # ---- Releases (§6) & Yanks (Stage 2) -----------------------------------------------

    @app.post("/releases")
    async def post_releases(request: Request) -> JSONResponse:
        raw_body = await request.body()
        auth_header = request.headers.get("authorization")
        with state.lock:
            caller_id = state.authenticate(auth_header)
            _require_roles(caller_id, {"feed"})
            key = validate_idempotency_key(request)
            raw_obj = parse_json_object(raw_body)
            body = validate_release_body(raw_obj)
            status, payload = state.post_releases(
                caller_id, key, request.url.path, body, canonical_json(raw_obj)
            )
            return JSONResponse(status_code=status, content=payload)

    @app.post("/yanks")
    async def post_yanks(request: Request) -> JSONResponse:
        raw_body = await request.body()
        auth_header = request.headers.get("authorization")
        with state.lock:
            caller_id = state.authenticate(auth_header)
            _require_roles(caller_id, {"feed"})
            key = validate_idempotency_key(request)
            raw_obj = parse_json_object(raw_body)
            body = validate_yank_body(raw_obj)
            status, payload = state.post_yanks(
                caller_id, key, request.url.path, body, canonical_json(raw_obj)
            )
            return JSONResponse(status_code=status, content=payload)

    # ---- Freezes (Stage 2) -------------------------------------------------------------

    @app.post("/freezes")
    async def post_freezes(request: Request) -> JSONResponse:
        raw_body = await request.body()
        auth_header = request.headers.get("authorization")
        with state.lock:
            caller_id = state.authenticate(auth_header)
            _require_roles(caller_id, {"team", "ops"})
            key = validate_idempotency_key(request)
            raw_obj = parse_json_object(raw_body)
            body = validate_freeze_body(raw_obj)
            status, payload = state.post_freezes(
                caller_id, key, request.url.path, body, canonical_json(raw_obj)
            )
            return JSONResponse(status_code=status, content=payload)

    # ---- Advisories (§7) ---------------------------------------------------------------

    @app.post("/advisories")
    async def post_advisories(request: Request) -> JSONResponse:
        raw_body = await request.body()
        auth_header = request.headers.get("authorization")
        with state.lock:
            caller_id = state.authenticate(auth_header)
            _require_roles(caller_id, {"feed"})
            key = validate_idempotency_key(request)
            raw_obj = parse_json_object(raw_body)
            body = validate_advisory_body(raw_obj)
            status, payload = state.post_advisories(
                caller_id, key, request.url.path, body, canonical_json(raw_obj)
            )
            return JSONResponse(status_code=status, content=payload)

    @app.post("/advisories/{advisory_id}/exploited")
    async def post_advisory_exploited(advisory_id: str, request: Request) -> JSONResponse:
        raw_body = await request.body()
        auth_header = request.headers.get("authorization")
        with state.lock:
            caller_id = state.authenticate(auth_header)
            _require_roles(caller_id, {"feed"})
            if advisory_id not in state.advisories:
                raise APIError(404, "not_found", f"unknown advisory: {advisory_id}")
            key = validate_idempotency_key(request)
            raw_obj = parse_json_object(raw_body)
            body = validate_exploited_body(raw_obj)
            status, payload = state.post_advisory_exploited(
                advisory_id, caller_id, key, request.url.path, body, canonical_json(raw_obj)
            )
            return JSONResponse(status_code=status, content=payload)

    @app.get("/advisories/{advisory_id}")
    async def get_advisory(advisory_id: str, request: Request) -> JSONResponse:
        auth_header = request.headers.get("authorization")
        with state.lock:
            caller_id = state.authenticate(auth_header)
            _require_roles(caller_id, {"ops"})
            adv = state.advisories.get(advisory_id)
            if adv is None:
                raise APIError(404, "not_found", f"unknown advisory: {advisory_id}")
            return JSONResponse(status_code=200, content={"advisory": adv.to_dict()})

    # ---- Deployments & Scans (§8) ------------------------------------------------------

    @app.post("/deployments/{deployment_id}/scans")
    async def post_scan(deployment_id: str, request: Request) -> JSONResponse:
        raw_body = await request.body()
        auth_header = request.headers.get("authorization")
        with state.lock:
            caller_id = state.authenticate(auth_header)
            _require_roles(caller_id, {"scanner"})
            if deployment_id not in state.deployments:
                raise APIError(404, "not_found", f"unknown deployment: {deployment_id}")
            key = validate_idempotency_key(request)
            raw_obj = parse_json_object(raw_body)
            body = validate_scan_body(raw_obj)
            status, payload = state.post_scan(
                deployment_id, caller_id, key, request.url.path, body, canonical_json(raw_obj)
            )
            return JSONResponse(status_code=status, content=payload)

    @app.get("/deployments/{deployment_id}")
    async def get_deployment(deployment_id: str, request: Request) -> JSONResponse:
        auth_header = request.headers.get("authorization")
        with state.lock:
            caller_id = state.authenticate(auth_header)
            _require_roles(caller_id, {"ops", "team"})
            dep = state.deployments.get(deployment_id)
            if dep is None:
                raise APIError(404, "not_found", f"unknown deployment: {deployment_id}")
            if caller_id.startswith("team:") and dep.team_id != caller_id[5:]:
                raise APIError(404, "not_found", f"unknown deployment: {deployment_id}")
            return JSONResponse(status_code=200, content={"deployment": dep.to_dict()})

    @app.post("/deployments/{deployment_id}/changes")
    async def post_deployment_change(deployment_id: str, request: Request) -> JSONResponse:
        raw_body = await request.body()
        auth_header = request.headers.get("authorization")
        with state.lock:
            caller_id = state.authenticate(auth_header)
            _require_roles(caller_id, {"ops"})
            if deployment_id not in state.deployments:
                raise APIError(404, "not_found", f"unknown deployment: {deployment_id}")
            key = validate_idempotency_key(request)
            raw_obj = parse_json_object(raw_body)
            body = validate_change_body(raw_obj)
            status, payload = state.post_deployment_change(
                deployment_id, caller_id, key, request.url.path, body, canonical_json(raw_obj)
            )
            return JSONResponse(status_code=status, content=payload)

    # ---- Exposures (§9) ----------------------------------------------------------------

    @app.get("/exposures")
    async def get_exposures(request: Request) -> JSONResponse:
        auth_header = request.headers.get("authorization")
        with state.lock:
            caller_id = state.authenticate(auth_header)
            _require_roles(caller_id, {"ops", "team"})
            deployment_id, ecosystem, limit, after = validate_exposures_query(request)
            payload = state.get_exposures(caller_id, deployment_id, ecosystem, limit, after)
            return JSONResponse(status_code=200, content=payload)

    # ---- Plans (§10) -------------------------------------------------------------------

    @app.post("/plans")
    async def post_plans(request: Request) -> JSONResponse:
        raw_body = await request.body()
        auth_header = request.headers.get("authorization")
        with state.lock:
            caller_id = state.authenticate(auth_header)
            _require_roles(caller_id, {"ops"})
            key = validate_idempotency_key(request)
            raw_obj = parse_json_object(raw_body)
            body = validate_plan_body(raw_obj)
            status, payload = state.post_plan(
                caller_id, key, request.url.path, body, canonical_json(raw_obj)
            )
            return JSONResponse(status_code=status, content=payload)

    # ---- Summary (§11) -----------------------------------------------------------------

    @app.get("/summary")
    async def get_summary(request: Request) -> JSONResponse:
        auth_header = request.headers.get("authorization")
        with state.lock:
            caller_id = state.authenticate(auth_header)
            _require_roles(caller_id, {"ops"})
            return JSONResponse(status_code=200, content=state.get_summary())

    return app


app = create_app()
