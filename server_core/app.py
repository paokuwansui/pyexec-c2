from __future__ import annotations

from contextlib import asynccontextmanager
import json
import hashlib
import shutil
import hmac
import re
import urllib.parse
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response
from pydantic import BaseModel, Field
from starlette.exceptions import HTTPException as StarletteHTTPException

from .runtime import ServerRuntime


class ActionRequest(BaseModel):
    action: str = Field(min_length=1)
    args: dict[str, Any] = Field(default_factory=dict)
    note: str = ""


def _extract_token(request: Request) -> str:
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return request.headers.get("x-api-token", "").strip()


def create_app(runtime: ServerRuntime) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        await runtime.listeners.start_all()
        if runtime.proxy._config.get("enabled") and not runtime.proxy._is_running():
            try:
                await runtime.proxy.start()
            except Exception:
                pass
        if runtime.data_plane._config.get("enabled") and runtime.data_plane._status != "listening":
            try:
                await runtime.data_plane.start(
                    host=str(runtime.data_plane._config.get("host") or "0.0.0.0"),
                    port=int(runtime.data_plane._config.get("port") or 61325),
                    public_host=str(runtime.data_plane._config.get("public_host") or ""),
                    tls_enabled=bool(runtime.data_plane._config.get("tls_enabled", False)),
                )
            except Exception:
                # Keep the control plane available and expose the error through data_plane.get().
                pass
        yield
        await runtime.proxy.stop(persist_disabled=False)
        await runtime.data_plane.stop(persist_disabled=False)
        await runtime.listeners.stop_all()

    app = FastAPI(title="PyExec2 Rebuild", docs_url=None, redoc_url=None, lifespan=lifespan, openapi_url=None)
    app.router.redirect_slashes = False
    app.state.runtime = runtime

    @app.middleware("http")
    async def request_body_limits(request: Request, call_next):
        path = request.scope.get("path", "")
        normalized = path.rstrip("/") or "/"
        limit = 64 * 1024 * 1024
        content_length = request.headers.get("content-length")
        if content_length:
            too_large = False
            malformed = False
            try:
                too_large = int(content_length) > limit
            except ValueError:
                malformed = True
            if too_large or malformed:
                # The poll endpoint carries its payload token inside the body,
                # so an unauthenticated/oversized probe must look identical to
                # every other rejected request: empty 401.
                if normalized == "/api/implant/poll" or not token_role(_extract_token(request)):
                    return Response(status_code=401, content=b"", headers={"Content-Length": "0"})
                return Response(status_code=413 if too_large else 400, content=b"", headers={"Content-Length": "0"})
        return await call_next(request)

    @app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(request: Request, exc: StarletteHTTPException):
        status = int(exc.status_code or 500)
        headers = {"Content-Length": "0"}
        if status != 401 and exc.headers:
            for key, value in exc.headers.items():
                headers[str(key)] = str(value)
        return Response(status_code=status, content=b"", headers=headers)

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception):
        return Response(status_code=500, content=b"", headers={"Content-Length": "0"})

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(request: Request, exc: RequestValidationError):
        return Response(status_code=400, content=b"", headers={"Content-Length": "0"})

    def is_protected_control_path(path: str) -> bool:
        normalized = str(path or "").rstrip("/") or "/"
        if normalized == "/api/implant/poll":
            return False
        return normalized in {"/", "/health", "/api"} or normalized.startswith("/api/")

    def token_role(raw_token: str) -> str:
        token = str(raw_token or "")
        if token and hmac.compare_digest(token, runtime.settings.token):
            return "human"
        if token and runtime.settings.ai_token and hmac.compare_digest(token, runtime.settings.ai_token):
            return "ai"
        if token and runtime.settings.ai_approval_token and hmac.compare_digest(token, runtime.settings.ai_approval_token):
            return "ai_approval"
        return ""

    def require_token(request: Request) -> str:
        role = token_role(_extract_token(request))
        if role:
            return role
        raise HTTPException(status_code=401, detail=None)

    @app.middleware("http")
    async def control_auth_guard(request: Request, call_next):
        path = request.scope.get("path", "")
        normalized = path.rstrip("/") or "/"
        method = request.method.upper()
        valid_control_token = bool(token_role(_extract_token(request)))
        if normalized == "/api/implant/poll":
            if method != "POST":
                if valid_control_token:
                    return Response(status_code=405, content=b"", headers={"Allow": "POST", "Content-Length": "0"})
                return Response(status_code=401, content=b"", headers={"Content-Length": "0"})
            # POST payload-poll authenticates the encrypted payload token in its body.
            return await call_next(request)
        # Never disclose route existence to unauthenticated callers: all paths
        # and methods receive the same empty 401 unless a valid control token
        # is presented. Correct-token callers may then receive 404/405.
        if not valid_control_token:
            return Response(status_code=401, content=b"", headers={"Content-Length": "0"})
        if normalized == "/api/action" and method != "POST":
            return Response(status_code=405, content=b"", headers={"Allow": "POST", "Content-Length": "0"})
        return await call_next(request)

    @app.get("/health")
    def health(role: str = Depends(require_token)):
        return {"ok": True, "role": role}

    @app.get("/")
    def root(role: str = Depends(require_token)):
        # Root is intentionally empty. The server is API-only and exposes no
        # public banner or Web UI.
        return Response(status_code=204)

    @app.post("/api/action")
    async def action(request: Request, role: str = Depends(require_token)):
        total = 0
        chunks = []
        try:
            async for chunk in request.stream():
                total += len(chunk)
                if total > 64 * 1024 * 1024:
                    return Response(status_code=413, content=b"")
                chunks.append(chunk)
            payload = ActionRequest.model_validate_json(b"".join(chunks))
        except Exception:
            return Response(status_code=400, content=b"")
        origin = request.headers.get("x-client-origin", "web").strip() or "web"
        return await runtime.handle_action(payload.action, payload.args, actor=role, origin=origin, note=payload.note)

    @app.get("/api/file-manager/files/{artifact_id}/download")
    def file_manager_download(artifact_id: str, role: str = Depends(require_token)):
        if role != "human":
            raise HTTPException(status_code=401, detail=None)
        try:
            artifact = runtime.file_manager.show_artifact(artifact_id)
            path = runtime.file_manager.store.artifact_path(artifact_id)
        except ValueError:
            raise HTTPException(status_code=404, detail=None)
        if not path.is_file():
            raise HTTPException(status_code=404, detail=None)
        return FileResponse(
            path,
            media_type="application/octet-stream",
            filename=str(artifact.get("name") or "file.bin"),
            headers={"Cache-Control": "no-store", "X-File-SHA256": str(artifact.get("sha256", ""))},
        )

    @app.post("/api/file-manager/upload")
    async def file_manager_upload(request: Request, role: str = Depends(require_token)):
        if role != "human":
            raise HTTPException(status_code=401, detail=None)
        settings = runtime.file_manager.settings()
        if not settings.get("allow_browser_upload", True):
            raise HTTPException(status_code=403, detail=None)
        max_bytes = int(settings.get("max_bytes", 0) or 0)
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if max_bytes and int(content_length) > max_bytes:
                    raise HTTPException(status_code=413, detail=None)
            except ValueError:
                raise HTTPException(status_code=400, detail=None)
        raw_name = request.headers.get("x-file-name", "browser-upload.bin")
        name = runtime.file_manager.store.safe_name(urllib.parse.unquote(raw_name))
        temp = runtime.file_manager.store.new_temp_path("browser_upload")
        digest = hashlib.sha256()
        total = 0
        try:
            with temp.open("wb") as handle:
                async for chunk in request.stream():
                    if not chunk:
                        continue
                    total += len(chunk)
                    if max_bytes and total > max_bytes:
                        raise ValueError("upload too large")
                    digest.update(chunk)
                    handle.write(chunk)
            artifact = runtime.file_manager.store.create_artifact_from_temp(
                temp, name=name, size=total, sha256=digest.hexdigest(), source="browser"
            )
            return JSONResponse(artifact)
        except HTTPException:
            temp.unlink(missing_ok=True)
            raise
        except ValueError:
            temp.unlink(missing_ok=True)
            raise HTTPException(status_code=413, detail=None)
        except Exception:
            temp.unlink(missing_ok=True)
            raise HTTPException(status_code=500, detail=None)

    @app.post("/api/file-manager/upload-chunk")
    async def file_manager_upload_chunk(request: Request, role: str = Depends(require_token)):
        if role != "human":
            raise HTTPException(status_code=401, detail=None)
        settings = runtime.file_manager.settings()
        if not settings.get("allow_browser_upload", True):
            raise HTTPException(status_code=401, detail=None)
        upload_id = str(request.headers.get("x-upload-id", ""))
        if not re.fullmatch(r"[A-Za-z0-9_-]{8,128}", upload_id):
            raise HTTPException(status_code=400, detail=None)
        try:
            chunk_index = int(request.headers.get("x-chunk-index", ""))
            chunk_total = int(request.headers.get("x-chunk-total", ""))
        except ValueError:
            raise HTTPException(status_code=400, detail=None)
        if chunk_total < 1 or chunk_total > 10000 or chunk_index < 0 or chunk_index >= chunk_total:
            raise HTTPException(status_code=400, detail=None)
        chunk_root = runtime.settings.runtime_dir / "upload_chunks" / upload_id
        chunk_root.mkdir(parents=True, exist_ok=True)
        try:
            chunk_root.chmod(0o700)
        except OSError:
            pass
        chunk_path = chunk_root / f"{chunk_index:06d}.part"
        total = 0
        try:
            with chunk_path.open("wb") as handle:
                async for piece in request.stream():
                    total += len(piece)
                    if total > 64 * 1024 * 1024:
                        raise ValueError("chunk too large")
                    handle.write(piece)
            if not chunk_path.is_file():
                raise ValueError("empty chunk")
            received = len(list(chunk_root.glob("*.part")))
            if received < chunk_total:
                return JSONResponse({"ok": True, "complete": False, "received": received, "total": chunk_total})
            temp = runtime.file_manager.store.new_temp_path("browser_upload")
            digest = hashlib.sha256()
            size = 0
            with temp.open("wb") as out:
                for index in range(chunk_total):
                    part = chunk_root / f"{index:06d}.part"
                    if not part.is_file():
                        raise ValueError("missing upload chunk")
                    blob = part.read_bytes()
                    size += len(blob)
                    if size > 2 * 1024 * 1024 * 1024:
                        raise ValueError("upload exceeds 2GB")
                    digest.update(blob)
                    out.write(blob)
            expected = str(request.headers.get("x-file-sha256", "")).lower()
            if not expected:
                temp.unlink(missing_ok=True)
                raise ValueError("missing file sha256")
            if digest.hexdigest() != expected:
                temp.unlink(missing_ok=True)
                raise ValueError("upload hash mismatch")
            name = runtime.file_manager.store.safe_name(urllib.parse.unquote(request.headers.get("x-file-name", "browser-upload.bin")))
            artifact = runtime.file_manager.store.create_artifact_from_temp(
                temp, name=name, size=size, sha256=digest.hexdigest(), source="browser"
            )
            shutil.rmtree(chunk_root, ignore_errors=True)
            return JSONResponse({"ok": True, "complete": True, "artifact": artifact})
        except Exception:
            chunk_path.unlink(missing_ok=True)
            raise HTTPException(status_code=400, detail=None)

    @app.get("/api/session")
    def session(role: str = Depends(require_token)):
        return {"ok": True, "role": role, "approval_mode": runtime.approval_mode, "workdir": str(runtime.settings.workdir)}

    @app.post("/api/implant/poll")
    async def implant_poll(request: Request):
        empty_401 = Response(status_code=401, content=b"", headers={"Content-Length": "0"})
        try:
            total = 0
            chunks = []
            async for chunk in request.stream():
                total += len(chunk)
                if total > 64 * 1024 * 1024:
                    return empty_401
                chunks.append(chunk)
            body = json.loads(b"".join(chunks).decode("utf-8"))
            if not isinstance(body, dict):
                return empty_401
            body["_client_ip"] = str(request.client.host) if request.client and request.client.host else ""
            response = runtime.transport_poll(body)
            return response if isinstance(response, dict) else empty_401
        except Exception:
            return empty_401

    @app.middleware("http")
    async def deny_head(request: Request, call_next):
        if request.method.upper() == "HEAD":
            path = request.scope.get("path", "")
            normalized = path.rstrip("/") or "/"
            valid_control_token = bool(token_role(_extract_token(request)))
            if normalized == "/api/implant/poll":
                if not valid_control_token:
                    return Response(status_code=401, content=b"", headers={"Content-Length": "0"})
                return Response(status_code=405, content=b"", headers={"Allow": "POST", "Content-Length": "0"})
            if not valid_control_token:
                return Response(status_code=401, content=b"", headers={"Content-Length": "0"})
            if is_protected_control_path(path):
                return Response(status_code=405, content=b"", headers={"Content-Length": "0"})
            return await call_next(request)
        return await call_next(request)

    return app
