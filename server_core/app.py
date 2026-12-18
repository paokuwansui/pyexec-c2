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
        if runtime.data_plane._config.get("enabled") and runtime.data_plane._status != "listening":
            try:
                await runtime.data_plane.start(
                    host=str(runtime.data_plane._config.get("host") or "0.0.0.0"),
                    port=int(runtime.data_plane._config.get("port") or 61325),
                    public_host=str(runtime.data_plane._config.get("public_host") or ""),
                )
            except Exception:
                # Keep the control plane available and expose the error through data_plane.get().
                pass
        yield
        await runtime.data_plane.stop(persist_disabled=False)
        await runtime.proxy.stop()
        await runtime.listeners.stop_all()

    app = FastAPI(title="PyExec2 Rebuild", docs_url=None, redoc_url=None, lifespan=lifespan, openapi_url=None)
    app.router.redirect_slashes = False
    app.state.runtime = runtime

    @app.middleware("http")
    async def request_body_limits(request: Request, call_next):
        path = request.scope.get("path", "")
        limit = 64 * 1024 * 1024
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > limit:
                    return Response(status_code=413, content=b"")
            except ValueError:
                return Response(status_code=400, content=b"")
        return await call_next(request)

    @app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(request: Request, exc: StarletteHTTPException):
        status = int(exc.status_code or 500)
        headers = {"Content-Length": "0"}
        if status == 401:
            headers["WWW-Authenticate"] = "Bearer"
        elif exc.headers:
            for key, value in exc.headers.items():
                headers[str(key)] = str(value)
        return Response(status_code=status, content=b"", headers=headers)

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
        raise HTTPException(status_code=401, detail=None, headers={"WWW-Authenticate": "Bearer"})

    @app.middleware("http")
    async def control_auth_guard(request: Request, call_next):
        path = request.scope.get("path", "")
        normalized = path.rstrip("/") or "/"
        if normalized == "/api/implant/poll":
            if request.method.upper() != "POST":
                return Response(
                    status_code=405,
                    content=b"",
                    headers={"Allow": "POST", "Content-Length": "0"},
                )
            return await call_next(request)
        if is_protected_control_path(path) and not token_role(_extract_token(request)):
            return Response(
                status_code=401,
                content=b"",
                headers={"WWW-Authenticate": "Bearer", "Content-Length": "0"},
            )
        if normalized == "/api/action" and request.method.upper() != "POST":
            return Response(
                status_code=405,
                content=b"",
                headers={"Allow": "POST", "Content-Length": "0"},
            )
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
            raise HTTPException(status_code=401, detail=None)
        max_bytes = int(settings.get("max_bytes", 0))
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if max_bytes and int(content_length) > max_bytes:
                    raise HTTPException(status_code=401, detail=None)
            except ValueError:
                raise HTTPException(status_code=401, detail=None)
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
        except Exception:
            temp.unlink(missing_ok=True)
            raise HTTPException(status_code=401, detail=None)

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
        total = 0
        chunks = []
        try:
            async for chunk in request.stream():
                total += len(chunk)
                if total > 64 * 1024 * 1024:
                    return Response(status_code=413, content=b"")
                chunks.append(chunk)
            body = json.loads(b"".join(chunks).decode("utf-8"))
        except Exception:
            return Response(status_code=400, content=b"")
        try:
            if isinstance(body, dict):
                body["_client_ip"] = str(request.client.host) if request.client and request.client.host else ""
            return runtime.transport_poll(body)
        except Exception:
            return Response(status_code=400, content=b"")

    @app.middleware("http")
    async def deny_head(request: Request, call_next):
        # Unauthenticated HEAD to protected endpoints returns empty 401.
        # Authenticated HEAD returns empty 405 without route/method metadata.
        if request.method.upper() == "HEAD":
            path = request.scope.get("path", "")
            normalized = path.rstrip("/") or "/"
            if normalized == "/api/implant/poll":
                return Response(status_code=405, content=b"", headers={"Allow": "POST", "Content-Length": "0"})
            if is_protected_control_path(path):
                if not token_role(_extract_token(request)):
                    return Response(
                        status_code=401,
                        content=b"",
                        headers={"WWW-Authenticate": "Bearer", "Content-Length": "0"},
                    )
                return Response(status_code=405, content=b"", headers={"Allow": "GET, POST", "Content-Length": "0"})
            return await call_next(request)
        return await call_next(request)

    return app
