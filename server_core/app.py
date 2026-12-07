from __future__ import annotations

from contextlib import asynccontextmanager
import hashlib
import hmac
import urllib.parse
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response
from pydantic import BaseModel, Field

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
    app.state.runtime = runtime

    @app.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException):
        if exc.status_code == 401:
            return Response(status_code=401, content=b"", headers={"WWW-Authenticate": "Bearer"})
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)

    def require_token(request: Request) -> str:
        token = _extract_token(request)
        if token and hmac.compare_digest(token, runtime.settings.token):
            return "human"
        if token and runtime.settings.ai_token and hmac.compare_digest(token, runtime.settings.ai_token):
            return "ai"
        if token and runtime.settings.ai_approval_token and hmac.compare_digest(token, runtime.settings.ai_approval_token):
            return "ai_approval"
        raise HTTPException(status_code=401, detail=None, headers={"WWW-Authenticate": "Bearer"})

    @app.get("/health")
    def health(role: str = Depends(require_token)):
        return {"ok": True, "role": role}

    @app.get("/")
    def root(role: str = Depends(require_token)):
        # Root is intentionally empty. The server is API-only and exposes no
        # public banner or Web UI.
        return Response(status_code=204)

    @app.post("/api/action")
    async def action(payload: ActionRequest, request: Request, role: str = Depends(require_token)):
        origin = request.headers.get("x-client-origin", "web").strip() or "web"
        return await runtime.handle_action(payload.action, payload.args, actor=role, origin=origin, note=payload.note)

    @app.get("/api/file-manager/files/{artifact_id}/download")
    def file_manager_download(artifact_id: str, role: str = Depends(require_token)):
        if role != "human":
            raise HTTPException(status_code=401, detail=None)
        artifact = runtime.file_manager.show_artifact(artifact_id)
        path = runtime.file_manager.store.artifact_path(artifact_id)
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
                if int(content_length) > max_bytes:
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

    @app.get("/api/session")
    def session(role: str = Depends(require_token)):
        return {"ok": True, "role": role, "approval_mode": runtime.approval_mode, "workdir": str(runtime.settings.workdir)}

    @app.post("/api/implant/poll")
    async def implant_poll(request: Request):
        body = await request.json()
        try:
            return runtime.transport_poll(body)
        except Exception:
            return Response(status_code=400, content=b"")

    @app.middleware("http")
    async def deny_head(request: Request, call_next):
        # HEAD must not expose route/method metadata or a body.
        if request.method.upper() == "HEAD":
            return Response(status_code=401, headers={"Content-Length": "0"})
        return await call_next(request)

    return app
