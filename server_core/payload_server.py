from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
from pathlib import Path

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response

from .file_manager import FileTransferStore
from .file_store import now_iso
from .at_rest import read_encrypted_json

TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{8,256}$")


def create_payload_app(runtime_dir: Path) -> FastAPI:
    app = FastAPI(title="PyExec2 Payload Delivery", docs_url=None, redoc_url=None, openapi_url=None)
    payload_dirs = [runtime_dir / "active_payloads", runtime_dir / "onboarding_downloads"]
    at_rest_data_dir = runtime_dir.parent / "data"
    file_store = FileTransferStore(runtime_dir)

    def data_plane_enabled() -> bool:
        config_path = runtime_dir / "data_plane" / "service.json"
        try:
            config = json.loads(config_path.read_text(encoding="utf-8"))
            return bool(config.get("enabled", False))
        except Exception:
            return False

    @app.get("/p/{token}")
    def payload(token: str, request: Request, variant: str = "normal"):
        if not TOKEN_RE.match(token) or not data_plane_enabled():
            return Response(status_code=401)
        file_settings = file_store.get_settings()
        if file_settings.get("payload_download_ip_restricted"):
            client_ip = _client_ip(request)
            if not FileTransferStore.ip_in_list(client_ip, file_settings.get("ip_allowlist") or []):
                return Response(status_code=401)
        data = None
        for payload_dir in payload_dirs:
            path = payload_dir / f"{token}.json"
            try:
                data = read_encrypted_json(path, at_rest_data_dir)
                if data is None:
                    continue
                break
            except Exception:
                continue
        if data is None:
            return Response(status_code=401)
        record = data.get("record") or {}
        if record.get("revoked") or (float(record.get("expires_at") or 0) and float(record["expires_at"]) <= time.time()):
            return Response(status_code=401)
        if variant == "obfuscated":
            source = record.get("_obfuscated_launcher")
        else:
            source = record.get("_normal_launcher") or data.get("source")
        if not isinstance(source, str) or not source:
            return Response(status_code=401)
        return PlainTextResponse(
            source,
            media_type="text/x-python",
            headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
        )

    def _client_ip(request: Request) -> str:
        return str(request.client.host) if request.client and request.client.host else ""

    @app.get("/d/{token}/{folder}/{filename}")
    async def file_download(token: str, folder: str, filename: str, request: Request):
        if not data_plane_enabled() or not TOKEN_RE.match(token) or not folder or not filename or not filename.endswith(".file"):
            return Response(status_code=401)
        ticket = file_store.find_ticket(token)
        if not FileTransferStore.ticket_valid(ticket, "download"):
            return Response(status_code=401)
        if not file_store.ip_allowed(ticket, _client_ip(request)):
            return Response(status_code=401)
        artifact = file_store.artifact_by_location(folder, filename)
        if not artifact:
            return Response(status_code=401)
        path = file_store.artifact_path(str(artifact.get("artifact_id", "")))
        if not path.is_file():
            return Response(status_code=401)
        try:
            if not path.resolve().is_relative_to(file_store.blobs_dir.resolve()):
                return Response(status_code=401)
            max_bytes = int(ticket.get("max_bytes") or 0)
            if max_bytes > 0 and path.stat().st_size > max_bytes:
                return Response(status_code=401)
        except Exception:
            return Response(status_code=401)
        reservation = file_store.reserve_ticket(token)
        if not reservation:
            return Response(status_code=401)
        _, reservation_id = reservation
        if not file_store.commit_ticket(token, reservation_id):
            return Response(status_code=401)
        return FileResponse(
            path,
            media_type="application/octet-stream",
            filename=filename,
            headers={
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
                "X-File-SHA256": str(artifact.get("sha256", "")),
                "X-Artifact-ID": str(artifact.get("artifact_id", "")),
            },
        )

    @app.put("/u/{token}/")
    @app.post("/u/{token}/")
    async def file_upload(token: str, request: Request):
        if not data_plane_enabled() or not TOKEN_RE.match(token):
            return Response(status_code=401)
        ticket = file_store.find_ticket(token)
        if not FileTransferStore.ticket_valid(ticket, "upload"):
            return Response(status_code=401)
        if not file_store.ip_allowed(ticket, _client_ip(request)):
            return Response(status_code=401)
        max_bytes = int(ticket.get("max_bytes") or 0)
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if max_bytes and int(content_length) > max_bytes:
                    return Response(status_code=401)
            except ValueError:
                return Response(status_code=401)
        reservation = file_store.reserve_ticket(token)
        if not reservation:
            return Response(status_code=401)
        ticket, reservation_id = reservation
        raw_name = request.headers.get("x-file-name") or request.headers.get("content-disposition") or "upload"
        if "filename=" in raw_name:
            raw_name = raw_name.split("filename=", 1)[1].strip().strip('\"')
        try:
            from urllib.parse import unquote
            raw_name = unquote(raw_name)
        except Exception:
            pass
        folder = file_store.random_folder()
        storage_filename = file_store.storage_name(raw_name)
        temp = file_store.new_temp_path("beacon_upload")
        digest = hashlib.sha256()
        total = 0
        try:
            with temp.open("wb") as handle:
                async for chunk in request.stream():
                    if not chunk:
                        continue
                    total += len(chunk)
                    if total > max_bytes:
                        raise ValueError("upload too large")
                    digest.update(chunk)
                    handle.write(chunk)
            artifact = file_store.create_artifact_from_temp(
                temp,
                name=raw_name,
                size=total,
                sha256=digest.hexdigest(),
                source="beacon",
                beacon_id=str(ticket.get("beacon_id", "")),
                source_ip=_client_ip(request),
                original_path=str(ticket.get("original_path", "")),
                platform=str(ticket.get("platform", "")),
                folder=folder,
                filename=storage_filename,
            )
            if not file_store.commit_ticket(token, reservation_id):
                file_store.delete_artifact(artifact["artifact_id"])
                return Response(status_code=401)
            return JSONResponse({
                "ok": True,
                "artifact_id": artifact["artifact_id"],
                "folder": folder,
                "filename": storage_filename,
                "size": total,
                "sha256": digest.hexdigest(),
            })
        except Exception:
            temp.unlink(missing_ok=True)
            file_store.release_ticket(token, reservation_id)
            return Response(status_code=401)

    @app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])
    def deny(path: str):
        return Response(status_code=401)

    return app


def main() -> None:
    parser = argparse.ArgumentParser(description="PyExec2 payload delivery server")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=61325)
    parser.add_argument("--runtime-dir", default="runtime")
    args = parser.parse_args()
    runtime_dir = Path(args.runtime_dir).resolve()
    print(f"PyExec2 payload delivery: http://{args.host}:{args.port}", flush=True)
    uvicorn.run(
        create_payload_app(runtime_dir),
        host=args.host,
        port=args.port,
        log_level="info",
        server_header=False,
        date_header=False,
    )


if __name__ == "__main__":
    main()
