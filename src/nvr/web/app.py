"""Authenticated FastAPI backend with HTTP Range streaming for encrypted segments."""

from __future__ import annotations

import asyncio
import hmac
import re
import shutil
import threading
import time
from collections import defaultdict, deque
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from nvr.config import NVRConfig
from nvr.crypto import IntegrityError, SegmentCryptoReader, verify_password
from nvr.db import Database
from nvr.live import LiveStreamHub
from nvr.retention import RetentionManager
from nvr.verify import verify_integrity

STATIC_DIR = Path(__file__).resolve().parent / "static"
SESSION_COOKIE_NAME = "nvr_session"
_RANGE_RE = re.compile(r"^bytes=(\d*)-(\d*)$")


class LoginRateLimiter:
    """Thread-safe sliding-window per-IP login rate limiter."""

    def __init__(self, max_attempts: int, window_sec: int) -> None:
        self.max_attempts = max_attempts
        self.window_sec = window_sec
        self._lock = threading.Lock()
        self._failures: dict[str, deque[float]] = defaultdict(deque)

    def check_allowed(self, client_ip: str) -> None:
        now = time.monotonic()
        cutoff = now - self.window_sec
        with self._lock:
            q = self._failures[client_ip]
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= self.max_attempts:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Too many failed login attempts; try again later",
                )

    def record_failure(self, client_ip: str) -> None:
        now = time.monotonic()
        cutoff = now - self.window_sec
        with self._lock:
            q = self._failures[client_ip]
            while q and q[0] <= cutoff:
                q.popleft()
            q.append(now)

    def reset(self, client_ip: str) -> None:
        with self._lock:
            self._failures.pop(client_ip, None)


class LoginRequest(BaseModel):
    username: str
    password: str


class PinRequest(BaseModel):
    pinned: bool
    note: str | None = None


class VerifyRequest(BaseModel):
    camera_id: str | None = None
    deep: bool = False


class PruneRequest(BaseModel):
    dry_run: bool = False


def _parse_byte_range(range_header: str, total_size: int) -> tuple[int, int]:
    """Parse HTTP Range header into inclusive (start, end) byte bounds."""
    match = _RANGE_RE.match(range_header.strip())
    if not match or total_size <= 0:
        raise ValueError("Invalid range")
    start_s, end_s = match.groups()
    if not start_s and not end_s:
        raise ValueError("Empty range")

    if not start_s:
        suffix = int(end_s)
        if suffix <= 0:
            raise ValueError("Non-positive suffix range")
        start = max(0, total_size - suffix)
        end = total_size - 1
    else:
        start = int(start_s)
        end = int(end_s) if end_s else total_size - 1

    if start < 0 or start >= total_size or end < start:
        raise ValueError("Unsatisfiable range")
    end = min(end, total_size - 1)
    return start, end


def _iter_plain_file(path: Path, start: int, end: int, chunk_size: int = 65536) -> Iterator[bytes]:
    remaining = end - start + 1
    with path.open("rb") as fp:
        fp.seek(start)
        while remaining > 0:
            data = fp.read(min(chunk_size, remaining))
            if not data:
                break
            remaining -= len(data)
            yield data


def _delete_segment_file(recordings_dir: Path, rel_path: str) -> None:
    target = recordings_dir / rel_path
    target.unlink(missing_ok=True)
    parent = target.parent
    while parent != recordings_dir and parent.exists():
        try:
            parent.rmdir()
        except OSError:
            break
        parent = parent.parent


def create_app(
    *,
    config: NVRConfig,
    db: Database,
    master_key: bytes,
    retention_manager: RetentionManager,
    disk_paused_event: threading.Event,
    live_hub: LiveStreamHub | None = None,
    stop_event: threading.Event | None = None,
) -> FastAPI:
    """Construct the local NVR FastAPI application."""
    app = FastAPI(title="Local NVR", docs_url=None, redoc_url=None, openapi_url=None)
    hub = live_hub if live_hub is not None else LiveStreamHub()
    svc_stop = stop_event if stop_event is not None else threading.Event()
    known_camera_ids = {cam.id for cam in config.cameras}
    rate_limiter = LoginRateLimiter(
        max_attempts=config.security.login_rate_limit_attempts,
        window_sec=config.security.login_rate_limit_window_sec,
    )

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next: Any) -> Response:
        response: Response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data:; media-src 'self'; connect-src 'self'; "
            "object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    def require_session(request: Request) -> dict[str, Any]:
        token = request.cookies.get(SESSION_COOKIE_NAME)
        if not token:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required",
            )
        session = db.get_session(token)
        if session is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired session",
            )
        return session

    def require_csrf(
        request: Request,
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        provided = request.headers.get("X-NVR-CSRF", "")
        expected = str(session["csrf_token"])
        if not provided or not hmac.compare_digest(provided, expected):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Invalid CSRF token",
            )
        return session

    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    @app.get("/favicon.ico", include_in_schema=False)
    def favicon() -> FileResponse:
        return FileResponse(STATIC_DIR / "favicon.svg", media_type="image/svg+xml")

    @app.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/api/auth/login")
    def login(body: LoginRequest, request: Request, response: Response) -> dict[str, Any]:
        client_ip = request.client.host if request.client else "unknown"
        rate_limiter.check_allowed(client_ip)

        user = db.get_admin_user(body.username)
        if user is None or not verify_password(body.password, str(user["password_hash"])):
            rate_limiter.record_failure(client_ip)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid username or password",
            )

        rate_limiter.reset(client_ip)
        raw_token, csrf_token = db.create_session(
            body.username, config.security.session_ttl_hours
        )
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=raw_token,
            httponly=True,
            samesite="strict",
            secure=config.web.tls_enabled,
            path="/",
            max_age=config.security.session_ttl_hours * 3600,
        )
        return {"username": body.username, "csrf_token": csrf_token}

    @app.post("/api/auth/logout")
    def logout(
        request: Request,
        response: Response,
        session: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, bool]:
        token = request.cookies.get(SESSION_COOKIE_NAME)
        if token:
            db.delete_session(token)
        response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
        return {"ok": True}

    @app.get("/api/auth/me")
    def auth_me(session: dict[str, Any] = Depends(require_session)) -> dict[str, Any]:
        return {
            "username": session["username"],
            "csrf_token": session["csrf_token"],
            "expires_at": session["expires_at"],
        }

    @app.get("/api/status")
    def get_status(session: dict[str, Any] = Depends(require_session)) -> dict[str, Any]:
        recordings_dir = config.resolved_recordings_dir
        recordings_dir.mkdir(parents=True, exist_ok=True)
        usage = shutil.disk_usage(recordings_dir)
        storage_stats = db.get_storage_stats()
        states = {row["camera_id"]: row for row in db.list_camera_states()}

        cameras_out = []
        for cam in config.cameras:
            st = states.get(cam.id, {})
            cam_storage = storage_stats["by_camera"].get(cam.id, {})
            cameras_out.append(
                {
                    "id": cam.id,
                    "name": cam.name,
                    "enabled": cam.enabled,
                    "segment_seconds": cam.segment_seconds,
                    "status": st.get("status", "disabled" if not cam.enabled else "idle"),
                    "last_error": st.get("last_error"),
                    "last_frame_at": st.get("last_frame_at"),
                    "reconnect_count": st.get("reconnect_count", 0),
                    "updated_at": st.get("updated_at"),
                    "segment_count": cam_storage.get("segment_count", 0),
                    "total_bytes": cam_storage.get("total_bytes", 0),
                    "total_duration_sec": cam_storage.get("total_duration_sec", 0.0),
                    "pinned_count": cam_storage.get("pinned_count", 0),
                    "motion_count": cam_storage.get("motion_count", 0),
                }
            )

        return {
            "disk_paused": disk_paused_event.is_set(),
            "disk": {
                "total_bytes": usage.total,
                "used_bytes": usage.used,
                "free_bytes": usage.free,
                "min_free_bytes": int(config.storage.min_free_gb * (1024**3)),
                "max_total_bytes": int(config.storage.max_total_gb * (1024**3)),
            },
            "storage": storage_stats,
            "cameras": cameras_out,
        }

    @app.get("/api/segments")
    def list_segments(
        camera_id: str | None = Query(default=None),
        pinned: bool | None = Query(default=None),
        motion: bool | None = Query(default=None),
        since: str | None = Query(default=None),
        until: str | None = Query(default=None),
        include_pruned: bool = Query(default=False),
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        statuses = None if include_pruned else ("active", "incomplete")
        since_val = since.strip() if since and since.strip() else None
        until_val = until.strip() if until and until.strip() else None
        rows = db.list_segments(
            camera_id=camera_id,
            statuses=statuses,
            pinned=pinned,
            has_motion=motion,
            since=since_val,
            until=until_val,
            limit=limit,
            offset=offset,
            order="desc",
        )
        total = db.count_segments(
            camera_id=camera_id,
            statuses=statuses,
            pinned=pinned,
            has_motion=motion,
            since=since_val,
            until=until_val,
        )
        return {
            "segments": [r.to_dict() for r in rows],
            "count": len(rows),
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    @app.get("/api/segments/{segment_id}")
    def get_segment_detail(
        segment_id: str,
        session: dict[str, Any] = Depends(require_session),
    ) -> dict[str, Any]:
        seg = db.get_segment(segment_id)
        if seg is None:
            raise HTTPException(status_code=404, detail="Segment not found")
        return seg.to_dict()

    @app.get("/api/segments/{segment_id}/stream")
    def stream_segment(
        segment_id: str,
        request: Request,
        session: dict[str, Any] = Depends(require_session),
    ) -> Response:
        seg = db.get_segment(segment_id)
        if seg is None or seg.status == "pruned":
            raise HTTPException(status_code=404, detail="Segment not available")

        src_path = config.resolved_recordings_dir / seg.rel_path
        if not src_path.exists():
            raise HTTPException(status_code=404, detail="Segment file missing")

        salvage = seg.status == "incomplete"
        range_header = request.headers.get("range")

        if seg.encrypted:
            try:
                reader = SegmentCryptoReader(src_path, master_key, salvage=salvage)
            except IntegrityError as exc:
                raise HTTPException(status_code=500, detail=str(exc)) from exc
            total_size = reader.plaintext_size
            if total_size <= 0:
                reader.close()
                raise HTTPException(status_code=404, detail="Segment contains no playable data")

            if range_header:
                try:
                    start, end = _parse_byte_range(range_header, total_size)
                except ValueError:
                    reader.close()
                    return Response(
                        status_code=416,
                        headers={"Content-Range": f"bytes */{total_size}"},
                    )

                def _gen_range() -> Iterator[bytes]:
                    try:
                        yield from reader.iter_range(start, end)
                    finally:
                        reader.close()

                return StreamingResponse(
                    _gen_range(),
                    status_code=206,
                    media_type="video/mp4",
                    headers={
                        "Content-Range": f"bytes {start}-{end}/{total_size}",
                        "Content-Length": str(end - start + 1),
                        "Accept-Ranges": "bytes",
                    },
                )

            def _gen_all() -> Iterator[bytes]:
                try:
                    yield from reader.iter_all(salvage=salvage)
                finally:
                    reader.close()

            return StreamingResponse(
                _gen_all(),
                status_code=200,
                media_type="video/mp4",
                headers={
                    "Content-Length": str(total_size),
                    "Accept-Ranges": "bytes",
                },
            )

        total_size = src_path.stat().st_size
        if total_size <= 0:
            raise HTTPException(status_code=404, detail="Segment contains no playable data")

        if range_header:
            try:
                start, end = _parse_byte_range(range_header, total_size)
            except ValueError:
                return Response(
                    status_code=416,
                    headers={"Content-Range": f"bytes */{total_size}"},
                )
            return StreamingResponse(
                _iter_plain_file(src_path, start, end),
                status_code=206,
                media_type="video/mp4",
                headers={
                    "Content-Range": f"bytes {start}-{end}/{total_size}",
                    "Content-Length": str(end - start + 1),
                    "Accept-Ranges": "bytes",
                },
            )

        return StreamingResponse(
            _iter_plain_file(src_path, 0, total_size - 1),
            status_code=200,
            media_type="video/mp4",
            headers={
                "Content-Length": str(total_size),
                "Accept-Ranges": "bytes",
            },
        )

    @app.get("/api/segments/{segment_id}/download")
    def download_segment(
        segment_id: str,
        session: dict[str, Any] = Depends(require_session),
    ) -> StreamingResponse:
        seg = db.get_segment(segment_id)
        if seg is None or seg.status == "pruned":
            raise HTTPException(status_code=404, detail="Segment not available")

        src_path = config.resolved_recordings_dir / seg.rel_path
        if not src_path.exists():
            raise HTTPException(status_code=404, detail="Segment file missing")

        salvage = seg.status == "incomplete"
        safe_name = re.sub(r"[^a-zA-Z0-9_.-]", "_", seg.segment_id)
        headers = {
            "Content-Disposition": f'attachment; filename="{safe_name}.mp4"',
        }

        if seg.encrypted:
            reader = SegmentCryptoReader(src_path, master_key, salvage=salvage)
            headers["Content-Length"] = str(reader.plaintext_size)

            def _gen_dl() -> Iterator[bytes]:
                try:
                    yield from reader.iter_all(salvage=salvage)
                finally:
                    reader.close()

            return StreamingResponse(_gen_dl(), media_type="video/mp4", headers=headers)

        total_size = src_path.stat().st_size
        headers["Content-Length"] = str(total_size)
        return StreamingResponse(
            _iter_plain_file(src_path, 0, total_size - 1) if total_size > 0 else iter(()),
            media_type="video/mp4",
            headers=headers,
        )

    @app.post("/api/segments/{segment_id}/pin")
    def pin_segment(
        segment_id: str,
        body: PinRequest,
        session: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        updated = db.set_pin(segment_id, body.pinned, body.note)
        if updated is None:
            raise HTTPException(status_code=404, detail="Segment not found or already pruned")
        return updated.to_dict()

    @app.delete("/api/segments/{segment_id}")
    def delete_segment(
        segment_id: str,
        session: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        seg = db.get_segment(segment_id)
        if seg is None or seg.status == "pruned":
            raise HTTPException(status_code=404, detail="Segment not found")
        if seg.pinned:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Cannot delete pinned segment; unpin first",
            )
        _delete_segment_file(config.resolved_recordings_dir, seg.rel_path)
        db.mark_pruned(segment_id)
        return {"deleted": True, "segment_id": segment_id}

    @app.post("/api/integrity/verify")
    def api_verify_integrity(
        body: VerifyRequest,
        session: dict[str, Any] = Depends(require_csrf),
    ) -> JSONResponse:
        report = verify_integrity(
            config,
            db,
            master_key,
            camera_id=body.camera_id,
            deep=body.deep,
        )
        return JSONResponse(status_code=200, content=report.to_dict())

    @app.post("/api/retention/prune")
    def api_prune(
        body: PruneRequest,
        session: dict[str, Any] = Depends(require_csrf),
    ) -> dict[str, Any]:
        report = retention_manager.run_once(dry_run=body.dry_run)
        return {
            "dry_run": report.dry_run,
            "pruned_count": len(report.pruned_segment_ids),
            "pruned_segment_ids": report.pruned_segment_ids,
            "freed_bytes": report.freed_bytes,
            "disk_paused": report.disk_paused,
            "disk_free_bytes": report.disk_free_bytes,
        }

    @app.get("/api/cameras/{camera_id}/snapshot.jpg")
    async def camera_snapshot(
        camera_id: str,
        session: dict[str, Any] = Depends(require_session),
    ) -> Response:
        if camera_id not in known_camera_ids:
            raise HTTPException(status_code=404, detail="Camera not found")

        with hub.viewer_session(camera_id):
            seq, jpeg = hub.get_latest_frame(camera_id)
            deadline = time.monotonic() + 3.0
            while jpeg is None and not svc_stop.is_set() and time.monotonic() < deadline:
                seq, jpeg = await asyncio.to_thread(hub.wait_for_frame, camera_id, seq, 0.5)

        if jpeg is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="No live frame available yet",
            )
        return Response(content=jpeg, media_type="image/jpeg")

    @app.get("/api/cameras/{camera_id}/live.mjpeg")
    async def camera_live_mjpeg(
        camera_id: str,
        request: Request,
        session: dict[str, Any] = Depends(require_session),
    ) -> StreamingResponse:
        if camera_id not in known_camera_ids:
            raise HTTPException(status_code=404, detail="Camera not found")

        async def _mjpeg_stream() -> AsyncIterator[bytes]:
            with hub.viewer_session(camera_id):
                last_seq = 0
                while not svc_stop.is_set():
                    if await request.is_disconnected():
                        break
                    seq, jpeg = await asyncio.to_thread(
                        hub.wait_for_frame, camera_id, last_seq, 0.5
                    )
                    if jpeg is not None and seq > last_seq:
                        last_seq = seq
                        yield (
                            b"--frame\r\n"
                            b"Content-Type: image/jpeg\r\n"
                            b"Content-Length: "
                            + str(len(jpeg)).encode("ascii")
                            + b"\r\n\r\n"
                            + jpeg
                            + b"\r\n"
                        )

        return StreamingResponse(
            _mjpeg_stream(),
            media_type="multipart/x-mixed-replace; boundary=frame",
            headers={
                "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
                "Pragma": "no-cache",
            },
        )

    return app
