"""Tests for FastAPI auth, CSRF, rate limiting, security headers, HTTP Range streaming, and pin/delete."""

from __future__ import annotations

import datetime as dt
import os
import threading
from pathlib import Path

from fastapi.testclient import TestClient

from nvr.config import CameraConfig, NVRConfig, SecurityConfig, StorageConfig, WebConfig, ensure_secure_dir
from nvr.crypto import (
    SegmentCryptoWriter,
    derive_integrity_key,
    generate_master_key,
    hash_password,
)
from nvr.db import Database
from nvr.live import LiveStreamHub
from nvr.retention import RetentionManager
from nvr.verify import verify_integrity
from nvr.web.app import create_app


def _setup_test_app(tmp_path: Path):
    master_key = generate_master_key()
    cfg = NVRConfig(
        storage=StorageConfig(data_dir=tmp_path, chunk_size=4096),
        security=SecurityConfig(login_rate_limit_attempts=3, login_rate_limit_window_sec=60),
        web=WebConfig(tls_enabled=True),
        cameras=[CameraConfig(id="cam1", name="Front", rtsp_url="rtsp://127.0.0.1:554/live")],
    )
    db = Database(cfg.resolved_db_path, derive_integrity_key(master_key))
    db.upsert_admin_user("admin", hash_password("StrongLocalPass!99"))
    disk_paused = threading.Event()
    retention = RetentionManager(cfg, db, disk_paused)
    live_hub = LiveStreamHub()
    live_hub.publish_frame("cam1", b"\xff\xd8\xff\xe0testjpeg\xff\xd9")

    # Create a 10 KiB encrypted segment (3 AEAD chunks at chunk_size=4096)
    plaintext = os.urandom(10_000)
    rec_dir = ensure_secure_dir(cfg.resolved_recordings_dir)
    rel_path = "cam1/2026/11/21/seg_web_1.nvr.enc"
    seg_path = rec_dir / rel_path
    writer = SegmentCryptoWriter(seg_path, master_key, "cam1", "seg_web_1", chunk_size=4096)
    writer.write(plaintext)
    res = writer.finalize()

    now = dt.datetime.now(dt.timezone.utc).isoformat()
    db.add_segment(
        segment_id="seg_web_1",
        camera_id="cam1",
        rel_path=rel_path,
        started_at=now,
        ended_at=now,
        duration_sec=2.5,
        ciphertext_size=res.ciphertext_size,
        plaintext_size=res.plaintext_size,
        ciphertext_sha256=res.ciphertext_sha256,
        plaintext_sha256=res.plaintext_sha256,
        encrypted=True,
        video_codec="h264",
    )

    app = create_app(
        config=cfg,
        db=db,
        master_key=master_key,
        retention_manager=retention,
        disk_paused_event=disk_paused,
        live_hub=live_hub,
    )
    return app, cfg, db, master_key, plaintext


def test_auth_csrf_rate_limit_headers_and_range_streaming(tmp_path: Path) -> None:
    app, cfg, db, master_key, plaintext = _setup_test_app(tmp_path)
    try:
        with TestClient(app, base_url="https://testserver") as client:
            # 1. Security headers and playback/filter UI controls present on / and /api/health
            root_resp = client.get("/")
            assert root_resp.status_code == 200
            assert "default-src 'self'" in root_resp.headers["content-security-policy"]
            assert root_resp.headers["x-content-type-options"] == "nosniff"
            assert root_resp.headers["x-frame-options"] == "DENY"
            root_html = root_resp.text
            for expected_marker in (
                'id="camera-filter-pills"',
                'id="filter-since"',
                'id="filter-until"',
                'id="btn-clear-dates"',
                'id="segments-pagination"',
                'id="btn-prev-page"',
                'id="btn-next-page"',
                'id="motion-jumps"',
                'id="player-autonext"',
                'data-speed="1"',
                'data-speed="2"',
                'data-speed="4"',
                '<link rel="icon" type="image/svg+xml" href="/static/favicon.svg?v=1" />',
                "/static/style.css?v=10",
                "/static/app.js?v=10",
            ):
                assert expected_marker in root_html

            favicon_svg = client.get("/static/favicon.svg")
            assert favicon_svg.status_code == 200
            assert "image/svg+xml" in favicon_svg.headers["content-type"]
            assert "<svg" in favicon_svg.text

            favicon_ico = client.get("/favicon.ico")
            assert favicon_ico.status_code == 200
            assert "image/svg+xml" in favicon_ico.headers["content-type"]
            assert "<svg" in favicon_ico.text

            health = client.get("/api/health")
            assert health.status_code == 200
            assert health.headers["cache-control"] == "no-store"

            # 2. Protected routes reject unauthenticated access
            for path in ("/api/status", "/api/segments", "/api/segments/seg_web_1/stream", "/api/cameras/cam1/snapshot.jpg", "/api/cameras/cam1/live.mjpeg"):
                assert client.get(path).status_code == 401
            assert client.post("/api/integrity/verify", json={}).status_code == 401

            # 3. Rate limit after 3 failed logins
            for _ in range(3):
                r_bad = client.post(
                    "/api/auth/login",
                    json={"username": "admin", "password": "wrong"},
                )
                assert r_bad.status_code == 401
            r_429 = client.post(
                "/api/auth/login",
                json={"username": "admin", "password": "StrongLocalPass!99"},
            )
            assert r_429.status_code == 429

        # Fresh client IP simulation via separate TestClient isn't needed if we reset or test valid login first:
        # Let's create a fresh app instance for clean rate limiter state to test valid login & streaming.
        app2, cfg2, db2, mk2, pt2 = _setup_test_app(tmp_path / "clean")
        try:
            with TestClient(app2, base_url="https://testserver") as client2:
                login_resp = client2.post(
                    "/api/auth/login",
                    json={"username": "admin", "password": "StrongLocalPass!99"},
                )
                assert login_resp.status_code == 200
                csrf = login_resp.json()["csrf_token"]
                set_cookie = login_resp.headers["set-cookie"]
                assert "HttpOnly" in set_cookie
                assert "SameSite=strict" in set_cookie or "SameSite=Strict" in set_cookie
                assert "Secure" in set_cookie

                # Status, live snapshot, & segments
                assert client2.get("/api/status").status_code == 200
                snap = client2.get("/api/cameras/cam1/snapshot.jpg")
                assert snap.status_code == 200
                assert snap.headers["content-type"] == "image/jpeg"
                assert snap.content.startswith(b"\xff\xd8\xff")
                assert client2.get("/api/cameras/unknown/snapshot.jpg").status_code == 404
                segs = client2.get("/api/segments").json()["segments"]
                assert len(segs) == 1

                # Full stream (200)
                full_stream = client2.get("/api/segments/seg_web_1/stream")
                assert full_stream.status_code == 200
                assert full_stream.content == pt2

                # HTTP 206 Range across chunk boundary
                r_part = client2.get(
                    "/api/segments/seg_web_1/stream",
                    headers={"Range": "bytes=3500-5000"},
                )
                assert r_part.status_code == 206
                assert r_part.headers["content-range"] == f"bytes 3500-5000/{len(pt2)}"
                assert r_part.content == pt2[3500:5001]

                # Suffix range
                r_suffix = client2.get(
                    "/api/segments/seg_web_1/stream",
                    headers={"Range": "bytes=-512"},
                )
                assert r_suffix.status_code == 206
                assert r_suffix.content == pt2[-512:]

                # Unsatisfiable range (416)
                r_416 = client2.get(
                    "/api/segments/seg_web_1/stream",
                    headers={"Range": f"bytes={len(pt2) + 10}-"},
                )
                assert r_416.status_code == 416

                # Download attachment
                dl = client2.get("/api/segments/seg_web_1/download")
                assert dl.status_code == 200
                assert "attachment" in dl.headers["content-disposition"]
                assert dl.content == pt2

                # CSRF enforcement on mutations
                assert (
                    client2.post("/api/segments/seg_web_1/pin", json={"pinned": True}).status_code
                    == 403
                )
                assert (
                    client2.post(
                        "/api/segments/seg_web_1/pin",
                        json={"pinned": True, "note": "evidence"},
                        headers={"X-NVR-CSRF": csrf},
                    ).status_code
                    == 200
                )

                # Delete pinned segment returns 409 Conflict
                assert (
                    client2.delete(
                        "/api/segments/seg_web_1",
                        headers={"X-NVR-CSRF": csrf},
                    ).status_code
                    == 409
                )

                # Unpin then delete -> 200 and HMAC chain remains valid
                assert (
                    client2.post(
                        "/api/segments/seg_web_1/pin",
                        json={"pinned": False},
                        headers={"X-NVR-CSRF": csrf},
                    ).status_code
                    == 200
                )
                assert (
                    client2.delete(
                        "/api/segments/seg_web_1",
                        headers={"X-NVR-CSRF": csrf},
                    ).status_code
                    == 200
                )

                ver_resp = client2.post(
                    "/api/integrity/verify",
                    json={"deep": True},
                    headers={"X-NVR-CSRF": csrf},
                )
                assert ver_resp.status_code == 200
                assert ver_resp.json()["ok"] is True
                assert ver_resp.json()["pruned_tombstones_checked"] == 1
                assert verify_integrity(cfg2, db2, mk2, deep=True).ok is True

                # Logout revokes session
                assert (
                    client2.post("/api/auth/logout", headers={"X-NVR-CSRF": csrf}).status_code
                    == 200
                )
                assert client2.get("/api/status").status_code == 401
        finally:
            db2.close()
    finally:
        db.close()


def test_dashboard_playback_speed_and_autonext_static_assets(tmp_path: Path) -> None:
    app, _cfg, db, _master_key, _plaintext = _setup_test_app(tmp_path)
    try:
        with TestClient(app, base_url="https://testserver") as client:
            html_resp = client.get("/")
            assert html_resp.status_code == 200
            html = html_resp.text
            assert 'id="filter-since"' in html
            assert 'id="filter-until"' in html
            assert 'id="segments-pagination"' in html
            assert 'id="motion-jumps"' in html
            assert 'id="player-autonext" type="checkbox" checked' in html
            assert 'class="speed-btn active" data-speed="1"' in html
            assert 'data-speed="2"' in html
            assert 'data-speed="4"' in html

            css_resp = client.get("/static/style.css")
            assert css_resp.status_code == 200
            assert ".speed-controls" in css_resp.text
            assert ".speed-btn.active" in css_resp.text
            assert ".playing-row" in css_resp.text

            js_resp = client.get("/static/app.js")
            assert js_resp.status_code == 200
            for js_marker in (
                "currentPlaybackRate",
                "loadedSegments",
                "player-autonext",
                "loadedmetadata",
                "playing-row",
                "findNextChronologicalSegment",
            ):
                assert js_marker in js_resp.text
    finally:
        db.close()


def test_camera_filter_pills_and_color_palette_assets(tmp_path: Path) -> None:
    app, _cfg, db, _master_key, _plaintext = _setup_test_app(tmp_path)
    try:
        with TestClient(app, base_url="https://testserver") as client:
            html_resp = client.get("/")
            assert html_resp.status_code == 200
            html = html_resp.text
            assert (
                '<div id="camera-filter-pills" class="camera-filter-pills" '
                'role="group" aria-label="Filter by camera"></div>'
            ) in html
            assert "/static/style.css?v=10" in html
            assert "/static/app.js?v=10" in html

            css_resp = client.get("/static/style.css")
            assert css_resp.status_code == 200
            css = css_resp.text
            assert ".camera-filter-pills" in css
            assert ".cam-pill" in css
            assert ".cam-filter-pill" in css
            for idx in range(8):
                assert f".cam-color-{idx}" in css

            js_resp = client.get("/static/app.js")
            assert js_resp.status_code == 200
            js = js_resp.text
            for js_marker in (
                "cameraColorClass",
                "setCameraFilter",
                "renderCameraFilterPills",
                "syncCameraFilterPills",
                "camera-filter-pills",
                "All Cameras",
                "Filter clips by ",
                "cam-color-",
            ):
                assert js_marker in js
    finally:
        db.close()


def test_favicon_svg_and_ico_routes(tmp_path: Path) -> None:
    import xml.etree.ElementTree as ET

    app, _cfg, db, _master_key, _plaintext = _setup_test_app(tmp_path)
    try:
        with TestClient(app, base_url="https://testserver") as client:
            html_resp = client.get("/")
            assert html_resp.status_code == 200
            assert '<link rel="icon" type="image/svg+xml" href="/static/favicon.svg?v=1" />' in html_resp.text

            svg_resp = client.get("/static/favicon.svg")
            assert svg_resp.status_code == 200
            assert "image/svg+xml" in svg_resp.headers["content-type"]
            assert "<svg" in svg_resp.text
            root = ET.fromstring(svg_resp.text)
            assert root.tag.endswith("svg")
            assert root.attrib.get("viewBox") == "0 0 32 32"
            for color in ("#0f1419", "#182028", "#3b82f6", "#22c55e"):
                assert color in svg_resp.text

            ico_resp = client.get("/favicon.ico")
            assert ico_resp.status_code == 200
            assert "image/svg+xml" in ico_resp.headers["content-type"]
            assert ico_resp.text == svg_resp.text
    finally:
        db.close()
