"""Tests for in-browser RTSP camera onboarding, stream probing, encrypted vault persistence, and NVRService hot-start/stop."""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from pathlib import Path

from fastapi.testclient import TestClient

from nvr.config import (
    NVRConfig,
    SecurityConfig,
    StorageConfig,
    WebConfig,
    load_config,
    save_config,
)
from nvr.crypto import (
    SecretsVault,
    derive_integrity_key,
    generate_master_key,
    hash_password,
)
from nvr.db import Database
from nvr.logging_utils import get_scrub_filter
from nvr.retention import RetentionManager
from nvr.service import NVRService
from nvr.verify import verify_integrity
from nvr.web.app import create_app
from tests.rtsp_test_server import RTSPTestServer


def _wait_until(predicate, timeout: float = 12.0, interval: float = 0.1) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return False


def _login_client(client: TestClient, username: str = "admin", password: str = "AdminUiPass!91") -> str:
    resp = client.post(
        "/api/auth/login",
        json={"username": username, "password": password},
    )
    assert resp.status_code == 200
    return str(resp.json()["csrf_token"])


def test_camera_probe_endpoint_digest_auth_csrf_and_scrubbing(tmp_path: Path, caplog) -> None:
    rtsp_user = "probe_acct"
    rtsp_secret = "ProbeDigestSecret!842"
    wrong_secret = "WrongProbeSecret!519"

    master_key = generate_master_key()
    cfg = NVRConfig(
        storage=StorageConfig(data_dir=tmp_path, chunk_size=4096),
        security=SecurityConfig(),
        web=WebConfig(tls_enabled=True),
    )
    cfg_path = tmp_path / "config.toml"
    save_config(cfg, cfg_path)

    db = Database(cfg.resolved_db_path, derive_integrity_key(master_key))
    db.upsert_admin_user("admin", hash_password("AdminUiPass!91"))
    vault = SecretsVault(cfg.resolved_secrets_file, master_key)
    retention = RetentionManager(cfg, db)
    app = create_app(
        config=cfg,
        db=db,
        master_key=master_key,
        retention_manager=retention,
        disk_paused_event=threading.Event(),
        vault=vault,
        config_path=cfg_path,
    )

    caplog.set_level(logging.DEBUG)
    caplog.handler.addFilter(get_scrub_filter())

    try:
        with RTSPTestServer(
            username=rtsp_user,
            password=rtsp_secret,
            auth_mode="digest",
            fps=15,
        ) as srv, TestClient(app, base_url="https://testserver") as client:
            # Unauthenticated probe is rejected
            assert (
                client.post("/api/cameras/test", json={"rtsp_url": srv.url}).status_code
                == 401
            )

            csrf = _login_client(client)

            # Missing CSRF token is rejected
            assert (
                client.post("/api/cameras/test", json={"rtsp_url": srv.url}).status_code
                == 403
            )

            # Embedded user:pass@ in rtsp_url is rejected without leaking the secret
            embedded_secret = "EmbeddedLeakCheck!331"
            bad_url = srv.url.replace("rtsp://", f"rtsp://baduser:{embedded_secret}@")
            r_embed = client.post(
                "/api/cameras/test",
                json={"rtsp_url": bad_url},
                headers={"X-NVR-CSRF": csrf},
            )
            assert r_embed.status_code in (400, 422)
            assert embedded_secret not in r_embed.text

            # Wrong Digest password fails cleanly without leaking wrong_secret
            r_wrong = client.post(
                "/api/cameras/test",
                json={
                    "rtsp_url": srv.url,
                    "username": rtsp_user,
                    "password": wrong_secret,
                    "io_timeout_sec": 3.0,
                },
                headers={"X-NVR-CSRF": csrf},
            )
            assert r_wrong.status_code in (400, 502)
            assert wrong_secret not in r_wrong.text

            # Valid Digest credentials succeed and return H.264 stream metadata
            r_ok = client.post(
                "/api/cameras/test",
                json={
                    "rtsp_url": srv.url,
                    "username": rtsp_user,
                    "password": rtsp_secret,
                    "rtsp_transport": "tcp",
                    "io_timeout_sec": 5.0,
                },
                headers={"X-NVR-CSRF": csrf},
            )
            assert r_ok.status_code == 200, r_ok.text
            payload = r_ok.json()
            assert payload["ok"] is True
            assert payload["video"]["codec"] == "h264"
            assert payload["video"]["width"] == 320
            assert payload["video"]["height"] == 240
            assert rtsp_secret not in r_ok.text

            # Probe must NOT persist anything to secrets.enc or config.toml
            assert not cfg.resolved_secrets_file.exists()
            assert load_config(cfg_path).cameras == []
            assert rtsp_secret not in caplog.text
            assert wrong_secret not in caplog.text
            assert embedded_secret not in caplog.text
    finally:
        db.close()


def test_hot_start_add_and_remove_camera_with_live_service_and_vault(tmp_path: Path, caplog) -> None:
    cam_user = "garage_stream_user"
    cam_pass = "VaultEncryptedCamPass!604"

    master_key = generate_master_key()
    cfg = NVRConfig(
        storage=StorageConfig(data_dir=tmp_path, chunk_size=4096),
        security=SecurityConfig(),
        web=WebConfig(enabled=False, tls_enabled=True),
    )
    cfg_path = tmp_path / "config.toml"
    save_config(cfg, cfg_path)

    db = Database(cfg.resolved_db_path, derive_integrity_key(master_key))
    db.upsert_admin_user("admin", hash_password("AdminUiPass!91"))
    vault = SecretsVault(cfg.resolved_secrets_file, master_key)

    service = NVRService(
        config=cfg,
        db=db,
        master_key=master_key,
        vault=vault,
        config_path=cfg_path,
    )
    app = create_app(
        config=cfg,
        db=db,
        master_key=master_key,
        retention_manager=service.retention,
        disk_paused_event=service.disk_paused_event,
        live_hub=service.live_hub,
        stop_event=service.stop_event,
        vault=vault,
        config_path=cfg_path,
        camera_manager=service,
    )

    caplog.set_level(logging.DEBUG)
    caplog.handler.addFilter(get_scrub_filter())

    svc_thread = threading.Thread(
        target=lambda: service.run(enable_web=False, enable_recorder=True),
        daemon=True,
    )
    svc_thread.start()

    try:
        assert _wait_until(lambda: service._enable_recorder is True, timeout=5.0)

        with RTSPTestServer(
            username=cam_user,
            password=cam_pass,
            auth_mode="digest",
            fps=15,
        ) as srv, TestClient(app, base_url="https://testserver") as client:
            csrf = _login_client(client)

            # CSRF required on POST /api/cameras and DELETE /api/cameras/{id}
            assert (
                client.post(
                    "/api/cameras",
                    json={"name": "Garage Camera", "rtsp_url": srv.url},
                ).status_code
                == 403
            )
            assert client.delete("/api/cameras/garage_camera").status_code == 403

            # Onboard camera via POST /api/cameras (auto-slugified id from name)
            r_add = client.post(
                "/api/cameras",
                json={
                    "name": "Garage Camera",
                    "rtsp_url": srv.url,
                    "username": cam_user,
                    "password": cam_pass,
                    "rtsp_transport": "tcp",
                    "segment_seconds": 2,
                    "audio_mode": "aac",
                    "enabled": True,
                },
                headers={"X-NVR-CSRF": csrf},
            )
            assert r_add.status_code == 201, r_add.text
            created = r_add.json()
            assert created["id"] == "garage_camera"
            assert created["name"] == "Garage Camera"
            assert created["rtsp_url"] == srv.url
            assert created["audio_mode"] == "aac"
            assert created["has_credentials"] is True
            assert cam_pass not in r_add.text
            assert cam_user not in r_add.text

            # Explicit duplicate camera ID returns 409 Conflict
            r_dup = client.post(
                "/api/cameras",
                json={
                    "id": "garage_camera",
                    "name": "Duplicate Garage",
                    "rtsp_url": srv.url,
                },
                headers={"X-NVR-CSRF": csrf},
            )
            assert r_dup.status_code == 409

            # Verify config.toml (0600) has zero plaintext credentials
            assert cfg_path.exists()
            assert os.stat(cfg_path).st_mode & 0o777 == 0o600
            raw_toml = cfg_path.read_text(encoding="utf-8")
            assert "garage_camera" in raw_toml
            assert cam_pass not in raw_toml
            assert cam_user not in raw_toml
            reloaded_cfg = load_config(cfg_path)
            assert len(reloaded_cfg.cameras) == 1
            assert reloaded_cfg.cameras[0].secret_ref == "garage_camera"

            # Verify secrets.enc (0600) stores encrypted credentials
            secrets_file = cfg.resolved_secrets_file
            assert secrets_file.exists()
            assert os.stat(secrets_file).st_mode & 0o777 == 0o600
            raw_vault_bytes = secrets_file.read_bytes()
            assert cam_pass.encode("utf-8") not in raw_vault_bytes
            assert vault.get("garage_camera") == (cam_user, cam_pass)

            # Wait for hot-started recorder to seal at least 1 encrypted segment
            assert _wait_until(
                lambda: len(db.list_segments(camera_id="garage_camera")) >= 1,
                timeout=14.0,
            ), "Hot-started camera did not record segments in time"

            # Verify GET /api/status lists the camera with rtsp_url & audio_mode and no secrets
            status_resp = client.get("/api/status")
            assert status_resp.status_code == 200
            status_text = json.dumps(status_resp.json())
            assert cam_pass not in status_text
            assert cam_user not in status_text
            cams_status = status_resp.json()["cameras"]
            assert len(cams_status) == 1
            assert cams_status[0]["id"] == "garage_camera"
            assert cams_status[0]["rtsp_url"] == srv.url
            assert cams_status[0]["audio_mode"] == "aac"
            assert cams_status[0]["segment_count"] >= 1

            # Verify dynamic camera check lets newly added camera serve /snapshot.jpg immediately
            snap_resp = client.get("/api/cameras/garage_camera/snapshot.jpg")
            assert snap_resp.status_code == 200
            assert snap_resp.headers["content-type"] == "image/jpeg"
            assert snap_resp.content.startswith(b"\xff\xd8\xff")

            recorded_before = db.list_segments(camera_id="garage_camera")
            assert len(recorded_before) >= 1

            # Hot-stop and remove camera via DELETE /api/cameras/garage_camera
            r_del = client.delete(
                "/api/cameras/garage_camera",
                headers={"X-NVR-CSRF": csrf},
            )
            assert r_del.status_code == 200
            assert r_del.json() == {"removed": True, "camera_id": "garage_camera"}

            # Deleting unknown camera returns 404
            assert (
                client.delete(
                    "/api/cameras/garage_camera",
                    headers={"X-NVR-CSRF": csrf},
                ).status_code
                == 404
            )

            # Camera removed from status, config.toml, live snapshot, and SecretsVault
            assert client.get("/api/status").json()["cameras"] == []
            assert load_config(cfg_path).cameras == []
            assert vault.get("garage_camera") is None
            assert client.get("/api/cameras/garage_camera/snapshot.jpg").status_code == 404

            # Previously recorded segments remain intact on disk and pass deep integrity verification
            recorded_after = db.list_segments(camera_id="garage_camera")
            assert len(recorded_after) >= len(recorded_before)
            for seg in recorded_after:
                seg_file = cfg.resolved_recordings_dir / seg.rel_path
                assert seg_file.exists()
            report = verify_integrity(cfg, db, master_key, deep=True)
            assert report.ok is True, report.errors
            assert cam_pass not in caplog.text
    finally:
        service.shutdown()
        svc_thread.join(timeout=10.0)
        db.close()


def test_standalone_fallback_and_onboarding_ui_assets(tmp_path: Path) -> None:
    master_key = generate_master_key()
    cfg = NVRConfig(
        storage=StorageConfig(data_dir=tmp_path, chunk_size=4096),
        web=WebConfig(tls_enabled=True),
    )
    cfg_path = tmp_path / "config.toml"
    save_config(cfg, cfg_path)

    db = Database(cfg.resolved_db_path, derive_integrity_key(master_key))
    db.upsert_admin_user("admin", hash_password("AdminUiPass!91"))
    retention = RetentionManager(cfg, db)

    # Standalone app without camera_manager or explicit vault instance
    app = create_app(
        config=cfg,
        db=db,
        master_key=master_key,
        retention_manager=retention,
        disk_paused_event=threading.Event(),
        config_path=cfg_path,
    )

    try:
        with TestClient(app, base_url="https://testserver") as client:
            html = client.get("/").text
            for marker in (
                'id="btn-show-add-camera"',
                'id="add-camera-card"',
                'id="cam-preset"',
                'value="tapo_main"',
                'value="tapo_sub"',
                'value="custom"',
                'id="cam-name"',
                'id="cam-host"',
                'id="cam-rtsp-url"',
                'id="cam-username"',
                'id="cam-password"',
                'id="add-camera-status"',
                'id="btn-test-camera"',
                'id="btn-save-camera"',
                "/static/style.css?v=11",
                "/static/app.js?v=11",
            ):
                assert marker in html

            css = client.get("/static/style.css").text
            assert ".add-camera-card" in css
            assert ".cam-remove-btn" in css

            js = client.get("/static/app.js").text
            for js_marker in (
                "/api/cameras/test",
                "/api/cameras",
                "cam-remove-btn",
                "Existing recorded clips remain intact on disk",
                "stream1",
                "stream2",
            ):
                assert js_marker in js

            csrf = _login_client(client)

            # Auto-slugify deduplication in standalone fallback mode
            for expected_id in ("patio_cam", "patio_cam_2"):
                r = client.post(
                    "/api/cameras",
                    json={
                        "name": "Patio Cam!",
                        "rtsp_url": "rtsp://192.168.1.50:554/stream1",
                        "username": "patio_user",
                        "password": "FallbackVaultPass!208",
                        "enabled": False,
                    },
                    headers={"X-NVR-CSRF": csrf},
                )
                assert r.status_code == 201
                assert r.json()["id"] == expected_id

            vault = SecretsVault(cfg.resolved_secrets_file, master_key)
            assert vault.get("patio_cam") == ("patio_user", "FallbackVaultPass!208")
            assert vault.get("patio_cam_2") == ("patio_user", "FallbackVaultPass!208")
            assert [c.id for c in load_config(cfg_path).cameras] == ["patio_cam", "patio_cam_2"]

            assert (
                client.delete("/api/cameras/patio_cam", headers={"X-NVR-CSRF": csrf}).status_code
                == 200
            )
            assert [c.id for c in load_config(cfg_path).cameras] == ["patio_cam_2"]
            assert vault.get("patio_cam") is None
            assert vault.get("patio_cam_2") == ("patio_user", "FallbackVaultPass!208")
    finally:
        db.close()
