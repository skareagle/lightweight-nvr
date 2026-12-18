"""Tests for motion_timestamps DB migration, round-trip persistence, recorder debounce/cap, and API/UI chips."""

from __future__ import annotations

import datetime as dt
import re
import sqlite3
import threading
import time
from pathlib import Path

from fastapi.testclient import TestClient

from nvr.config import CameraConfig, NVRConfig, StorageConfig, WebConfig, ensure_secure_dir
from nvr.crypto import SegmentCryptoWriter, derive_integrity_key, generate_master_key, hash_password
from nvr.db import Database
from nvr.recorder import CameraRecorder
from nvr.retention import RetentionManager
from nvr.verify import verify_integrity
from nvr.web.app import create_app
from tests.rtsp_test_server import RTSPTestServer


def test_legacy_db_migration_adds_motion_timestamps(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy_nvr.db"
    # Simulate a pre-motion_timestamps database (with has_motion/motion_events/motion_score already present)
    raw_conn = sqlite3.connect(str(db_path))
    raw_conn.execute(
        """
        CREATE TABLE segments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            segment_id TEXT UNIQUE NOT NULL,
            camera_id TEXT NOT NULL,
            seq INTEGER NOT NULL,
            rel_path TEXT NOT NULL,
            started_at TEXT NOT NULL,
            ended_at TEXT NOT NULL,
            duration_sec REAL NOT NULL,
            ciphertext_size INTEGER NOT NULL,
            plaintext_size INTEGER NOT NULL,
            ciphertext_sha256 TEXT NOT NULL,
            plaintext_sha256 TEXT NOT NULL,
            encrypted INTEGER NOT NULL,
            video_codec TEXT,
            audio_codec TEXT,
            pinned INTEGER NOT NULL DEFAULT 0,
            pin_note TEXT,
            has_motion INTEGER NOT NULL DEFAULT 0,
            motion_events INTEGER NOT NULL DEFAULT 0,
            motion_score REAL NOT NULL DEFAULT 0.0,
            status TEXT NOT NULL DEFAULT 'active',
            pruned_at TEXT,
            prev_chain_hash TEXT NOT NULL,
            chain_hash TEXT NOT NULL,
            UNIQUE(camera_id, seq)
        )
        """
    )
    raw_conn.commit()
    raw_conn.close()

    master_key = generate_master_key()
    cfg = NVRConfig(storage=StorageConfig(data_dir=tmp_path, chunk_size=4096))
    db = Database(db_path, derive_integrity_key(master_key))
    try:
        cols = {
            str(r[1])
            for r in sqlite3.connect(str(db_path)).execute("PRAGMA table_info(segments)").fetchall()
        }
        assert "motion_timestamps" in cols

        rec_dir = ensure_secure_dir(cfg.resolved_recordings_dir)
        rel_path = "cam_alpha/2026/12/17/seg_legacy_post.nvr.enc"
        writer = SegmentCryptoWriter(rec_dir / rel_path, master_key, "cam_alpha", "seg_legacy_post", chunk_size=4096)
        writer.write(b"legacy-migrated-payload")
        res = writer.finalize()

        now = dt.datetime.now(dt.timezone.utc).isoformat()
        added = db.add_segment(
            segment_id="seg_legacy_post",
            camera_id="cam_alpha",
            rel_path=rel_path,
            started_at=now,
            ended_at=now,
            duration_sec=120.0,
            ciphertext_size=res.ciphertext_size,
            plaintext_size=res.plaintext_size,
            ciphertext_sha256=res.ciphertext_sha256,
            plaintext_sha256=res.plaintext_sha256,
            encrypted=True,
            has_motion=True,
            motion_events=2,
            motion_score=0.18,
            motion_timestamps=[14.2, 88.5],
        )
        assert added.motion_timestamps == [14.2, 88.5]

        # Also confirm null/empty raw column parses safely to [] without breaking verify_integrity
        check_conn = sqlite3.connect(str(db_path))
        check_conn.execute("UPDATE segments SET motion_timestamps = '' WHERE segment_id = 'seg_legacy_post'")
        check_conn.commit()
        check_conn.close()

        reloaded = db.get_segment("seg_legacy_post")
        assert reloaded is not None
        assert reloaded.motion_timestamps == []
        assert verify_integrity(cfg, db, master_key, deep=True).ok is True
    finally:
        db.close()


def test_add_segment_and_update_segment_motion_round_trip(tmp_path: Path) -> None:
    master_key = generate_master_key()
    cfg = NVRConfig(storage=StorageConfig(data_dir=tmp_path, chunk_size=4096))
    db = Database(cfg.resolved_db_path, derive_integrity_key(master_key))
    try:
        rec_dir = ensure_secure_dir(cfg.resolved_recordings_dir)

        def _write_enc(seg_id: str):
            rel = f"cam_alpha/2026/12/17/{seg_id}.nvr.enc"
            w = SegmentCryptoWriter(rec_dir / rel, master_key, "cam_alpha", seg_id, chunk_size=4096)
            w.write(f"frame-bytes-{seg_id}".encode("utf-8"))
            return rel, w.finalize()

        rel_1, res_1 = _write_enc("seg_m1")
        s1 = db.add_segment(
            segment_id="seg_m1",
            camera_id="cam_alpha",
            rel_path=rel_1,
            started_at="2026-12-17T10:00:00+00:00",
            ended_at="2026-12-17T10:05:00+00:00",
            duration_sec=300.0,
            ciphertext_size=res_1.ciphertext_size,
            plaintext_size=res_1.plaintext_size,
            ciphertext_sha256=res_1.ciphertext_sha256,
            plaintext_sha256=res_1.plaintext_sha256,
            encrypted=True,
            has_motion=True,
            motion_events=3,
            motion_score=0.22,
            motion_timestamps=[4.1, 42.0, 135.7],
        )
        assert s1.motion_timestamps == [4.1, 42.0, 135.7]
        orig_chain_hash_1 = s1.chain_hash

        rel_2, res_2 = _write_enc("seg_m2")
        s2 = db.add_segment(
            segment_id="seg_m2",
            camera_id="cam_alpha",
            rel_path=rel_2,
            started_at="2026-12-17T10:05:00+00:00",
            ended_at="2026-12-17T10:10:00+00:00",
            duration_sec=300.0,
            ciphertext_size=res_2.ciphertext_size,
            plaintext_size=res_2.plaintext_size,
            ciphertext_sha256=res_2.ciphertext_sha256,
            plaintext_sha256=res_2.plaintext_sha256,
            encrypted=True,
        )
        assert s2.motion_timestamps == []
        orig_chain_hash_2 = s2.chain_hash

        # Verify compact JSON storage in SQLite
        raw_conn = sqlite3.connect(str(cfg.resolved_db_path))
        raw_rows = dict(
            raw_conn.execute(
                "SELECT segment_id, motion_timestamps FROM segments ORDER BY seq ASC"
            ).fetchall()
        )
        raw_conn.close()
        assert raw_rows["seg_m1"] == "[4.1,42.0,135.7]"
        assert raw_rows["seg_m2"] == "[]"

        # Update motion metadata on seg_m2 and verify round-trip + unchanged hash chain
        updated = db.update_segment_motion(
            "seg_m2",
            has_motion=True,
            motion_events=2,
            motion_score=0.19,
            motion_timestamps=[14.2, 88.5],
        )
        assert updated is True
        fetched_2 = db.get_segment("seg_m2")
        assert fetched_2 is not None
        assert fetched_2.has_motion is True
        assert fetched_2.motion_events == 2
        assert fetched_2.motion_score == 0.19
        assert fetched_2.motion_timestamps == [14.2, 88.5]
        assert fetched_2.chain_hash == orig_chain_hash_2

        # Clearing motion timestamps via motion_timestamps=None resets to []
        assert (
            db.update_segment_motion(
                "seg_m1",
                has_motion=False,
                motion_events=0,
                motion_score=0.0,
                motion_timestamps=None,
            )
            is True
        )
        fetched_1 = db.get_segment("seg_m1")
        assert fetched_1 is not None
        assert fetched_1.motion_timestamps == []
        assert fetched_1.chain_hash == orig_chain_hash_1

        report = verify_integrity(cfg, db, master_key, deep=True)
        assert report.ok is True, report.errors
    finally:
        db.close()


def test_api_segments_motion_timestamps_and_ui_chips(tmp_path: Path) -> None:
    master_key = generate_master_key()
    cfg = NVRConfig(
        storage=StorageConfig(data_dir=tmp_path, chunk_size=4096),
        web=WebConfig(tls_enabled=True),
        cameras=[
            CameraConfig(id="cam_alpha", name="Courtyard", rtsp_url="rtsp://127.0.0.1:554/alpha"),
        ],
    )
    db = Database(cfg.resolved_db_path, derive_integrity_key(master_key))
    try:
        db.upsert_admin_user("operator", hash_password("LocalTestPass!88"))
        rec_dir = ensure_secure_dir(cfg.resolved_recordings_dir)

        for seg_id, started_at, ended_at, ts_list in [
            ("seg_quiet", "2026-12-17T11:00:00+00:00", "2026-12-17T11:05:00+00:00", []),
            ("seg_jumps", "2026-12-17T11:05:00+00:00", "2026-12-17T11:10:00+00:00", [14.2, 88.5]),
        ]:
            rel = f"cam_alpha/2026/12/17/{seg_id}.nvr.enc"
            w = SegmentCryptoWriter(rec_dir / rel, master_key, "cam_alpha", seg_id, chunk_size=4096)
            w.write(b"video-segment-payload")
            res = w.finalize()
            db.add_segment(
                segment_id=seg_id,
                camera_id="cam_alpha",
                rel_path=rel,
                started_at=started_at,
                ended_at=ended_at,
                duration_sec=300.0,
                ciphertext_size=res.ciphertext_size,
                plaintext_size=res.plaintext_size,
                ciphertext_sha256=res.ciphertext_sha256,
                plaintext_sha256=res.plaintext_sha256,
                encrypted=True,
                has_motion=bool(ts_list),
                motion_events=len(ts_list),
                motion_score=0.15 if ts_list else 0.0,
                motion_timestamps=ts_list,
            )

        app = create_app(
            config=cfg,
            db=db,
            master_key=master_key,
            retention_manager=RetentionManager(cfg, db),
            disk_paused_event=threading.Event(),
        )
        with TestClient(app, base_url="https://testserver") as client:
            html = client.get("/").text
            assert 'id="motion-jumps"' in html
            css_v = re.search(r"/static/style\.css\?v=(\d+)", html)
            js_v = re.search(r"/static/app\.js\?v=(\d+)", html)
            assert css_v is not None and int(css_v.group(1)) >= 8
            assert js_v is not None and int(js_v.group(1)) >= 8

            css = client.get("/static/style.css").text
            assert ".motion-jumps" in css
            assert ".motion-chip" in css

            js = client.get("/static/app.js").text
            assert "Jump to motion:" in js
            assert "motion-chip" in js
            assert "motion_timestamps" in js

            r_login = client.post(
                "/api/auth/login",
                json={"username": "operator", "password": "LocalTestPass!88"},
            )
            assert r_login.status_code == 200
            csrf = r_login.json()["csrf_token"]

            resp = client.get("/api/segments").json()
            segs_by_id = {s["segment_id"]: s for s in resp["segments"]}
            assert segs_by_id["seg_jumps"]["motion_timestamps"] == [14.2, 88.5]
            assert segs_by_id["seg_quiet"]["motion_timestamps"] == []

            detail = client.get("/api/segments/seg_jumps").json()
            assert detail["motion_timestamps"] == [14.2, 88.5]

            ver = client.post(
                "/api/integrity/verify",
                json={"deep": True},
                headers={"X-NVR-CSRF": csrf},
            )
            assert ver.status_code == 200
            assert ver.json()["ok"] is True

        assert verify_integrity(cfg, db, master_key, deep=True).ok is True
    finally:
        db.close()


def test_recorder_populates_debounced_motion_timestamps(tmp_path: Path) -> None:
    master_key = generate_master_key()
    cfg = NVRConfig(storage=StorageConfig(data_dir=tmp_path, chunk_size=4096))
    db = Database(cfg.resolved_db_path, derive_integrity_key(master_key))
    try:
        with RTSPTestServer(fps=15) as srv:
            cam = CameraConfig(
                id="cam_rec",
                name="Recorder Motion Cam",
                rtsp_url=srv.url,
                segment_seconds=3,
                io_timeout_sec=5.0,
                motion_detection=True,
                motion_min_area=0.01,
                motion_pixel_delta=15,
            )
            cfg.cameras = [cam]
            stop_event = threading.Event()
            disk_paused = threading.Event()
            rec = CameraRecorder(
                config=cfg,
                camera=cam,
                db=db,
                master_key=master_key,
                vault=None,
                disk_paused_event=disk_paused,
                stop_event=stop_event,
            )
            rec.start()
            try:
                deadline = time.monotonic() + 12.0
                while time.monotonic() < deadline:
                    if len(db.list_segments(camera_id="cam_rec")) >= 1:
                        break
                    time.sleep(0.1)
            finally:
                stop_event.set()
                rec.join(timeout=8.0)

        segs = db.list_segments(camera_id="cam_rec", order="asc")
        assert len(segs) >= 1
        for seg in segs:
            assert isinstance(seg.motion_timestamps, list)
            assert len(seg.motion_timestamps) <= 50
            for idx, ts in enumerate(seg.motion_timestamps):
                assert isinstance(ts, float)
                assert ts >= 0.0
                if idx > 0:
                    assert ts - seg.motion_timestamps[idx - 1] >= 2.0
            if seg.has_motion:
                assert len(seg.motion_timestamps) >= 1

        assert verify_integrity(cfg, db, master_key, deep=True).ok is True
    finally:
        db.close()
