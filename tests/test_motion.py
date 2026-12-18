"""Tests for keyframe motion detection, legacy DB schema migration, and motion clip filtering."""

from __future__ import annotations

import datetime as dt
import io
import sqlite3
import threading
from pathlib import Path

import av
from fastapi.testclient import TestClient

from nvr.config import CameraConfig, NVRConfig, StorageConfig, WebConfig, ensure_secure_dir
from nvr.crypto import SegmentCryptoWriter, derive_integrity_key, generate_master_key, hash_password
from nvr.db import Database
from nvr.motion import KeyframeMotionDetector
from nvr.retention import RetentionManager
from nvr.verify import verify_integrity
from nvr.web.app import create_app


def _build_h264_mp4(*, with_motion: bool) -> bytes:
    buf = io.BytesIO()
    oc = av.open(buf, mode="w", format="mp4")
    vs = oc.add_stream("libx264", rate=10)
    vs.width = 320
    vs.height = 180
    vs.pix_fmt = "yuv420p"
    vs.options = {"preset": "ultrafast", "g": "10", "keyint_min": "10", "bf": "0"}

    for idx in range(30):
        frame = av.VideoFrame(320, 180, "yuv420p")
        y_plane = bytearray([45] * (320 * 180))
        if with_motion and 10 <= idx < 20:
            for row in range(40, 140):
                start = row * 320 + 90
                y_plane[start : start + 120] = b"\xd0" * 120
        frame.planes[0].update(y_plane)
        for pkt in vs.encode(frame):
            oc.mux(pkt)
    for pkt in vs.encode(None):
        oc.mux(pkt)
    oc.close()
    return buf.getvalue()


def test_keyframe_motion_detector_static_vs_moving() -> None:
    for expected, raw_mp4 in [(False, _build_h264_mp4(with_motion=False)), (True, _build_h264_mp4(with_motion=True))]:
        ic = av.open(io.BytesIO(raw_mp4), mode="r", format="mp4")
        iv = ic.streams.video[0]
        det = KeyframeMotionDetector(iv, min_area_ratio=0.02, pixel_delta=22, min_interval_sec=0.0)
        triggers = []
        scores = []
        for pkt in ic.demux(iv):
            if pkt.dts is None or not pkt.is_keyframe:
                continue
            trig, score = det.inspect_keyframe(bytes(pkt))
            triggers.append(trig)
            scores.append(score)
        ic.close()

        assert any(triggers) is expected
        if expected:
            assert max(scores) >= 0.10
        else:
            assert max(scores) < 0.01


def test_legacy_db_migration_and_web_motion_filter(tmp_path: Path) -> None:
    db_path = tmp_path / "nvr.db"
    # Create legacy pre-motion segments table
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
    cfg = NVRConfig(
        storage=StorageConfig(data_dir=tmp_path, chunk_size=4096),
        web=WebConfig(tls_enabled=True),
        cameras=[CameraConfig(id="cam1", name="Hallway", rtsp_url="rtsp://127.0.0.1:554/1")],
    )
    db = Database(db_path, derive_integrity_key(master_key))
    try:
        db.upsert_admin_user("admin", hash_password("Pass123!"))
        rec_dir = ensure_secure_dir(cfg.resolved_recordings_dir)
        now = dt.datetime.now(dt.timezone.utc).isoformat()

        for seg_id, motion, events, score in [
            ("seg_quiet", False, 0, 0.001),
            ("seg_active", True, 3, 0.145),
        ]:
            rel = f"cam1/2026/12/17/{seg_id}.nvr.enc"
            w = SegmentCryptoWriter(rec_dir / rel, master_key, "cam1", seg_id, chunk_size=4096)
            w.write(b"video-payload")
            res = w.finalize()
            db.add_segment(
                segment_id=seg_id,
                camera_id="cam1",
                rel_path=rel,
                started_at=now,
                ended_at=now,
                duration_sec=5.0,
                ciphertext_size=res.ciphertext_size,
                plaintext_size=res.plaintext_size,
                ciphertext_sha256=res.ciphertext_sha256,
                plaintext_sha256=res.plaintext_sha256,
                encrypted=True,
                has_motion=motion,
                motion_events=events,
                motion_score=score,
            )

        assert verify_integrity(cfg, db, master_key, deep=True).ok is True

        app = create_app(
            config=cfg,
            db=db,
            master_key=master_key,
            retention_manager=RetentionManager(cfg, db),
            disk_paused_event=threading.Event(),
        )
        with TestClient(app, base_url="https://testserver") as client:
            r_login = client.post("/api/auth/login", json={"username": "admin", "password": "Pass123!"})
            assert r_login.status_code == 200

            all_segs = client.get("/api/segments").json()["segments"]
            assert len(all_segs) == 2

            motion_only = client.get("/api/segments?motion=true").json()["segments"]
            assert [s["segment_id"] for s in motion_only] == ["seg_active"]
            assert motion_only[0]["has_motion"] is True
            assert motion_only[0]["motion_events"] == 3

            quiet_only = client.get("/api/segments?motion=false").json()["segments"]
            assert [s["segment_id"] for s in quiet_only] == ["seg_quiet"]

            st = client.get("/api/status").json()
            assert st["storage"]["motion_count"] == 1
            assert st["cameras"][0]["motion_count"] == 1
    finally:
        db.close()
