"""Tests for since/until date range filtering, count_segments, pagination, and local-time UI markers."""

from __future__ import annotations

import re
import threading
from pathlib import Path

from fastapi.testclient import TestClient

from nvr.config import CameraConfig, NVRConfig, StorageConfig, WebConfig, ensure_secure_dir
from nvr.crypto import SegmentCryptoWriter, derive_integrity_key, generate_master_key, hash_password
from nvr.db import Database
from nvr.retention import RetentionManager
from nvr.verify import verify_integrity
from nvr.web.app import create_app


def _seed_segments(cfg: NVRConfig, db: Database, master_key: bytes) -> None:
    rec_dir = ensure_secure_dir(cfg.resolved_recordings_dir)
    specs = [
        ("seg_1", "cam_front", "2026-12-10T08:00:00+00:00", "2026-12-10T08:05:00+00:00", False, False),
        ("seg_2", "cam_front", "2026-12-10T09:00:00+00:00", "2026-12-10T09:05:00+00:00", True, False),
        ("seg_3", "cam_back", "2026-12-10T10:00:00+00:00", "2026-12-10T10:05:00+00:00", True, True),
        ("seg_4", "cam_front", "2026-12-10T11:00:00+00:00", "2026-12-10T11:05:00+00:00", False, True),
        ("seg_5", "cam_back", "2026-12-10T12:00:00+00:00", "2026-12-10T12:05:00+00:00", True, False),
    ]
    for seg_id, cam_id, started_at, ended_at, has_motion, pinned in specs:
        rel_path = f"{cam_id}/2026/12/10/{seg_id}.nvr.enc"
        writer = SegmentCryptoWriter(
            rec_dir / rel_path, master_key, cam_id, seg_id, chunk_size=4096
        )
        writer.write(f"payload-{seg_id}".encode("utf-8"))
        res = writer.finalize()
        db.add_segment(
            segment_id=seg_id,
            camera_id=cam_id,
            rel_path=rel_path,
            started_at=started_at,
            ended_at=ended_at,
            duration_sec=300.0,
            ciphertext_size=res.ciphertext_size,
            plaintext_size=res.plaintext_size,
            ciphertext_sha256=res.ciphertext_sha256,
            plaintext_sha256=res.plaintext_sha256,
            encrypted=True,
            video_codec="h264",
            has_motion=has_motion,
            motion_events=2 if has_motion else 0,
            motion_score=0.12 if has_motion else 0.0,
        )
        if pinned:
            db.set_pin(seg_id, True, note="keep")


def test_db_since_until_and_count_segments(tmp_path: Path) -> None:
    master_key = generate_master_key()
    cfg = NVRConfig(storage=StorageConfig(data_dir=tmp_path, chunk_size=4096))
    db = Database(cfg.resolved_db_path, derive_integrity_key(master_key))
    try:
        _seed_segments(cfg, db, master_key)
        assert db.count_segments() == 5

        # Inclusive since & until bounds
        window_rows = db.list_segments(
            since="2026-12-10T09:00:00+00:00",
            until="2026-12-10T11:00:00+00:00",
            order="asc",
        )
        assert [r.segment_id for r in window_rows] == ["seg_2", "seg_3", "seg_4"]
        assert (
            db.count_segments(
                since="2026-12-10T09:00:00+00:00",
                until="2026-12-10T11:00:00+00:00",
            )
            == 3
        )

        # Combined filters (camera_id + has_motion + since + until)
        cam_motion = db.list_segments(
            camera_id="cam_front",
            has_motion=True,
            since="2026-12-10T08:30:00+00:00",
            until="2026-12-10T12:00:00+00:00",
        )
        assert [r.segment_id for r in cam_motion] == ["seg_2"]
        assert (
            db.count_segments(
                camera_id="cam_front",
                has_motion=True,
                since="2026-12-10T08:30:00+00:00",
                until="2026-12-10T12:00:00+00:00",
            )
            == 1
        )

        # Pinned + older_than + status filters in count_segments
        assert db.count_segments(pinned=True) == 2
        assert db.count_segments(older_than="2026-12-10T09:30:00+00:00") == 2

        # Prune seg_1 and verify status / statuses filtering
        (cfg.resolved_recordings_dir / "cam_front/2026/12/10/seg_1.nvr.enc").unlink()
        assert db.mark_pruned("seg_1") is True
        assert db.count_segments(statuses=("active", "incomplete")) == 4
        assert db.count_segments(status="pruned") == 1
        assert db.count_segments() == 5

        assert verify_integrity(cfg, db, master_key, deep=True).ok is True
    finally:
        db.close()


def test_api_segments_pagination_date_filters_and_ui_markup(tmp_path: Path) -> None:
    master_key = generate_master_key()
    cfg = NVRConfig(
        storage=StorageConfig(data_dir=tmp_path, chunk_size=4096),
        web=WebConfig(tls_enabled=True),
        cameras=[
            CameraConfig(id="cam_front", name="Front Yard", rtsp_url="rtsp://127.0.0.1:554/front"),
            CameraConfig(id="cam_back", name="Back Patio", rtsp_url="rtsp://127.0.0.1:554/back"),
        ],
    )
    db = Database(cfg.resolved_db_path, derive_integrity_key(master_key))
    try:
        db.upsert_admin_user("operator", hash_password("LocalTestPass!42"))
        _seed_segments(cfg, db, master_key)

        app = create_app(
            config=cfg,
            db=db,
            master_key=master_key,
            retention_manager=RetentionManager(cfg, db),
            disk_paused_event=threading.Event(),
        )

        with TestClient(app, base_url="https://testserver") as client:
            # Verify dashboard HTML & static assets include local-time, date pickers, pagination, and ?v=7
            html = client.get("/").text
            assert "<th>Started</th>" in html
            assert "Started (UTC)" not in html
            assert 'id="filter-since"' in html
            assert 'id="filter-until"' in html
            assert 'id="btn-clear-dates"' in html
            assert 'id="btn-prev-page"' in html
            assert 'id="btn-next-page"' in html
            css_v = re.search(r"/static/style\.css\?v=(\d+)", html)
            js_v = re.search(r"/static/app\.js\?v=(\d+)", html)
            assert css_v is not None and int(css_v.group(1)) >= 7
            assert js_v is not None and int(js_v.group(1)) >= 7

            js = client.get("/static/app.js").text
            assert "function fmtLocalTime(" in js
            assert "toLocaleString" in js

            r_login = client.post(
                "/api/auth/login",
                json={"username": "operator", "password": "LocalTestPass!42"},
            )
            assert r_login.status_code == 200

            # Page 1: limit=2, offset=0 (newest-first)
            p1 = client.get("/api/segments?limit=2&offset=0").json()
            assert p1["total"] == 5
            assert p1["count"] == 2
            assert p1["limit"] == 2
            assert p1["offset"] == 0
            assert [s["segment_id"] for s in p1["segments"]] == ["seg_5", "seg_4"]

            # Page 2: limit=2, offset=2
            p2 = client.get("/api/segments?limit=2&offset=2").json()
            assert p2["total"] == 5
            assert p2["count"] == 2
            assert p2["limit"] == 2
            assert p2["offset"] == 2
            assert [s["segment_id"] for s in p2["segments"]] == ["seg_3", "seg_2"]

            # Page 3: limit=2, offset=4
            p3 = client.get("/api/segments?limit=2&offset=4").json()
            assert p3["total"] == 5
            assert p3["count"] == 1
            assert p3["limit"] == 2
            assert p3["offset"] == 4
            assert [s["segment_id"] for s in p3["segments"]] == ["seg_1"]

            # Date-range filtered pagination
            filtered = client.get(
                "/api/segments",
                params={
                    "since": "2026-12-10T09:00:00+00:00",
                    "until": "2026-12-10T11:00:00+00:00",
                    "limit": 2,
                    "offset": 0,
                },
            ).json()
            assert filtered["total"] == 3
            assert filtered["count"] == 2
            assert filtered["limit"] == 2
            assert filtered["offset"] == 0
            assert [s["segment_id"] for s in filtered["segments"]] == ["seg_4", "seg_3"]

            filtered_p2 = client.get(
                "/api/segments",
                params={
                    "since": "2026-12-10T09:00:00+00:00",
                    "until": "2026-12-10T11:00:00+00:00",
                    "limit": 2,
                    "offset": 2,
                },
            ).json()
            assert filtered_p2["total"] == 3
            assert filtered_p2["count"] == 1
            assert [s["segment_id"] for s in filtered_p2["segments"]] == ["seg_2"]

            # Blank since/until query params are ignored cleanly
            blank = client.get("/api/segments?since=&until=").json()
            assert blank["total"] == 5
            assert blank["count"] == 5
    finally:
        db.close()
