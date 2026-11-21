"""Tests for rolling retention policies, disk pause, and pinned clip protection."""

from __future__ import annotations

import datetime as dt
import shutil
import threading
from collections import namedtuple
from pathlib import Path

from nvr.config import CameraConfig, NVRConfig, StorageConfig, ensure_secure_dir
from nvr.crypto import derive_integrity_key, generate_master_key
from nvr.db import Database
from nvr.retention import BYTES_PER_GIB, RetentionManager


def _make_dummy_segment(
    cfg: NVRConfig,
    db: Database,
    camera_id: str,
    segment_id: str,
    size_bytes: int,
    age_days: float,
    pinned: bool = False,
) -> Path:
    rec_dir = ensure_secure_dir(cfg.resolved_recordings_dir)
    rel_path = f"{camera_id}/2026/11/01/{segment_id}.nvr.enc"
    full_path = rec_dir / rel_path
    full_path.parent.mkdir(parents=True, exist_ok=True)
    full_path.write_bytes(b"X" * size_bytes)

    ended_dt = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=age_days)
    started_dt = ended_dt - dt.timedelta(minutes=5)
    db.add_segment(
        segment_id=segment_id,
        camera_id=camera_id,
        rel_path=rel_path,
        started_at=started_dt.isoformat(),
        ended_at=ended_dt.isoformat(),
        duration_sec=300.0,
        ciphertext_size=size_bytes,
        plaintext_size=size_bytes,
        ciphertext_sha256="aa" * 32,
        plaintext_sha256="bb" * 32,
        encrypted=True,
    )
    if pinned:
        db.set_pin(segment_id, True, "keep forever")
    return full_path


def test_age_per_camera_and_global_quotas_respect_pinned(tmp_path: Path) -> None:
    master_key = generate_master_key()
    # Small GiB fractions so small test files exceed quota cleanly
    cfg = NVRConfig(
        storage=StorageConfig(
            data_dir=tmp_path,
            default_max_age_days=7.0,
            default_max_camera_gb=2000 / BYTES_PER_GIB,
            max_total_gb=2500 / BYTES_PER_GIB,
            min_free_gb=0.0,
        ),
        cameras=[
            CameraConfig(id="cam1", name="Cam 1", rtsp_url="rtsp://127.0.0.1:554/1"),
            CameraConfig(id="cam2", name="Cam 2", rtsp_url="rtsp://127.0.0.1:554/2"),
        ],
    )
    db = Database(cfg.resolved_db_path, derive_integrity_key(master_key))
    try:
        # Old pinned clip (10 days old) MUST survive age & quota pruning
        p_pin = _make_dummy_segment(cfg, db, "cam1", "c1_old_pinned", 1000, age_days=10.0, pinned=True)
        # Old unpinned clip (10 days old) MUST be pruned by age
        p_old = _make_dummy_segment(cfg, db, "cam1", "c1_old_unpinned", 800, age_days=10.0, pinned=False)
        # Recent clips on cam1 exceeding per-camera cap (1000 + 800 + 800 = 2600 > 2000)
        p_c1_a = _make_dummy_segment(cfg, db, "cam1", "c1_recent_a", 800, age_days=2.0, pinned=False)
        p_c1_b = _make_dummy_segment(cfg, db, "cam1", "c1_recent_b", 800, age_days=1.0, pinned=False)
        # Recent clip on cam2 pushing global total (1800 + 900 = 2700 > 2500)
        p_c2_a = _make_dummy_segment(cfg, db, "cam2", "c2_recent_a", 900, age_days=3.0, pinned=False)

        mgr = RetentionManager(cfg, db)
        dry = mgr.run_once(dry_run=True)
        assert "c1_old_pinned" not in dry.pruned_segment_ids
        assert p_old.exists()  # dry run deletes nothing

        report = mgr.run_once(dry_run=False)
        assert p_pin.exists()
        assert not p_old.exists()
        assert not p_c1_a.exists()  # pruned by cam1 cap (leaving 1000+800=1800 <= 2000)
        assert not p_c2_a.exists()  # pruned by global cap (1800+900=2700 > 2500 -> oldest unpinned)
        assert p_c1_b.exists()
        assert db.get_segment("c1_old_unpinned").status == "pruned"  # type: ignore[union-attr]
        assert db.get_segment("c1_old_pinned").status == "active"  # type: ignore[union-attr]
        assert len(report.pruned_segment_ids) == 3
    finally:
        db.close()


def test_min_free_gb_pauses_recording_when_only_pinned_remain(tmp_path: Path, monkeypatch) -> None:
    master_key = generate_master_key()
    cfg = NVRConfig(
        storage=StorageConfig(
            data_dir=tmp_path,
            min_free_gb=10.0,
        ),
    )
    db = Database(cfg.resolved_db_path, derive_integrity_key(master_key))
    try:
        p_pin = _make_dummy_segment(cfg, db, "cam1", "only_pinned", 1024, age_days=0.1, pinned=True)

        Usage = namedtuple("Usage", ["total", "used", "free"])
        monkeypatch.setattr(shutil, "disk_usage", lambda _: Usage(100 * BYTES_PER_GIB, 99 * BYTES_PER_GIB, 1 * BYTES_PER_GIB))

        paused_event = threading.Event()
        mgr = RetentionManager(cfg, db, paused_event)
        report = mgr.run_once(dry_run=False)

        assert report.disk_paused is True
        assert report.skipped_pinned_only is True
        assert paused_event.is_set()
        assert p_pin.exists()  # pinned clip never deleted even when disk low

        # Disk recovers -> pause flag clears
        monkeypatch.setattr(shutil, "disk_usage", lambda _: Usage(100 * BYTES_PER_GIB, 50 * BYTES_PER_GIB, 50 * BYTES_PER_GIB))
        report2 = mgr.run_once(dry_run=False)
        assert report2.disk_paused is False
        assert not paused_event.is_set()
    finally:
        db.close()
