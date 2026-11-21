"""Tests for SQLite WAL hash chaining and integrity verification."""

from __future__ import annotations

import datetime as dt
import hashlib
import threading
from pathlib import Path

from nvr.config import NVRConfig, StorageConfig, ensure_secure_dir
from nvr.crypto import SegmentCryptoWriter, derive_integrity_key, generate_master_key
from nvr.db import Database
from nvr.verify import verify_integrity


def _write_encrypted_segment(
    cfg: NVRConfig,
    db: Database,
    master_key: bytes,
    camera_id: str,
    segment_id: str,
    payload: bytes,
    started_at: str | None = None,
) -> Path:
    rec_dir = ensure_secure_dir(cfg.resolved_recordings_dir)
    rel_path = f"{camera_id}/2026/11/21/{segment_id}.nvr.enc"
    full_path = rec_dir / rel_path
    writer = SegmentCryptoWriter(full_path, master_key, camera_id, segment_id, chunk_size=4096)
    writer.write(payload)
    res = writer.finalize()
    ts = started_at or dt.datetime.now(dt.timezone.utc).isoformat()
    db.add_segment(
        segment_id=segment_id,
        camera_id=camera_id,
        rel_path=rel_path,
        started_at=ts,
        ended_at=ts,
        duration_sec=2.0,
        ciphertext_size=res.ciphertext_size,
        plaintext_size=res.plaintext_size,
        ciphertext_sha256=res.ciphertext_sha256,
        plaintext_sha256=res.plaintext_sha256,
        encrypted=True,
        video_codec="h264",
    )
    return full_path


def test_concurrent_wal_writes_and_pruned_tombstone_chain(tmp_path: Path) -> None:
    master_key = generate_master_key()
    cfg = NVRConfig(storage=StorageConfig(data_dir=tmp_path, chunk_size=4096))
    db = Database(cfg.resolved_db_path, derive_integrity_key(master_key))
    try:
        errors: list[Exception] = []

        def worker(cam: str, count: int) -> None:
            try:
                for i in range(count):
                    _write_encrypted_segment(
                        cfg, db, master_key, cam, f"{cam}_seg_{i}", f"{cam}-{i}".encode() * 100
                    )
            except Exception as exc:
                errors.append(exc)

        threads = [
            threading.Thread(target=worker, args=("cam_a", 6)),
            threading.Thread(target=worker, args=("cam_b", 6)),
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert not errors

        # Prune middle segment from cam_a and delete its file
        seg_2 = db.get_segment("cam_a_seg_2")
        assert seg_2 is not None
        (cfg.resolved_recordings_dir / seg_2.rel_path).unlink()
        assert db.mark_pruned("cam_a_seg_2") is True

        report = verify_integrity(cfg, db, master_key, deep=True)
        assert report.ok is True, report.errors
        assert report.cameras_checked == 2
        assert report.segments_checked == 12
        assert report.pruned_tombstones_checked == 1
    finally:
        db.close()


def test_verify_detects_db_tamper_disk_tamper_missing_and_orphan(tmp_path: Path) -> None:
    master_key = generate_master_key()
    cfg = NVRConfig(storage=StorageConfig(data_dir=tmp_path, chunk_size=4096))
    db = Database(cfg.resolved_db_path, derive_integrity_key(master_key))
    try:
        p1 = _write_encrypted_segment(cfg, db, master_key, "cam1", "seg1", b"video-bytes-1" * 100)
        p2 = _write_encrypted_segment(cfg, db, master_key, "cam1", "seg2", b"video-bytes-2" * 100)

        assert verify_integrity(cfg, db, master_key, deep=True).ok is True

        # 1. Orphan file detected
        orphan = cfg.resolved_recordings_dir / "cam1" / "untracked.nvr.enc"
        orphan.write_bytes(b"rogue")
        rep_orphan = verify_integrity(cfg, db, master_key)
        assert rep_orphan.ok is False
        assert any("orphan" in e.lower() for e in rep_orphan.errors)
        orphan.unlink()

        # 2. Tamper ciphertext on disk
        orig_bytes = p2.read_bytes()
        bad_bytes = bytearray(orig_bytes)
        bad_bytes[-1] ^= 0xFF
        p2.write_bytes(bytes(bad_bytes))
        rep_disk = verify_integrity(cfg, db, master_key, deep=True)
        assert rep_disk.ok is False
        assert any("seg2" in e for e in rep_disk.errors)
        p2.write_bytes(orig_bytes)

        # 3. Missing file on disk
        p1.unlink()
        rep_missing = verify_integrity(cfg, db, master_key)
        assert rep_missing.ok is False
        assert any("Missing segment file" in e for e in rep_missing.errors)

        # Restore p1, then tamper DB metadata directly -> HMAC chain error
        writer = SegmentCryptoWriter(p1, master_key, "cam1", "seg1", chunk_size=4096)
        writer.write(b"video-bytes-1" * 100)
        writer.finalize()
        db._conn.execute(
            "UPDATE segments SET ciphertext_size = ciphertext_size + 1 WHERE segment_id = 'seg2'"
        )
        rep_db = verify_integrity(cfg, db, master_key)
        assert rep_db.ok is False
        assert any("Chain HMAC mismatch" in e for e in rep_db.errors)
    finally:
        db.close()
