"""End-to-end RTSP capture, encryption, log scrubbing, reconnect, salvage, and export tests."""

from __future__ import annotations

import logging
import os
import threading
import time
from pathlib import Path

import av

from nvr.config import CameraConfig, NVRConfig, StorageConfig
from nvr.crypto import (
    SecretsVault,
    SegmentCryptoWriter,
    derive_integrity_key,
    generate_master_key,
)
from nvr.db import Database
from nvr.logging_utils import get_scrub_filter
from nvr.recorder import CameraRecorder, probe_rtsp_camera, recover_incomplete_segments
from nvr.verify import export_segment, verify_integrity
from tests.rtsp_test_server import RTSPTestServer


def _wait_until(predicate, timeout: float = 12.0, interval: float = 0.1) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return False


def test_rtsp_e2e_record_encrypt_verify_and_export(tmp_path: Path, caplog) -> None:
    secret_pass = "SuperSecretCamPass!42"
    master_key = generate_master_key()
    cfg = NVRConfig(storage=StorageConfig(data_dir=tmp_path, chunk_size=4096))
    db = Database(cfg.resolved_db_path, derive_integrity_key(master_key))
    vault = SecretsVault(cfg.resolved_secrets_file, master_key)
    vault.set("cam_front", "camuser", secret_pass)

    # Attach scrub filter to caplog's handler as well to verify zero leaks
    caplog.set_level(logging.DEBUG)
    caplog.handler.addFilter(get_scrub_filter())

    try:
        with RTSPTestServer(
            username="camuser",
            password=secret_pass,
            auth_mode="digest",
            fps=15,
        ) as srv:
            cam = CameraConfig(
                id="front",
                name="Front Door",
                rtsp_url=srv.url,
                secret_ref="cam_front",
                segment_seconds=2,
                io_timeout_sec=5.0,
            )
            cfg.cameras = [cam]

            # Probe connectivity
            probe = probe_rtsp_camera(cam, vault)
            assert probe["ok"] is True
            assert probe["video"]["codec"] == "h264"

            stop_event = threading.Event()
            disk_paused = threading.Event()
            rec = CameraRecorder(
                config=cfg,
                camera=cam,
                db=db,
                master_key=master_key,
                vault=vault,
                disk_paused_event=disk_paused,
                stop_event=stop_event,
            )
            rec.start()
            try:
                assert _wait_until(
                    lambda: len(db.list_segments(camera_id="front")) >= 2,
                    timeout=12.0,
                ), f"Expected >= 2 recorded segments, got {len(db.list_segments())}"
            finally:
                stop_event.set()
                rec.join(timeout=8.0)

        segments = db.list_segments(camera_id="front", order="asc")
        assert len(segments) >= 2

        # Check permissions & confirm raw ciphertext leaks no MP4 headers
        for seg in segments:
            seg_file = cfg.resolved_recordings_dir / seg.rel_path
            assert seg_file.exists()
            assert os.stat(seg_file).st_mode & 0o777 == 0o600
            raw = seg_file.read_bytes()
            assert raw.startswith(b"NVRENC01")
            assert b"ftyp" not in raw
            assert b"moov" not in raw

        # Deep integrity check passes
        report = verify_integrity(cfg, db, master_key, deep=True)
        assert report.ok is True, report.errors
        assert report.segments_checked == len(segments)

        # Export both raw fMP4 and faststart MP4 and decode frames via PyAV
        out_raw = tmp_path / "export_raw.mp4"
        out_fast = tmp_path / "export_fast.mp4"
        export_segment(cfg, db, master_key, segments[0].segment_id, out_raw, faststart=False)
        export_segment(cfg, db, master_key, segments[0].segment_id, out_fast, faststart=True)
        assert os.stat(out_fast).st_mode & 0o777 == 0o600

        for mp4_path in (out_raw, out_fast):
            with av.open(str(mp4_path), mode="r") as check_c:
                decoded = sum(1 for _ in check_c.decode(video=0))
                assert decoded > 0

        # Ensure RTSP password never appeared in any log message
        assert secret_pass not in caplog.text
    finally:
        db.close()


def test_rtsp_reconnect_after_midstream_drop(tmp_path: Path) -> None:
    master_key = generate_master_key()
    cfg = NVRConfig(storage=StorageConfig(data_dir=tmp_path, chunk_size=4096))
    db = Database(cfg.resolved_db_path, derive_integrity_key(master_key))

    try:
        with RTSPTestServer(fps=15, drop_after_frames=18) as srv:
            cam = CameraConfig(
                id="side",
                name="Side Yard",
                rtsp_url=srv.url,
                segment_seconds=2,
                io_timeout_sec=3.0,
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
                assert _wait_until(
                    lambda: srv.connection_count >= 2 and len(db.list_segments(camera_id="side")) >= 2,
                    timeout=15.0,
                ), f"conn={srv.connection_count}, segs={len(db.list_segments(camera_id='side'))}"
            finally:
                stop_event.set()
                rec.join(timeout=8.0)

        states = {s["camera_id"]: s for s in db.list_camera_states()}
        assert states["side"]["reconnect_count"] >= 1
        assert verify_integrity(cfg, db, master_key, deep=True).ok is True
    finally:
        db.close()


def test_recover_incomplete_part_and_salvage_export(tmp_path: Path) -> None:
    master_key = generate_master_key()
    cfg = NVRConfig(storage=StorageConfig(data_dir=tmp_path, chunk_size=4096))
    db = Database(cfg.resolved_db_path, derive_integrity_key(master_key))
    try:
        # Build a valid fMP4 in memory (> 8192 bytes so multiple chunks exist)
        import io

        mp4_buf = io.BytesIO()
        src_c = av.open(mp4_buf, mode="w", format="mp4", options={"movflags": "frag_keyframe+empty_moov+default_base_moof"})
        vs = src_c.add_stream("libx264", rate=15)
        vs.width, vs.height, vs.pix_fmt = 320, 240, "yuv420p"
        vs.options = {"preset": "ultrafast", "g": "15", "keyint_min": "15", "bf": "0"}
        for i in range(60):
            frame = av.VideoFrame(320, 240, "yuv420p")
            frame.planes[0].update(bytearray([((i * 11) % 200) + 20] * (320 * 240)))
            for p in vs.encode(frame):
                src_c.mux(p)
        for p in vs.encode(None):
            src_c.mux(p)
        src_c.close()
        mp4_bytes = mp4_buf.getvalue()
        assert len(mp4_bytes) > 8192

        part_path = (
            cfg.resolved_recordings_dir
            / "garage"
            / "2026"
            / "11"
            / "21"
            / "garage_crash_1.nvr.enc.part"
        )
        writer = SegmentCryptoWriter(
            part_path,
            master_key,
            "garage",
            "garage_crash_1",
            chunk_size=4096,
            extra_meta={"started_at": "2026-11-21T12:00:00+00:00"},
        )
        writer.write(mp4_bytes)
        writer.abort()  # Simulate ungraceful crash before finalize()

        recovered_count = recover_incomplete_segments(cfg, db)
        assert recovered_count == 1
        seg = db.get_segment("garage_crash_1")
        assert seg is not None
        assert seg.status == "incomplete"
        assert verify_integrity(cfg, db, master_key, deep=True).ok is True

        salvaged_mp4 = tmp_path / "salvaged.mp4"
        export_segment(cfg, db, master_key, "garage_crash_1", salvaged_mp4, salvage=True)
        decoded_frames = 0
        with av.open(str(salvaged_mp4), mode="r", format="mp4") as chk:
            try:
                for _ in chk.decode(video=0):
                    decoded_frames += 1
            except av.error.InvalidDataError:
                # Truncated final moof fragment at crash boundary is expected after intact frames.
                pass
        assert decoded_frames >= 15
    finally:
        db.close()
