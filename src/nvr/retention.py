"""Rolling retention manager with per-camera caps, global cap, disk floor, and pinning."""

from __future__ import annotations

import datetime as dt
import logging
import shutil
import threading
from dataclasses import dataclass, field
from pathlib import Path

from nvr.config import CameraConfig, NVRConfig, ensure_secure_dir
from nvr.db import Database, SegmentRecord

logger = logging.getLogger("nvr.retention")

BYTES_PER_GIB = 1024**3


@dataclass
class PruneReport:
    """Summary of a retention run."""

    dry_run: bool
    pruned_segment_ids: list[str] = field(default_factory=list)
    freed_bytes: int = 0
    disk_paused: bool = False
    disk_free_bytes: int = 0
    skipped_pinned_only: bool = False


class RetentionManager:
    """Enforces age, per-camera, global quota, and filesystem min_free_gb policies."""

    def __init__(
        self,
        config: NVRConfig,
        db: Database,
        disk_paused_event: threading.Event | None = None,
    ) -> None:
        self.config = config
        self.db = db
        self.disk_paused_event = disk_paused_event or threading.Event()
        self._lock = threading.Lock()
        self._camera_map: dict[str, CameraConfig] = {cam.id: cam for cam in config.cameras}

    def register_camera(self, camera: CameraConfig) -> None:
        """Register or update per-camera retention overrides."""
        self._camera_map[camera.id] = camera

    def unregister_camera(self, camera_id: str) -> None:
        """Remove per-camera retention overrides."""
        self._camera_map.pop(camera_id, None)

    def _max_age_days_for(self, camera_id: str) -> float:
        cam = self._camera_map.get(camera_id)
        if cam is not None and cam.max_age_days is not None:
            return cam.max_age_days
        return self.config.storage.default_max_age_days

    def _max_storage_bytes_for(self, camera_id: str) -> int:
        cam = self._camera_map.get(camera_id)
        gb = (
            cam.max_storage_gb
            if cam is not None and cam.max_storage_gb is not None
            else self.config.storage.default_max_camera_gb
        )
        return int(gb * BYTES_PER_GIB)

    def _delete_segment_file(self, rel_path: str) -> None:
        recordings_dir = self.config.resolved_recordings_dir
        target = recordings_dir / rel_path
        target.unlink(missing_ok=True)
        parent = target.parent
        while parent != recordings_dir and parent.exists():
            try:
                parent.rmdir()
            except OSError:
                break
            parent = parent.parent

    def _prune_one(
        self,
        seg: SegmentRecord,
        *,
        dry_run: bool,
        pruned_set: set[str],
        report: PruneReport,
    ) -> int:
        if seg.segment_id in pruned_set or seg.pinned:
            return 0
        pruned_set.add(seg.segment_id)
        if not dry_run:
            self._delete_segment_file(seg.rel_path)
            self.db.mark_pruned(seg.segment_id)
        report.pruned_segment_ids.append(seg.segment_id)
        report.freed_bytes += seg.ciphertext_size
        return seg.ciphertext_size

    def run_once(self, dry_run: bool = False) -> PruneReport:
        """Execute one full retention pass across all policies."""
        with self._lock:
            recordings_dir = ensure_secure_dir(self.config.resolved_recordings_dir)
            report = PruneReport(dry_run=dry_run)
            pruned_set: set[str] = set()
            now = dt.datetime.now(dt.timezone.utc)

            # Collect current unpinned segments once and track remaining active bytes.
            all_active = self.db.list_segments(
                statuses=("active", "incomplete"),
                limit=1_000_000,
                order="asc",
            )
            cam_total_bytes: dict[str, int] = {}
            global_total_bytes = 0
            for seg in all_active:
                cam_total_bytes[seg.camera_id] = (
                    cam_total_bytes.get(seg.camera_id, 0) + seg.ciphertext_size
                )
                global_total_bytes += seg.ciphertext_size

            # 1. Per-camera max age
            for seg in all_active:
                if seg.pinned:
                    continue
                cutoff = now - dt.timedelta(days=self._max_age_days_for(seg.camera_id))
                try:
                    ended = dt.datetime.fromisoformat(seg.ended_at)
                except ValueError:
                    continue
                if ended < cutoff:
                    freed = self._prune_one(seg, dry_run=dry_run, pruned_set=pruned_set, report=report)
                    cam_total_bytes[seg.camera_id] -= freed
                    global_total_bytes -= freed

            # 2. Per-camera storage quota
            for camera_id in sorted(cam_total_bytes.keys()):
                cap_bytes = self._max_storage_bytes_for(camera_id)
                if cam_total_bytes[camera_id] <= cap_bytes:
                    continue
                for seg in all_active:
                    if seg.camera_id != camera_id or seg.pinned or seg.segment_id in pruned_set:
                        continue
                    if cam_total_bytes[camera_id] <= cap_bytes:
                        break
                    freed = self._prune_one(seg, dry_run=dry_run, pruned_set=pruned_set, report=report)
                    cam_total_bytes[camera_id] -= freed
                    global_total_bytes -= freed

            # 3. Global storage quota
            max_total_bytes = int(self.config.storage.max_total_gb * BYTES_PER_GIB)
            if global_total_bytes > max_total_bytes:
                for seg in all_active:
                    if seg.pinned or seg.segment_id in pruned_set:
                        continue
                    if global_total_bytes <= max_total_bytes:
                        break
                    freed = self._prune_one(seg, dry_run=dry_run, pruned_set=pruned_set, report=report)
                    global_total_bytes -= freed

            # 4. Filesystem min_free_gb safety floor
            min_free_bytes = int(self.config.storage.min_free_gb * BYTES_PER_GIB)
            free_bytes = shutil.disk_usage(recordings_dir).free
            simulated_free = free_bytes + (report.freed_bytes if dry_run else 0)
            if simulated_free < min_free_bytes:
                for seg in all_active:
                    if seg.pinned or seg.segment_id in pruned_set:
                        continue
                    if simulated_free >= min_free_bytes:
                        break
                    freed = self._prune_one(seg, dry_run=dry_run, pruned_set=pruned_set, report=report)
                    simulated_free += freed

            final_free = (
                shutil.disk_usage(recordings_dir).free
                if not dry_run
                else simulated_free
            )
            report.disk_free_bytes = final_free
            if final_free < min_free_bytes:
                report.disk_paused = True
                report.skipped_pinned_only = True
                if not dry_run:
                    self.disk_paused_event.set()
                    logger.critical(
                        "Free disk space (%d bytes) is below min_free_gb (%d bytes) and no unpinned segments remain; recording paused",
                        final_free,
                        min_free_bytes,
                    )
            else:
                report.disk_paused = False
                if not dry_run:
                    self.disk_paused_event.clear()

            if report.pruned_segment_ids:
                logger.info(
                    "Retention %s %d segments (%d bytes)",
                    "would prune" if dry_run else "pruned",
                    len(report.pruned_segment_ids),
                    report.freed_bytes,
                )
            return report
