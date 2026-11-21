"""Integrity verification (HMAC chain + AEAD file validation) and MP4 segment export."""

from __future__ import annotations

import hashlib
import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import av

from nvr.config import NVRConfig, ensure_secure_dir
from nvr.crypto import IntegrityError, SegmentCryptoReader
from nvr.db import Database


@dataclass
class VerifyReport:
    """Detailed integrity verification results."""

    ok: bool
    cameras_checked: int = 0
    segments_checked: int = 0
    pruned_tombstones_checked: int = 0
    deep: bool = False
    errors: list[str] = field(default_factory=list)
    active_part_files: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "cameras_checked": self.cameras_checked,
            "segments_checked": self.segments_checked,
            "pruned_tombstones_checked": self.pruned_tombstones_checked,
            "deep": self.deep,
            "errors": list(self.errors),
            "active_part_files": list(self.active_part_files),
        }


def _sha256_file(path: Path) -> tuple[int, str]:
    hasher = hashlib.sha256()
    total = 0
    with path.open("rb") as fp:
        while True:
            buf = fp.read(65536)
            if not buf:
                break
            hasher.update(buf)
            total += len(buf)
    return total, hasher.hexdigest()


def verify_integrity(
    config: NVRConfig,
    db: Database,
    master_key: bytes,
    *,
    camera_id: str | None = None,
    deep: bool = False,
) -> VerifyReport:
    """Verify HMAC-SHA256 chain continuity, file presence/digests, AEAD payloads, and orphans."""
    errors: list[str] = []
    active_parts: list[str] = []
    recordings_dir = config.resolved_recordings_dir

    camera_ids = [camera_id] if camera_id is not None else db.list_chain_camera_ids()
    segments_checked = 0
    pruned_checked = 0

    for cam in camera_ids:
        chain = db.get_camera_chain(cam)
        expected_seq = 1
        expected_prev = "GENESIS"

        for seg in chain:
            segments_checked += 1
            if seg.seq != expected_seq:
                errors.append(
                    f"Chain sequence gap for camera {cam}: expected seq={expected_seq}, got seq={seg.seq} ({seg.segment_id})"
                )
            if seg.prev_chain_hash != expected_prev:
                errors.append(
                    f"Chain prev_hash mismatch at {seg.segment_id}: expected {expected_prev}, got {seg.prev_chain_hash}"
                )
            recomputed = db.compute_chain_hash(
                camera_id=seg.camera_id,
                seq=seg.seq,
                segment_id=seg.segment_id,
                started_at=seg.started_at,
                ended_at=seg.ended_at,
                ciphertext_size=seg.ciphertext_size,
                ciphertext_sha256=seg.ciphertext_sha256,
                plaintext_sha256=seg.plaintext_sha256,
                prev_chain_hash=seg.prev_chain_hash,
            )
            if recomputed != seg.chain_hash:
                errors.append(f"Chain HMAC mismatch for segment {seg.segment_id}")

            expected_seq = seg.seq + 1
            expected_prev = seg.chain_hash

            if seg.status == "pruned":
                pruned_checked += 1
                continue

            seg_path = recordings_dir / seg.rel_path
            if not seg_path.exists():
                errors.append(f"Missing segment file on disk: {seg.rel_path} ({seg.segment_id})")
                continue

            ct_size, ct_sha = _sha256_file(seg_path)
            if ct_size != seg.ciphertext_size:
                errors.append(
                    f"Size mismatch for {seg.segment_id}: DB={seg.ciphertext_size}, disk={ct_size}"
                )
            if ct_sha != seg.ciphertext_sha256:
                errors.append(
                    f"Ciphertext SHA-256 mismatch for {seg.segment_id}"
                )

            if deep and seg.status == "active":
                if seg.encrypted:
                    try:
                        pt_hasher = hashlib.sha256()
                        pt_size = 0
                        with SegmentCryptoReader(seg_path, master_key, salvage=False) as reader:
                            for chunk in reader.iter_all(salvage=False):
                                pt_hasher.update(chunk)
                                pt_size += len(chunk)
                        if pt_size != seg.plaintext_size:
                            errors.append(
                                f"Plaintext size mismatch for {seg.segment_id}: DB={seg.plaintext_size}, decrypted={pt_size}"
                            )
                        if pt_hasher.hexdigest() != seg.plaintext_sha256:
                            errors.append(f"Plaintext SHA-256 mismatch for {seg.segment_id}")
                    except IntegrityError as exc:
                        errors.append(f"AEAD verification failed for {seg.segment_id}: {exc}")
                else:
                    if ct_sha != seg.plaintext_sha256:
                        errors.append(f"Plaintext SHA-256 mismatch for {seg.segment_id}")

    # Walk recordings_dir for untracked / orphan files
    search_root = recordings_dir / camera_id if camera_id is not None else recordings_dir
    if search_root.exists():
        known_paths = db.get_active_rel_paths()
        for path in sorted(search_root.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(recordings_dir).as_posix()
            if path.name.endswith(".part"):
                active_parts.append(rel)
                continue
            if rel not in known_paths:
                errors.append(f"Untracked orphan file in recordings_dir: {rel}")

    return VerifyReport(
        ok=len(errors) == 0,
        cameras_checked=len(camera_ids),
        segments_checked=segments_checked,
        pruned_tombstones_checked=pruned_checked,
        deep=deep,
        errors=errors,
        active_part_files=active_parts,
    )


def _remux_faststart(src_mp4: Path, dst_mp4: Path) -> None:
    in_c = av.open(str(src_mp4), mode="r", format="mp4")
    try:
        out_c = av.open(
            str(dst_mp4),
            mode="w",
            format="mp4",
            options={"movflags": "faststart"},
        )
        try:
            stream_map: dict[int, Any] = {}
            for s in in_c.streams:
                if s.type in ("video", "audio"):
                    stream_map[s.index] = out_c.add_stream_from_template(s)
            for pkt in in_c.demux(list(in_c.streams)):
                if pkt.dts is None:
                    continue
                out_s = stream_map.get(pkt.stream.index)
                if out_s is None:
                    continue
                pkt.stream = out_s
                out_c.mux(pkt)
        finally:
            out_c.close()
    finally:
        in_c.close()


def export_segment(
    config: NVRConfig,
    db: Database,
    master_key: bytes,
    segment_id: str,
    output_path: Path,
    *,
    faststart: bool = False,
    salvage: bool = False,
) -> Path:
    """Decrypt and export a recorded segment to output_path (0600)."""
    seg = db.get_segment(segment_id)
    if seg is None:
        raise FileNotFoundError(f"Segment not found: {segment_id}")
    if seg.status == "pruned":
        raise FileNotFoundError(f"Segment was pruned and no longer exists on disk: {segment_id}")

    src_path = config.resolved_recordings_dir / seg.rel_path
    if not src_path.exists():
        raise FileNotFoundError(f"Segment file missing on disk: {src_path}")

    output_path.parent.mkdir(parents=True, exist_ok=True)

    fd_raw, tmp_raw_name = tempfile.mkstemp(
        prefix=f".{output_path.name}.", suffix=".raw.mp4", dir=output_path.parent
    )
    tmp_raw = Path(tmp_raw_name)
    tmp_fast: Path | None = None
    try:
        if os.name == "posix":
            os.fchmod(fd_raw, 0o600)
        with os.fdopen(fd_raw, "wb") as out_fp:
            if seg.encrypted:
                with SegmentCryptoReader(src_path, master_key, salvage=salvage) as reader:
                    for chunk in reader.iter_all(salvage=salvage):
                        out_fp.write(chunk)
            else:
                with src_path.open("rb") as in_fp:
                    while True:
                        buf = in_fp.read(65536)
                        if not buf:
                            break
                        out_fp.write(buf)
            out_fp.flush()
            os.fsync(out_fp.fileno())

        if faststart:
            fd_fast, tmp_fast_name = tempfile.mkstemp(
                prefix=f".{output_path.name}.", suffix=".fast.mp4", dir=output_path.parent
            )
            os.close(fd_fast)
            tmp_fast = Path(tmp_fast_name)
            if os.name == "posix":
                os.chmod(tmp_fast, 0o600)
            _remux_faststart(tmp_raw, tmp_fast)
            os.replace(tmp_fast, output_path)
            tmp_fast = None
        else:
            os.replace(tmp_raw, output_path)
            tmp_raw = None  # type: ignore[assignment]

        if os.name == "posix":
            os.chmod(output_path, 0o600)
        return output_path
    finally:
        if tmp_raw is not None:
            tmp_raw.unlink(missing_ok=True)
        if tmp_fast is not None:
            tmp_fast.unlink(missing_ok=True)
