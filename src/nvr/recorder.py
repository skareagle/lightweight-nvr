"""In-process PyAV RTSP camera capture, zero-transcode fMP4 remuxing, and recovery."""

from __future__ import annotations

import datetime as dt
import hashlib
import logging
import os
import re
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit, urlunsplit

import av

from nvr.config import CameraConfig, NVRConfig, ensure_secure_dir
from nvr.crypto import (
    PlaintextHashWriter,
    SegmentCryptoWriter,
    SegmentWriteResult,
    SecretsVault,
    parse_header,
)
from nvr.db import Database, utc_now_iso
from nvr.live import LiveJpegTranscoder, LiveStreamHub
from nvr.logging_utils import get_scrub_filter, register_secret
from nvr.motion import KeyframeMotionDetector

logger = logging.getLogger("nvr.recorder")

_MP4_COPY_AUDIO_CODECS = {"aac", "mp3", "ac3", "eac3", "alac"}


class _PyAVWriteAdapter:
    """Minimal write-only sink for PyAV; intentionally omits seek() and close()."""

    def __init__(self, writer: SegmentCryptoWriter | PlaintextHashWriter) -> None:
        self._writer = writer

    def write(self, data: bytes | bytearray | memoryview) -> int:
        return self._writer.write(data)


def _env_prefix_for_camera(camera_id: str) -> str:
    sanitized = re.sub(r"[^A-Z0-9]", "_", camera_id.upper())
    return f"NVR_CAM_{sanitized}"


def resolve_camera_credentials(
    camera: CameraConfig, vault: SecretsVault | None = None
) -> tuple[str, str] | None:
    """Resolve (username, password) from env vars or encrypted SecretsVault."""
    prefix = _env_prefix_for_camera(camera.id)
    env_user = os.environ.get(f"{prefix}_USER")
    env_pass = os.environ.get(f"{prefix}_PASS")
    if env_user is not None or env_pass is not None:
        creds = (env_user or "", env_pass or "")
    elif camera.secret_ref and vault is not None:
        creds = vault.get(camera.secret_ref)
    else:
        creds = None

    if creds:
        if creds[0]:
            register_secret(creds[0])
        if creds[1]:
            register_secret(creds[1])
    return creds


def inject_rtsp_credentials(rtsp_url: str, username: str, password: str) -> str:
    """Return RTSP URL with credentials injected in-memory only."""
    if not username and not password:
        return rtsp_url
    if username:
        register_secret(username)
    if password:
        register_secret(password)
    parts = urlsplit(rtsp_url)
    host_port = parts.netloc.split("@")[-1]
    auth_netloc = f"{quote(username, safe='')}:{quote(password, safe='')}@{host_port}"
    return urlunsplit((parts.scheme, auth_netloc, parts.path, parts.query, parts.fragment))


def build_rtsp_url(camera: CameraConfig, vault: SecretsVault | None = None) -> str:
    """Build RTSP URL with resolved credentials injected in-memory only."""
    creds = resolve_camera_credentials(camera, vault)
    if not creds or (not creds[0] and not creds[1]):
        return camera.rtsp_url

    user, password = creds
    return inject_rtsp_credentials(camera.rtsp_url, user, password)


@dataclass
class _ActiveSegment:
    segment_id: str
    started_dt: dt.datetime
    started_at: str
    started_mono: float
    part_path: Path
    final_path: Path
    rel_path: str
    writer: SegmentCryptoWriter | PlaintextHashWriter
    out_container: Any
    out_video: Any
    out_audio: Any | None
    audio_resampler: Any | None
    video_codec: str | None
    audio_codec: str | None
    video_base_dts: int | None = None
    last_video_dts: int | None = None
    audio_base_dts: int | None = None
    last_audio_dts: int | None = None
    audio_samples_written: int = 0
    motion_events: int = 0
    max_motion_score: float = 0.0
    motion_timestamps: list[float] = field(default_factory=list)


class CameraRecorder:
    """Continuously records a single RTSP camera into encrypted fMP4 segments."""

    def __init__(
        self,
        *,
        config: NVRConfig,
        camera: CameraConfig,
        db: Database,
        master_key: bytes,
        vault: SecretsVault | None,
        disk_paused_event: threading.Event,
        stop_event: threading.Event,
        live_hub: LiveStreamHub | None = None,
    ) -> None:
        self.config = config
        self.camera = camera
        self.db = db
        self.master_key = master_key
        self.vault = vault
        self.disk_paused_event = disk_paused_event
        self.stop_event = stop_event
        self.live_hub = live_hub
        self._thread: threading.Thread | None = None
        self._reconnect_count = 0

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._thread = threading.Thread(
            target=self.run,
            name=f"recorder-{self.camera.id}",
            daemon=False,
        )
        self._thread.start()

    def join(self, timeout: float | None = None) -> None:
        if self._thread is not None:
            self._thread.join(timeout=timeout)

    def is_alive(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def _update_state(
        self,
        status: str,
        last_error: str | None = None,
        last_frame_at: str | None = None,
    ) -> None:
        scrubbed_err = get_scrub_filter().scrub(last_error) if last_error else None
        try:
            self.db.upsert_camera_state(
                camera_id=self.camera.id,
                status=status,
                last_error=scrubbed_err,
                last_frame_at=last_frame_at,
                reconnect_count=self._reconnect_count,
            )
        except Exception as exc:
            logger.debug("Failed updating camera_state for %s: %s", self.camera.id, exc)

    def run(self) -> None:
        """Main supervisor loop with exponential-backoff reconnect."""
        backoff_exp = 0
        while not self.stop_event.is_set():
            if self.disk_paused_event.is_set():
                self._update_state("paused_disk", "Disk free space below min_free_gb")
                self.stop_event.wait(2.0)
                continue

            self._update_state("connecting")
            stream_start = time.monotonic()
            try:
                self._stream_once()
                if time.monotonic() - stream_start >= 30.0:
                    backoff_exp = 0
            except Exception as exc:
                if self.stop_event.is_set():
                    break
                elapsed = time.monotonic() - stream_start
                if elapsed >= 30.0:
                    backoff_exp = 0
                self._reconnect_count += 1
                err_msg = get_scrub_filter().scrub(f"{type(exc).__name__}: {exc}")
                logger.warning("Camera %s disconnected (%s)", self.camera.id, err_msg)
                self._update_state("reconnecting", last_error=err_msg)
                delay = min(30.0, float(2 ** min(backoff_exp, 5)))
                backoff_exp = min(backoff_exp + 1, 5)
                self.stop_event.wait(delay)
                continue

            if not self.stop_event.is_set() and not self.disk_paused_event.is_set():
                self._reconnect_count += 1
                self._update_state("reconnecting", last_error="RTSP stream ended")
                delay = min(30.0, float(2 ** min(backoff_exp, 5)))
                backoff_exp = min(backoff_exp + 1, 5)
                self.stop_event.wait(delay)

        self._update_state("stopped")

    def _open_segment(
        self, in_video: Any, in_audio: Any | None
    ) -> _ActiveSegment:
        now = dt.datetime.now(dt.timezone.utc)
        started_at = now.isoformat()
        segment_id = f"{self.camera.id}_{now.strftime('%Y%m%dT%H%M%SZ')}_{uuid.uuid4().hex[:8]}"
        ext = ".nvr.enc" if self.config.storage.encrypt else ".mp4"
        rel_path = f"{self.camera.id}/{now:%Y/%m/%d}/{segment_id}{ext}"
        final_path = self.config.resolved_recordings_dir / rel_path
        part_path = final_path.with_name(final_path.name + ".part")
        ensure_secure_dir(final_path.parent)

        if self.config.storage.encrypt:
            writer: SegmentCryptoWriter | PlaintextHashWriter = SegmentCryptoWriter(
                part_path,
                self.master_key,
                self.camera.id,
                segment_id,
                chunk_size=self.config.storage.chunk_size,
                extra_meta={"started_at": started_at},
            )
        else:
            writer = PlaintextHashWriter(part_path)

        adapter = _PyAVWriteAdapter(writer)
        out_container = av.open(
            adapter,
            mode="w",
            format="mp4",
            options={"movflags": "frag_keyframe+empty_moov+default_base_moof"},
        )
        out_video = out_container.add_stream_from_template(in_video)
        video_codec = getattr(in_video.codec_context, "name", None)

        out_audio = None
        audio_resampler = None
        audio_codec = None
        if in_audio is not None and self.camera.audio_mode != "none":
            in_audio_name = getattr(in_audio.codec_context, "name", None)
            if self.camera.audio_mode == "copy":
                if in_audio_name in _MP4_COPY_AUDIO_CODECS:
                    out_audio = out_container.add_stream_from_template(in_audio)
                    audio_codec = in_audio_name
                else:
                    logger.warning(
                        "Camera %s audio codec %r cannot be stream-copied to MP4; skipping audio (use audio_mode='aac' to transcode)",
                        self.camera.id,
                        in_audio_name,
                    )
            elif self.camera.audio_mode == "aac":
                sample_rate = getattr(in_audio.codec_context, "sample_rate", 48000) or 48000
                out_audio = out_container.add_stream("aac", rate=sample_rate)
                audio_resampler = av.AudioResampler(
                    format="fltp",
                    layout="stereo",
                    rate=sample_rate,
                )
                audio_codec = "aac"

        return _ActiveSegment(
            segment_id=segment_id,
            started_dt=now,
            started_at=started_at,
            started_mono=time.monotonic(),
            part_path=part_path,
            final_path=final_path,
            rel_path=rel_path,
            writer=writer,
            out_container=out_container,
            out_video=out_video,
            out_audio=out_audio,
            audio_resampler=audio_resampler,
            video_codec=video_codec,
            audio_codec=audio_codec,
        )

    def _seal_segment(self, seg: _ActiveSegment) -> None:
        ended_dt = dt.datetime.now(dt.timezone.utc)
        ended_at = ended_dt.isoformat()
        duration_sec = max(0.0, (ended_dt - seg.started_dt).total_seconds())

        try:
            if seg.out_audio is not None and self.camera.audio_mode == "aac":
                try:
                    for pkt in seg.out_audio.encode(None):
                        seg.out_container.mux(pkt)
                except Exception:
                    pass
            seg.out_container.close()
        except Exception as exc:
            logger.warning("Error closing muxer for %s: %s", seg.segment_id, exc)
            seg.writer.abort()
            seg.part_path.unlink(missing_ok=True)
            return

        result: SegmentWriteResult = seg.writer.finalize()
        if result.plaintext_size == 0:
            seg.part_path.unlink(missing_ok=True)
            return

        os.replace(seg.part_path, seg.final_path)
        if os.name == "posix":
            os.chmod(seg.final_path, 0o600)

        self.db.add_segment(
            segment_id=seg.segment_id,
            camera_id=self.camera.id,
            rel_path=seg.rel_path,
            started_at=seg.started_at,
            ended_at=ended_at,
            duration_sec=duration_sec,
            ciphertext_size=result.ciphertext_size,
            plaintext_size=result.plaintext_size,
            ciphertext_sha256=result.ciphertext_sha256,
            plaintext_sha256=result.plaintext_sha256,
            encrypted=self.config.storage.encrypt,
            video_codec=seg.video_codec,
            audio_codec=seg.audio_codec,
            has_motion=seg.motion_events > 0,
            motion_events=seg.motion_events,
            motion_score=round(seg.max_motion_score, 4),
            motion_timestamps=seg.motion_timestamps,
            status="active",
        )
        logger.info(
            "Sealed segment %s (%.1fs, %d bytes, motion_events=%d)",
            seg.segment_id,
            duration_sec,
            result.ciphertext_size,
            seg.motion_events,
        )

    def _stream_once(self) -> None:
        auth_url = build_rtsp_url(self.camera, self.vault)
        in_container = av.open(
            auth_url,
            mode="r",
            options={
                "rtsp_transport": self.camera.rtsp_transport,
                "timeout": str(int(self.camera.io_timeout_sec * 1_000_000)),
            },
            timeout=(self.camera.io_timeout_sec, self.camera.io_timeout_sec),
        )
        active: _ActiveSegment | None = None
        live_transcoder: LiveJpegTranscoder | None = None
        motion_detector: KeyframeMotionDetector | None = None
        last_state_update = 0.0
        try:
            if not in_container.streams.video:
                raise RuntimeError(f"Camera {self.camera.id} stream has no video track")
            in_video = in_container.streams.video[0]
            in_audio = in_container.streams.audio[0] if in_container.streams.audio else None
            demux_streams = [in_video] + ([in_audio] if in_audio is not None else [])

            for pkt in in_container.demux(demux_streams):
                if self.stop_event.is_set() or self.disk_paused_event.is_set():
                    break
                if pkt.dts is None and pkt.pts is None:
                    continue
                if pkt.dts is None:
                    pkt.dts = pkt.pts
                if pkt.pts is None:
                    pkt.pts = pkt.dts

                if pkt.stream.index == in_video.index:
                    if self.live_hub is not None and self.live_hub.has_viewers(self.camera.id):
                        try:
                            if live_transcoder is None:
                                live_transcoder = LiveJpegTranscoder(in_video)
                            jpeg = live_transcoder.push_packet(bytes(pkt), bool(pkt.is_keyframe))
                            if jpeg is not None:
                                self.live_hub.publish_frame(self.camera.id, jpeg)
                        except Exception as exc:
                            logger.debug("Live view decode skipped packet on %s: %s", self.camera.id, exc)
                            live_transcoder = None
                    elif live_transcoder is not None:
                        live_transcoder = None

                    now_mono = time.monotonic()
                    if active is None:
                        if not pkt.is_keyframe:
                            continue
                        active = self._open_segment(in_video, in_audio)
                        self._update_state("recording", last_frame_at=utc_now_iso())
                        last_state_update = now_mono
                    else:
                        elapsed = now_mono - active.started_mono
                        if (
                            elapsed >= self.camera.segment_seconds and pkt.is_keyframe
                        ) or elapsed >= self.camera.segment_seconds * 1.5:
                            self._seal_segment(active)
                            active = None
                            if self.stop_event.is_set() or self.disk_paused_event.is_set():
                                break
                            if not pkt.is_keyframe:
                                continue
                            active = self._open_segment(in_video, in_audio)

                    if self.camera.motion_detection and pkt.is_keyframe:
                        try:
                            if motion_detector is None:
                                motion_detector = KeyframeMotionDetector(
                                    in_video,
                                    min_area_ratio=self.camera.motion_min_area,
                                    pixel_delta=self.camera.motion_pixel_delta,
                                )
                            triggered, score = motion_detector.inspect_keyframe(bytes(pkt))
                            if score > active.max_motion_score:
                                active.max_motion_score = score
                            if triggered:
                                active.motion_events += 1
                                rel_sec = round(max(0.0, now_mono - active.started_mono), 1)
                                if len(active.motion_timestamps) < 50 and (
                                    not active.motion_timestamps
                                    or rel_sec - active.motion_timestamps[-1] >= 2.0
                                ):
                                    active.motion_timestamps.append(rel_sec)
                        except Exception as exc:
                            logger.debug(
                                "Motion detector skipped keyframe on %s: %s",
                                self.camera.id,
                                exc,
                            )
                            motion_detector = None

                    if active.video_base_dts is None:
                        active.video_base_dts = pkt.dts
                    dts = pkt.dts - active.video_base_dts
                    pts = pkt.pts - active.video_base_dts
                    if dts < 0:
                        dts = 0
                    if active.last_video_dts is not None and dts <= active.last_video_dts:
                        dts = active.last_video_dts + 1
                    if pts < dts:
                        pts = dts
                    active.last_video_dts = dts

                    pkt.dts = dts
                    pkt.pts = pts
                    pkt.stream = active.out_video
                    pkt.time_base = in_video.time_base
                    active.out_container.mux(pkt)

                    if now_mono - last_state_update >= 2.0:
                        self._update_state("recording", last_frame_at=utc_now_iso())
                        last_state_update = now_mono

                elif in_audio is not None and pkt.stream.index == in_audio.index and active is not None:
                    if active.out_audio is None:
                        continue
                    if self.camera.audio_mode == "copy":
                        if active.audio_base_dts is None:
                            active.audio_base_dts = pkt.dts
                        dts = pkt.dts - active.audio_base_dts
                        pts = pkt.pts - active.audio_base_dts
                        if dts < 0:
                            dts = 0
                        if active.last_audio_dts is not None and dts <= active.last_audio_dts:
                            dts = active.last_audio_dts + 1
                        if pts < dts:
                            pts = dts
                        active.last_audio_dts = dts
                        pkt.dts = dts
                        pkt.pts = pts
                        pkt.stream = active.out_audio
                        pkt.time_base = in_audio.time_base
                        active.out_container.mux(pkt)
                    elif self.camera.audio_mode == "aac" and active.audio_resampler is not None:
                        for frame in pkt.decode():
                            for resampled in active.audio_resampler.resample(frame):
                                resampled.pts = active.audio_samples_written
                                active.audio_samples_written += resampled.samples
                                for enc_pkt in active.out_audio.encode(resampled):
                                    active.out_container.mux(enc_pkt)
        finally:
            try:
                in_container.close()
            except Exception:
                pass
            if active is not None:
                self._seal_segment(active)


def _sha256_file(path: Path) -> tuple[int, str]:
    hasher = hashlib.sha256()
    total = 0
    with path.open("rb") as fp:
        while True:
            chunk = fp.read(65536)
            if not chunk:
                break
            hasher.update(chunk)
            total += len(chunk)
    return total, hasher.hexdigest()


def recover_incomplete_segments(config: NVRConfig, db: Database) -> int:
    """Recover leftover .part segment files left by an ungraceful shutdown."""
    recordings_dir = config.resolved_recordings_dir
    if not recordings_dir.exists():
        return 0

    recovered = 0
    for part_path in sorted(recordings_dir.rglob("*.part")):
        if not part_path.is_file():
            continue
        size = part_path.stat().st_size
        if size == 0:
            part_path.unlink(missing_ok=True)
            continue

        rel_part = part_path.relative_to(recordings_dir)
        fallback_cam = rel_part.parts[0] if len(rel_part.parts) > 1 else "unknown"
        base_name = part_path.name[: -len(".part")]
        encrypted = base_name.endswith(".nvr.enc")
        if base_name.endswith(".nvr.enc"):
            fallback_seg_id = base_name[: -len(".nvr.enc")]
        elif base_name.endswith(".mp4"):
            fallback_seg_id = base_name[: -len(".mp4")]
        else:
            fallback_seg_id = base_name

        camera_id = fallback_cam
        segment_id = fallback_seg_id
        started_at = dt.datetime.fromtimestamp(
            part_path.stat().st_mtime, tz=dt.timezone.utc
        ).isoformat()

        if encrypted:
            try:
                with part_path.open("rb") as fp:
                    hdr, _ = parse_header(fp)
                camera_id = str(hdr.meta.get("camera_id", fallback_cam))
                segment_id = str(hdr.meta.get("segment_id", fallback_seg_id))
                if "started_at" in hdr.meta:
                    started_at = str(hdr.meta["started_at"])
            except Exception:
                pass

        target_path = part_path.with_name(base_name)
        if target_path.exists():
            suffix = uuid.uuid4().hex[:6]
            segment_id = f"{segment_id}_rec_{suffix}"
            ext = ".nvr.enc" if encrypted else ".mp4"
            target_path = part_path.with_name(f"{segment_id}{ext}")

        os.replace(part_path, target_path)
        if os.name == "posix":
            os.chmod(target_path, 0o600)

        ct_size, ct_sha256 = _sha256_file(target_path)
        ended_at = dt.datetime.fromtimestamp(
            target_path.stat().st_mtime, tz=dt.timezone.utc
        ).isoformat()
        rel_path = target_path.relative_to(recordings_dir).as_posix()

        db.add_segment(
            segment_id=segment_id,
            camera_id=camera_id,
            rel_path=rel_path,
            started_at=started_at,
            ended_at=ended_at,
            duration_sec=0.0,
            ciphertext_size=ct_size,
            plaintext_size=0,
            ciphertext_sha256=ct_sha256,
            plaintext_sha256="UNKNOWN",
            encrypted=encrypted,
            status="incomplete",
        )
        recovered += 1
        logger.warning("Recovered incomplete segment %s -> %s", part_path.name, segment_id)

    return recovered


def probe_rtsp_camera(
    camera: CameraConfig,
    vault: SecretsVault | None = None,
    *,
    credentials: tuple[str, str] | None = None,
) -> dict[str, Any]:
    """Connect briefly to a camera's RTSP stream and return codec/resolution metadata."""
    if credentials is not None:
        auth_url = inject_rtsp_credentials(camera.rtsp_url, credentials[0], credentials[1])
    else:
        auth_url = build_rtsp_url(camera, vault)
    container = av.open(
        auth_url,
        mode="r",
        options={
            "rtsp_transport": camera.rtsp_transport,
            "timeout": str(int(camera.io_timeout_sec * 1_000_000)),
        },
        timeout=(camera.io_timeout_sec, camera.io_timeout_sec),
    )
    try:
        video_info: dict[str, Any] | None = None
        audio_info: dict[str, Any] | None = None
        if container.streams.video:
            vs = container.streams.video[0]
            rate = float(vs.average_rate) if vs.average_rate else None
            video_info = {
                "codec": vs.codec_context.name,
                "width": vs.codec_context.width,
                "height": vs.codec_context.height,
                "fps": rate,
            }
        if container.streams.audio:
            aus = container.streams.audio[0]
            audio_info = {
                "codec": aus.codec_context.name,
                "sample_rate": aus.codec_context.sample_rate,
            }
        return {
            "camera_id": camera.id,
            "ok": video_info is not None,
            "video": video_info,
            "audio": audio_info,
        }
    finally:
        container.close()
