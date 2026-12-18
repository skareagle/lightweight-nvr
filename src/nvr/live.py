"""On-demand live JPEG transcoder and thread-safe frame hub for Web UI Live View.

Decodes frames from the existing in-process RTSP packet loop ONLY while at least one
authenticated browser client is watching, avoiding duplicate camera RTSP sessions
and using zero CPU when no Live View tab is open.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from fractions import Fraction
from typing import Any

import av


@dataclass
class _CameraLiveChannel:
    cond: threading.Condition = field(default_factory=threading.Condition)
    viewers: int = 0
    seq: int = 0
    latest_jpeg: bytes | None = None
    latest_ts: float = 0.0


class LiveStreamHub:
    """Thread-safe pub/sub hub broadcasting the latest JPEG frame per camera."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._channels: dict[str, _CameraLiveChannel] = {}

    def _get_channel(self, camera_id: str) -> _CameraLiveChannel:
        with self._lock:
            ch = self._channels.get(camera_id)
            if ch is None:
                ch = _CameraLiveChannel()
                self._channels[camera_id] = ch
            return ch

    def has_viewers(self, camera_id: str) -> bool:
        """Return True if at least one browser client is subscribed to camera_id."""
        with self._lock:
            ch = self._channels.get(camera_id)
            return ch is not None and ch.viewers > 0

    def viewer_count(self, camera_id: str) -> int:
        with self._lock:
            ch = self._channels.get(camera_id)
            return ch.viewers if ch is not None else 0

    @contextmanager
    def viewer_session(self, camera_id: str) -> Iterator[None]:
        """Increment active viewer count for the duration of an HTTP stream."""
        ch = self._get_channel(camera_id)
        with ch.cond:
            ch.viewers += 1
        try:
            yield
        finally:
            with ch.cond:
                ch.viewers = max(0, ch.viewers - 1)
                ch.cond.notify_all()

    def publish_frame(self, camera_id: str, jpeg_bytes: bytes) -> None:
        """Publish a newly encoded JPEG frame and wake all waiting subscribers."""
        ch = self._get_channel(camera_id)
        with ch.cond:
            ch.seq += 1
            ch.latest_jpeg = jpeg_bytes
            ch.latest_ts = time.monotonic()
            ch.cond.notify_all()

    def get_latest_frame(self, camera_id: str) -> tuple[int, bytes | None]:
        ch = self._get_channel(camera_id)
        with ch.cond:
            return ch.seq, ch.latest_jpeg

    def wait_for_frame(
        self,
        camera_id: str,
        after_seq: int,
        timeout: float = 0.5,
    ) -> tuple[int, bytes | None]:
        """Wait up to timeout seconds for a frame with seq > after_seq."""
        ch = self._get_channel(camera_id)
        with ch.cond:
            if ch.seq <= after_seq:
                ch.cond.wait(timeout=timeout)
            if ch.seq > after_seq and ch.latest_jpeg is not None:
                return ch.seq, ch.latest_jpeg
            return ch.seq, None


class LiveJpegTranscoder:
    """Isolated PyAV decoder + MJPEG encoder tapping raw packet bytes on demand."""

    def __init__(
        self,
        in_video_stream: Any,
        *,
        max_width: int = 960,
        max_fps: float = 8.0,
    ) -> None:
        codec_name = in_video_stream.codec_context.name
        self._decoder = av.CodecContext.create(codec_name, "r")
        extradata = in_video_stream.codec_context.extradata
        if extradata:
            self._decoder.extradata = extradata
        self._decoder.open()

        self._encoder: Any | None = None
        self._enc_dims: tuple[int, int] | None = None
        self._max_width = max_width
        self._min_interval = 1.0 / max_fps if max_fps > 0 else 0.125
        self._last_emit_mono = 0.0
        self._started_on_keyframe = False
        self._pts_counter = 0

    def _ensure_encoder(self, src_w: int, src_h: int) -> tuple[int, int]:
        if src_w > self._max_width and src_w > 0:
            scale = self._max_width / float(src_w)
            dst_w = max(2, int(src_w * scale) & ~1)
            dst_h = max(2, int(src_h * scale) & ~1)
        else:
            dst_w = max(2, src_w & ~1)
            dst_h = max(2, src_h & ~1)

        if self._encoder is None or self._enc_dims != (dst_w, dst_h):
            enc = av.CodecContext.create("mjpeg", "w")
            enc.width = dst_w
            enc.height = dst_h
            enc.pix_fmt = "yuvj420p"
            enc.time_base = Fraction(1, 10)
            enc.options = {"qscale": "5"}
            enc.open()
            self._encoder = enc
            self._enc_dims = (dst_w, dst_h)
        return dst_w, dst_h

    def push_packet(self, raw_bytes: bytes, is_keyframe: bool) -> bytes | None:
        """Feed a copy of a video packet; return throttled JPEG bytes when ready."""
        if not raw_bytes:
            return None
        if not self._started_on_keyframe:
            if not is_keyframe:
                return None
            self._started_on_keyframe = True

        pkt = av.Packet(raw_bytes)
        frames = self._decoder.decode(pkt)
        if not frames:
            return None

        now = time.monotonic()
        if (now - self._last_emit_mono) < self._min_interval:
            return None

        frame = frames[-1]
        dst_w, dst_h = self._ensure_encoder(frame.width, frame.height)
        scaled = frame.reformat(width=dst_w, height=dst_h, format="yuvj420p")
        scaled.pts = self._pts_counter
        self._pts_counter += 1

        out_pkts = self._encoder.encode(scaled)
        if not out_pkts:
            return None
        self._last_emit_mono = now
        return bytes(out_pkts[-1])
