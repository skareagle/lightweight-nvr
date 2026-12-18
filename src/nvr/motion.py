"""Lightweight keyframe-only grayscale motion detector using PyAV swscale."""

from __future__ import annotations

import time
from typing import Any

import av

GRID_WIDTH = 80
GRID_HEIGHT = 45
GRID_CELLS = GRID_WIDTH * GRID_HEIGHT


class KeyframeMotionDetector:
    """Detects motion on video IDR keyframes without decoding intermediate P-frames.

    Downsamples each keyframe to an 80x45 grayscale grid via FFmpeg's AREA
    averaging filter (naturally suppressing sensor grain) and compares against
    an exponentially adapting background model.
    """

    def __init__(
        self,
        in_video_stream: Any,
        *,
        min_area_ratio: float = 0.01,
        pixel_delta: int = 22,
        min_interval_sec: float = 0.75,
    ) -> None:
        codec_name = in_video_stream.codec_context.name
        self._decoder = av.CodecContext.create(codec_name, "r")
        extradata = in_video_stream.codec_context.extradata
        if extradata:
            self._decoder.extradata = extradata
        self._decoder.open()

        self.min_area_ratio = min_area_ratio
        self.pixel_delta = pixel_delta
        self.min_interval_sec = min_interval_sec
        self._bg: bytearray | None = None
        self._last_check_mono = 0.0

    @staticmethod
    def _extract_gray_grid(frame: av.VideoFrame) -> bytes:
        small = frame.reformat(
            width=GRID_WIDTH,
            height=GRID_HEIGHT,
            format="gray",
            interpolation="AREA",
        )
        plane = small.planes[0]
        stride = plane.line_size
        mv = memoryview(plane)
        if stride == GRID_WIDTH:
            return bytes(mv[:GRID_CELLS])
        return b"".join(
            bytes(mv[row * stride : row * stride + GRID_WIDTH])
            for row in range(GRID_HEIGHT)
        )

    def inspect_keyframe(self, raw_packet_bytes: bytes) -> tuple[bool, float]:
        """Decode a keyframe packet and return (triggered, changed_area_ratio)."""
        if not raw_packet_bytes:
            return False, 0.0

        now = time.monotonic()
        if self._last_check_mono > 0.0 and (now - self._last_check_mono) < self.min_interval_sec:
            return False, 0.0

        self._decoder.flush_buffers()
        frames = self._decoder.decode(av.Packet(raw_packet_bytes)) + self._decoder.decode(None)
        if not frames:
            return False, 0.0

        self._last_check_mono = now
        curr = self._extract_gray_grid(frames[0])

        if self._bg is None or len(self._bg) != len(curr):
            self._bg = bytearray(curr)
            return False, 0.0

        bg = self._bg
        delta_thresh = self.pixel_delta
        changed = 0
        for i in range(GRID_CELLS):
            c_val = curr[i]
            b_val = bg[i]
            diff = c_val - b_val if c_val >= b_val else b_val - c_val
            if diff >= delta_thresh:
                changed += 1
            bg[i] = (b_val * 3 + c_val + 2) >> 2

        ratio = changed / float(GRID_CELLS)
        return ratio >= self.min_area_ratio, ratio
