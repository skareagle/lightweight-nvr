"""Self-contained RFC 2326 RTSP-over-TCP test server emitting real PyAV H.264 frames."""

from __future__ import annotations

import base64
import hashlib
import io
import select
import socket
import struct
import threading
import time
from typing import Literal

import av


def _extract_annexb_nals(data: bytes) -> list[bytes]:
    """Split an Annex-B byte stream into individual NAL units (without start codes)."""
    nals: list[bytes] = []
    i = 0
    n = len(data)
    starts: list[tuple[int, int]] = []
    while i < n - 3:
        if data[i : i + 4] == b"\x00\x00\x00\x01":
            starts.append((i, 4))
            i += 4
        elif data[i : i + 3] == b"\x00\x00\x01":
            starts.append((i, 3))
            i += 3
        else:
            i += 1
    for idx, (pos, sc_len) in enumerate(starts):
        nal_start = pos + sc_len
        nal_end = starts[idx + 1][0] if idx + 1 < len(starts) else n
        if nal_end > nal_start:
            nals.append(data[nal_start:nal_end])
    return nals


def generate_h264_test_stream(
    width: int = 320,
    height: int = 240,
    fps: int = 15,
    num_frames: int = 30,
) -> tuple[bytes, bytes, list[list[bytes]]]:
    """Generate SPS, PPS, and per-frame NAL lists using PyAV libx264."""
    buf = io.BytesIO()
    container = av.open(buf, mode="w", format="h264")
    stream = container.add_stream("libx264", rate=fps)
    stream.width = width
    stream.height = height
    stream.pix_fmt = "yuv420p"
    stream.options = {
        "preset": "ultrafast",
        "tune": "zerolatency",
        "profile": "baseline",
        "g": str(fps),
        "keyint_min": str(fps),
        "bf": "0",
    }

    frames_nals: list[list[bytes]] = []
    sps: bytes | None = None
    pps: bytes | None = None

    for idx in range(num_frames):
        frame = av.VideoFrame(width, height, "yuv420p")
        # Vary luma slightly per frame so stream isn't constant.
        plane = bytearray([((idx * 9) % 200) + 20] * (width * height))
        frame.planes[0].update(plane)
        for pkt in stream.encode(frame):
            nals = _extract_annexb_nals(bytes(pkt))
            filtered: list[bytes] = []
            for nal in nals:
                nal_type = nal[0] & 0x1F
                if nal_type == 7:
                    sps = nal
                elif nal_type == 8:
                    pps = nal
                filtered.append(nal)
            if filtered:
                frames_nals.append(filtered)
    for pkt in stream.encode(None):
        nals = _extract_annexb_nals(bytes(pkt))
        if nals:
            frames_nals.append(nals)
    container.close()

    if sps is None or pps is None:
        raise RuntimeError("Failed to extract SPS/PPS from generated H.264 stream")
    return sps, pps, frames_nals


def _packetize_h264_rtp(
    nals: list[bytes],
    seq: int,
    timestamp: int,
    ssrc: int = 0x12345678,
    mtu: int = 1200,
) -> tuple[list[bytes], int]:
    """Packetize one video frame's NAL units into RFC 6184 RTP packets."""
    packets: list[bytes] = []
    for nal_idx, nal in enumerate(nals):
        is_last_nal = nal_idx == len(nals) - 1
        if len(nal) <= mtu:
            marker = 1 if is_last_nal else 0
            hdr = struct.pack(">BBHII", 0x80, (marker << 7) | 96, seq & 0xFFFF, timestamp & 0xFFFFFFFF, ssrc)
            packets.append(hdr + nal)
            seq = (seq + 1) & 0xFFFF
        else:
            nal_header = nal[0]
            nal_type = nal_header & 0x1F
            fu_indicator = (nal_header & 0xE0) | 28
            payload = nal[1:]
            offset = 0
            while offset < len(payload):
                chunk = payload[offset : offset + mtu]
                is_start = offset == 0
                is_end = offset + len(chunk) >= len(payload)
                marker = 1 if (is_last_nal and is_end) else 0
                fu_header = ((1 if is_start else 0) << 7) | ((1 if is_end else 0) << 6) | nal_type
                hdr = struct.pack(">BBHII", 0x80, (marker << 7) | 96, seq & 0xFFFF, timestamp & 0xFFFFFFFF, ssrc)
                packets.append(hdr + bytes([fu_indicator, fu_header]) + chunk)
                seq = (seq + 1) & 0xFFFF
                offset += len(chunk)
    return packets, seq


class RTSPTestServer:
    """Minimal RFC 2326 RTSP-over-TCP server for E2E camera recording tests."""

    def __init__(
        self,
        *,
        username: str | None = None,
        password: str | None = None,
        auth_mode: Literal["none", "basic", "digest"] = "none",
        fps: int = 15,
        drop_after_frames: int | None = None,
    ) -> None:
        self.username = username or ""
        self.password = password or ""
        self.auth_mode = auth_mode
        self.fps = fps
        self.drop_after_frames = drop_after_frames
        self._nonce = "nvrtestnonce123456"
        self._realm = "nvr-test"

        self.sps, self.pps, self.frames = generate_h264_test_stream(fps=fps, num_frames=fps * 2)
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self._sock.settimeout(0.2)
        self.port: int = self._sock.getsockname()[1]

        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._conn_lock = threading.Lock()
        self.connection_count = 0
        self.frames_sent_total = 0

    @property
    def url(self) -> str:
        return f"rtsp://127.0.0.1:{self.port}/live"

    def start(self) -> RTSPTestServer:
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        if self._thread is not None:
            self._thread.join(timeout=3.0)

    def __enter__(self) -> RTSPTestServer:
        return self.start()

    def __exit__(self, *args: object) -> None:
        self.stop()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                client, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self._conn_lock:
                self.connection_count += 1
                conn_idx = self.connection_count
            t = threading.Thread(
                target=self._handle_client,
                args=(client, conn_idx),
                daemon=True,
            )
            t.start()

    def _check_auth(self, method: str, headers: dict[str, str]) -> bool:
        if self.auth_mode == "none":
            return True
        auth = headers.get("authorization", "")
        if self.auth_mode == "basic":
            if not auth.lower().startswith("basic "):
                return False
            decoded = base64.b64decode(auth.split(" ", 1)[1].strip()).decode("utf-8")
            return decoded == f"{self.username}:{self.password}"

        if self.auth_mode == "digest":
            if not auth.lower().startswith("digest "):
                return False
            params: dict[str, str] = {}
            for part in auth[7:].split(","):
                if "=" in part:
                    k, v = part.strip().split("=", 1)
                    params[k.strip()] = v.strip().strip('"')
            if params.get("username") != self.username:
                return False
            ha1 = hashlib.md5(
                f"{self.username}:{self._realm}:{self.password}".encode("utf-8")
            ).hexdigest()
            ha2 = hashlib.md5(f"{method}:{params.get('uri', '')}".encode("utf-8")).hexdigest()
            if "qop" in params:
                expected = hashlib.md5(
                    f"{ha1}:{params.get('nonce', '')}:{params.get('nc', '')}:{params.get('cnonce', '')}:{params.get('qop', '')}:{ha2}".encode("utf-8")
                ).hexdigest()
            else:
                expected = hashlib.md5(
                    f"{ha1}:{params.get('nonce', '')}:{ha2}".encode("utf-8")
                ).hexdigest()
            return params.get("response") == expected
        return False

    def _build_sdp(self) -> str:
        sprop_sps = base64.b64encode(self.sps).decode("ascii")
        sprop_pps = base64.b64encode(self.pps).decode("ascii")
        profile_id = self.sps[1:4].hex()
        return (
            "v=0\r\n"
            "o=- 0 0 IN IP4 127.0.0.1\r\n"
            "s=NVR Test Stream\r\n"
            "c=IN IP4 127.0.0.1\r\n"
            "t=0 0\r\n"
            "m=video 0 RTP/AVP 96\r\n"
            "a=rtpmap:96 H264/90000\r\n"
            f"a=fmtp:96 packetization-mode=1;profile-level-id={profile_id};sprop-parameter-sets={sprop_sps},{sprop_pps}\r\n"
            "a=control:trackID=0\r\n"
        )

    @staticmethod
    def _parse_rtsp_request(buf: bytearray) -> tuple[str, str, dict[str, str]] | None:
        idx = buf.find(b"\r\n\r\n")
        if idx == -1:
            return None
        raw = bytes(buf[:idx]).decode("utf-8", errors="replace")
        del buf[: idx + 4]
        lines = raw.split("\r\n")
        parts = lines[0].split(" ")
        method = parts[0].upper()
        uri = parts[1] if len(parts) > 1 else ""
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        return method, uri, headers

    def _send_response(
        self,
        sock: socket.socket,
        status_line: str,
        cseq: str,
        extra_headers: list[str] | None = None,
        body: bytes = b"",
    ) -> None:
        lines = [f"RTSP/1.0 {status_line}", f"CSeq: {cseq}"]
        if extra_headers:
            lines.extend(extra_headers)
        if body:
            lines.append(f"Content-Length: {len(body)}")
        resp = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8") + body
        sock.sendall(resp)

    def _handle_request(
        self,
        sock: socket.socket,
        method: str,
        uri: str,
        headers: dict[str, str],
    ) -> tuple[bool, bool]:
        """Handle one RTSP request; returns (start_playing, should_close)."""
        cseq = headers.get("cseq", "1")
        if method != "OPTIONS" and not self._check_auth(method, headers):
            if self.auth_mode == "basic":
                hdr = f'WWW-Authenticate: Basic realm="{self._realm}"'
            else:
                hdr = f'WWW-Authenticate: Digest realm="{self._realm}", nonce="{self._nonce}"'
            self._send_response(sock, "401 Unauthorized", cseq, [hdr])
            return False, False

        if method == "OPTIONS":
            self._send_response(
                sock,
                "200 OK",
                cseq,
                ["Public: OPTIONS, DESCRIBE, SETUP, PLAY, GET_PARAMETER, TEARDOWN"],
            )
            return False, False
        if method == "DESCRIBE":
            sdp = self._build_sdp().encode("utf-8")
            self._send_response(
                sock,
                "200 OK",
                cseq,
                ["Content-Type: application/sdp", f"Content-Base: {self.url}/"],
                body=sdp,
            )
            return False, False
        if method == "SETUP":
            self._send_response(
                sock,
                "200 OK",
                cseq,
                [
                    "Transport: RTP/AVP/TCP;unicast;interleaved=0-1",
                    "Session: 12345678",
                ],
            )
            return False, False
        if method == "PLAY":
            self._send_response(
                sock,
                "200 OK",
                cseq,
                ["Session: 12345678", "Range: npt=0.000-"],
            )
            return True, False
        if method == "GET_PARAMETER":
            self._send_response(sock, "200 OK", cseq, ["Session: 12345678"])
            return False, False
        if method == "TEARDOWN":
            self._send_response(sock, "200 OK", cseq, ["Session: 12345678"])
            return False, True

        self._send_response(sock, "501 Not Implemented", cseq)
        return False, False

    def _handle_client(self, sock: socket.socket, conn_idx: int) -> None:
        sock.settimeout(0.5)
        recv_buf = bytearray()
        playing = False
        seq = 1
        ts = 0
        ts_step = 90000 // self.fps
        frame_interval = 1.0 / self.fps
        frame_idx = 0
        frames_this_conn = 0

        try:
            while not self._stop.is_set():
                if not playing:
                    ready, _, _ = select.select([sock], [], [], 0.1)
                    if not ready:
                        continue
                    data = sock.recv(4096)
                    if not data:
                        break
                    recv_buf.extend(data)
                    while True:
                        parsed = self._parse_rtsp_request(recv_buf)
                        if parsed is None:
                            break
                        start_play, close_now = self._handle_request(sock, *parsed)
                        if close_now:
                            return
                        if start_play:
                            playing = True
                    continue

                # Drain any pending RTSP keepalive/teardown messages without blocking RTP.
                ready, _, _ = select.select([sock], [], [], 0.0)
                if ready:
                    data = sock.recv(4096)
                    if not data:
                        break
                    recv_buf.extend(data)
                    while True:
                        parsed = self._parse_rtsp_request(recv_buf)
                        if parsed is None:
                            break
                        _, close_now = self._handle_request(sock, *parsed)
                        if close_now:
                            return

                if (
                    self.drop_after_frames is not None
                    and conn_idx == 1
                    and frames_this_conn >= self.drop_after_frames
                ):
                    break

                nals = self.frames[frame_idx % len(self.frames)]
                rtp_pkts, seq = _packetize_h264_rtp(nals, seq, ts)
                for pkt in rtp_pkts:
                    sock.sendall(struct.pack(">BBH", 0x24, 0, len(pkt)) + pkt)
                ts = (ts + ts_step) & 0xFFFFFFFF
                frame_idx += 1
                frames_this_conn += 1
                self.frames_sent_total += 1
                time.sleep(frame_interval)
        except OSError:
            pass
        finally:
            try:
                sock.close()
            except OSError:
                pass
