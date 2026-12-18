"""SQLite WAL metadata store with per-camera tamper-evident HMAC-SHA256 hash chaining."""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Literal

from nvr.config import ensure_secure_dir


def utc_now_iso() -> str:
    """Return current UTC timestamp formatted with microsecond precision."""
    return dt.datetime.now(dt.timezone.utc).isoformat()


@dataclass(frozen=True)
class SegmentRecord:
    """Metadata row for a recorded or pruned segment."""

    id: int
    segment_id: str
    camera_id: str
    seq: int
    rel_path: str
    started_at: str
    ended_at: str
    duration_sec: float
    ciphertext_size: int
    plaintext_size: int
    ciphertext_sha256: str
    plaintext_sha256: str
    encrypted: bool
    video_codec: str | None
    audio_codec: str | None
    pinned: bool
    pin_note: str | None
    has_motion: bool
    motion_events: int
    motion_score: float
    motion_timestamps: list[float]
    status: str
    pruned_at: str | None
    prev_chain_hash: str
    chain_hash: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _parse_motion_timestamps(raw: Any) -> list[float]:
    if not raw:
        return []
    try:
        parsed = json.loads(raw) if isinstance(raw, (str, bytes, bytearray)) else raw
    except (ValueError, TypeError):
        return []
    if not isinstance(parsed, list):
        return []
    return [
        float(item)
        for item in parsed
        if isinstance(item, (int, float)) and not isinstance(item, bool)
    ]


def _serialize_motion_timestamps(timestamps: list[float] | None) -> str:
    if not timestamps:
        return "[]"
    return json.dumps([float(ts) for ts in timestamps], separators=(",", ":"))


def _row_to_segment(row: sqlite3.Row) -> SegmentRecord:
    return SegmentRecord(
        id=int(row["id"]),
        segment_id=str(row["segment_id"]),
        camera_id=str(row["camera_id"]),
        seq=int(row["seq"]),
        rel_path=str(row["rel_path"]),
        started_at=str(row["started_at"]),
        ended_at=str(row["ended_at"]),
        duration_sec=float(row["duration_sec"]),
        ciphertext_size=int(row["ciphertext_size"]),
        plaintext_size=int(row["plaintext_size"]),
        ciphertext_sha256=str(row["ciphertext_sha256"]),
        plaintext_sha256=str(row["plaintext_sha256"]),
        encrypted=bool(row["encrypted"]),
        video_codec=row["video_codec"],
        audio_codec=row["audio_codec"],
        pinned=bool(row["pinned"]),
        pin_note=row["pin_note"],
        has_motion=bool(row["has_motion"]),
        motion_events=int(row["motion_events"]),
        motion_score=float(row["motion_score"]),
        motion_timestamps=_parse_motion_timestamps(row["motion_timestamps"]),
        status=str(row["status"]),
        pruned_at=row["pruned_at"],
        prev_chain_hash=str(row["prev_chain_hash"]),
        chain_hash=str(row["chain_hash"]),
    )


class Database:
    """Thread-safe SQLite WAL store for segments, hash chains, camera status, and sessions."""

    def __init__(self, db_path: Path, integrity_key: bytes) -> None:
        if len(integrity_key) != 32:
            raise ValueError("Integrity key must be 32 bytes")
        self.db_path = db_path
        self._integrity_key = integrity_key
        self._lock = threading.RLock()

        ensure_secure_dir(db_path.parent)
        self._conn = sqlite3.connect(
            str(db_path),
            timeout=10.0,
            isolation_level=None,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        self._init_schema()
        if os.name == "posix" and db_path.exists():
            os.chmod(db_path, 0o600)

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=FULL")
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.execute("PRAGMA busy_timeout=5000")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS segments (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    segment_id TEXT UNIQUE NOT NULL,
                    camera_id TEXT NOT NULL,
                    seq INTEGER NOT NULL,
                    rel_path TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    ended_at TEXT NOT NULL,
                    duration_sec REAL NOT NULL,
                    ciphertext_size INTEGER NOT NULL,
                    plaintext_size INTEGER NOT NULL,
                    ciphertext_sha256 TEXT NOT NULL,
                    plaintext_sha256 TEXT NOT NULL,
                    encrypted INTEGER NOT NULL,
                    video_codec TEXT,
                    audio_codec TEXT,
                    pinned INTEGER NOT NULL DEFAULT 0,
                    pin_note TEXT,
                    has_motion INTEGER NOT NULL DEFAULT 0,
                    motion_events INTEGER NOT NULL DEFAULT 0,
                    motion_score REAL NOT NULL DEFAULT 0.0,
                    motion_timestamps TEXT NOT NULL DEFAULT '[]',
                    status TEXT NOT NULL DEFAULT 'active',
                    pruned_at TEXT,
                    prev_chain_hash TEXT NOT NULL,
                    chain_hash TEXT NOT NULL,
                    UNIQUE(camera_id, seq)
                );

                CREATE INDEX IF NOT EXISTS idx_segments_camera_started
                    ON segments(camera_id, started_at);
                CREATE INDEX IF NOT EXISTS idx_segments_status_pinned
                    ON segments(status, pinned, started_at);

                CREATE TABLE IF NOT EXISTS camera_state (
                    camera_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    last_error TEXT,
                    last_frame_at TEXT,
                    reconnect_count INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS admin_users (
                    username TEXT PRIMARY KEY,
                    password_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS sessions (
                    token_hash TEXT PRIMARY KEY,
                    username TEXT NOT NULL,
                    csrf_token TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL
                );
                """
            )
            existing_cols = {
                str(r["name"])
                for r in self._conn.execute("PRAGMA table_info(segments)").fetchall()
            }
            migrations = [
                ("has_motion", "ALTER TABLE segments ADD COLUMN has_motion INTEGER NOT NULL DEFAULT 0"),
                ("motion_events", "ALTER TABLE segments ADD COLUMN motion_events INTEGER NOT NULL DEFAULT 0"),
                ("motion_score", "ALTER TABLE segments ADD COLUMN motion_score REAL NOT NULL DEFAULT 0.0"),
                ("motion_timestamps", "ALTER TABLE segments ADD COLUMN motion_timestamps TEXT NOT NULL DEFAULT '[]'"),
            ]
            for col_name, ddl in migrations:
                if col_name not in existing_cols:
                    self._conn.execute(ddl)
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_segments_status_motion "
                "ON segments(status, has_motion, started_at)"
            )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def compute_chain_hash(
        self,
        *,
        camera_id: str,
        seq: int,
        segment_id: str,
        started_at: str,
        ended_at: str,
        ciphertext_size: int,
        ciphertext_sha256: str,
        plaintext_sha256: str,
        prev_chain_hash: str,
    ) -> str:
        """Compute canonical HMAC-SHA256 chain link for a segment."""
        canonical = "|".join(
            [
                camera_id,
                str(seq),
                segment_id,
                started_at,
                ended_at,
                str(ciphertext_size),
                ciphertext_sha256,
                plaintext_sha256,
                prev_chain_hash,
            ]
        ).encode("utf-8")
        return hmac.new(self._integrity_key, canonical, hashlib.sha256).hexdigest()

    def add_segment(
        self,
        *,
        segment_id: str,
        camera_id: str,
        rel_path: str,
        started_at: str,
        ended_at: str,
        duration_sec: float,
        ciphertext_size: int,
        plaintext_size: int,
        ciphertext_sha256: str,
        plaintext_sha256: str,
        encrypted: bool,
        video_codec: str | None = None,
        audio_codec: str | None = None,
        has_motion: bool = False,
        motion_events: int = 0,
        motion_score: float = 0.0,
        motion_timestamps: list[float] | None = None,
        status: str = "active",
    ) -> SegmentRecord:
        """Atomically append a segment to its camera's HMAC-SHA256 hash chain."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                latest = self._conn.execute(
                    "SELECT seq, chain_hash FROM segments WHERE camera_id = ? ORDER BY seq DESC LIMIT 1",
                    (camera_id,),
                ).fetchone()
                if latest is None:
                    seq = 1
                    prev_chain_hash = "GENESIS"
                else:
                    seq = int(latest["seq"]) + 1
                    prev_chain_hash = str(latest["chain_hash"])

                chain_hash = self.compute_chain_hash(
                    camera_id=camera_id,
                    seq=seq,
                    segment_id=segment_id,
                    started_at=started_at,
                    ended_at=ended_at,
                    ciphertext_size=ciphertext_size,
                    ciphertext_sha256=ciphertext_sha256,
                    plaintext_sha256=plaintext_sha256,
                    prev_chain_hash=prev_chain_hash,
                )

                motion_ts_json = _serialize_motion_timestamps(motion_timestamps)

                self._conn.execute(
                    """
                    INSERT INTO segments (
                        segment_id, camera_id, seq, rel_path, started_at, ended_at,
                        duration_sec, ciphertext_size, plaintext_size,
                        ciphertext_sha256, plaintext_sha256, encrypted,
                        video_codec, audio_codec, pinned, pin_note,
                        has_motion, motion_events, motion_score, motion_timestamps, status,
                        pruned_at, prev_chain_hash, chain_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, ?, ?, ?, ?, ?, NULL, ?, ?)
                    """,
                    (
                        segment_id,
                        camera_id,
                        seq,
                        rel_path,
                        started_at,
                        ended_at,
                        duration_sec,
                        ciphertext_size,
                        plaintext_size,
                        ciphertext_sha256,
                        plaintext_sha256,
                        1 if encrypted else 0,
                        video_codec,
                        audio_codec,
                        1 if has_motion else 0,
                        int(motion_events),
                        float(motion_score),
                        motion_ts_json,
                        status,
                        prev_chain_hash,
                        chain_hash,
                    ),
                )
                row = self._conn.execute(
                    "SELECT * FROM segments WHERE segment_id = ?",
                    (segment_id,),
                ).fetchone()
                self._conn.execute("COMMIT")
                assert row is not None
                return _row_to_segment(row)
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def get_segment(self, segment_id: str) -> SegmentRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM segments WHERE segment_id = ?",
                (segment_id,),
            ).fetchone()
            return _row_to_segment(row) if row else None

    @staticmethod
    def _build_segment_where(
        *,
        camera_id: str | None = None,
        status: str | None = None,
        statuses: tuple[str, ...] | None = None,
        pinned: bool | None = None,
        has_motion: bool | None = None,
        older_than: str | None = None,
        since: str | None = None,
        until: str | None = None,
    ) -> tuple[str, list[Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if camera_id is not None:
            clauses.append("camera_id = ?")
            params.append(camera_id)
        if status is not None:
            clauses.append("status = ?")
            params.append(status)
        if statuses is not None:
            if statuses:
                placeholders = ",".join("?" for _ in statuses)
                clauses.append(f"status IN ({placeholders})")
                params.extend(statuses)
            else:
                clauses.append("1 = 0")
        if pinned is not None:
            clauses.append("pinned = ?")
            params.append(1 if pinned else 0)
        if has_motion is not None:
            clauses.append("has_motion = ?")
            params.append(1 if has_motion else 0)
        if older_than is not None:
            clauses.append("ended_at < ?")
            params.append(older_than)
        if since is not None:
            clauses.append("started_at >= ?")
            params.append(since)
        if until is not None:
            clauses.append("started_at <= ?")
            params.append(until)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        return where_sql, params

    def list_segments(
        self,
        *,
        camera_id: str | None = None,
        status: str | None = None,
        statuses: tuple[str, ...] | None = None,
        pinned: bool | None = None,
        has_motion: bool | None = None,
        older_than: str | None = None,
        since: str | None = None,
        until: str | None = None,
        limit: int = 100,
        offset: int = 0,
        order: Literal["asc", "desc"] = "desc",
    ) -> list[SegmentRecord]:
        where_sql, params = self._build_segment_where(
            camera_id=camera_id,
            status=status,
            statuses=statuses,
            pinned=pinned,
            has_motion=has_motion,
            older_than=older_than,
            since=since,
            until=until,
        )
        order_sql = "ASC" if order == "asc" else "DESC"
        sql = f"SELECT * FROM segments {where_sql} ORDER BY started_at {order_sql}, id {order_sql} LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
            return [_row_to_segment(r) for r in rows]

    def count_segments(
        self,
        *,
        camera_id: str | None = None,
        status: str | None = None,
        statuses: tuple[str, ...] | None = None,
        pinned: bool | None = None,
        has_motion: bool | None = None,
        older_than: str | None = None,
        since: str | None = None,
        until: str | None = None,
    ) -> int:
        where_sql, params = self._build_segment_where(
            camera_id=camera_id,
            status=status,
            statuses=statuses,
            pinned=pinned,
            has_motion=has_motion,
            older_than=older_than,
            since=since,
            until=until,
        )
        sql = f"SELECT COUNT(*) AS cnt FROM segments {where_sql}"

        with self._lock:
            row = self._conn.execute(sql, params).fetchone()
            return int(row["cnt"]) if row is not None else 0

    def list_unpinned_prunable(self, camera_id: str | None = None) -> list[SegmentRecord]:
        """Return oldest unpinned active/incomplete segments eligible for pruning."""
        return self.list_segments(
            camera_id=camera_id,
            statuses=("active", "incomplete"),
            pinned=False,
            limit=1_000_000,
            offset=0,
            order="asc",
        )

    def mark_pruned(self, segment_id: str, pruned_at: str | None = None) -> bool:
        """Transition a segment to pruned tombstone status without altering hash-chain fields."""
        ts = pruned_at or utc_now_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(
                    "UPDATE segments SET status = 'pruned', pruned_at = ? WHERE segment_id = ? AND status != 'pruned'",
                    (ts, segment_id),
                )
                self._conn.execute("COMMIT")
                return cur.rowcount > 0
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def set_pin(
        self, segment_id: str, pinned: bool, note: str | None = None
    ) -> SegmentRecord | None:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(
                    "UPDATE segments SET pinned = ?, pin_note = ? WHERE segment_id = ? AND status != 'pruned'",
                    (1 if pinned else 0, note if pinned else None, segment_id),
                )
                if cur.rowcount == 0:
                    self._conn.execute("ROLLBACK")
                    return None
                row = self._conn.execute(
                    "SELECT * FROM segments WHERE segment_id = ?",
                    (segment_id,),
                ).fetchone()
                self._conn.execute("COMMIT")
                return _row_to_segment(row) if row else None
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def update_segment_motion(
        self,
        segment_id: str,
        *,
        has_motion: bool,
        motion_events: int,
        motion_score: float,
        motion_timestamps: list[float] | None = None,
    ) -> bool:
        """Update motion summary columns without modifying hash-chain fields."""
        motion_ts_json = _serialize_motion_timestamps(motion_timestamps)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(
                    """
                    UPDATE segments
                    SET has_motion = ?, motion_events = ?, motion_score = ?, motion_timestamps = ?
                    WHERE segment_id = ?
                    """,
                    (
                        1 if has_motion else 0,
                        int(motion_events),
                        float(motion_score),
                        motion_ts_json,
                        segment_id,
                    ),
                )
                self._conn.execute("COMMIT")
                return cur.rowcount > 0
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def get_camera_chain(self, camera_id: str) -> list[SegmentRecord]:
        """Return all segments for camera_id (including pruned tombstones) ordered by seq."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM segments WHERE camera_id = ? ORDER BY seq ASC",
                (camera_id,),
            ).fetchall()
            return [_row_to_segment(r) for r in rows]

    def list_chain_camera_ids(self) -> list[str]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT DISTINCT camera_id FROM segments ORDER BY camera_id ASC"
            ).fetchall()
            return [str(r["camera_id"]) for r in rows]

    def get_active_rel_paths(self) -> set[str]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT rel_path FROM segments WHERE status IN ('active', 'incomplete')"
            ).fetchall()
            return {str(r["rel_path"]) for r in rows}

    def get_storage_stats(self) -> dict[str, Any]:
        with self._lock:
            totals = self._conn.execute(
                """
                SELECT
                    COUNT(*) FILTER (WHERE status IN ('active', 'incomplete')) AS active_count,
                    COUNT(*) FILTER (WHERE status = 'pruned') AS pruned_count,
                    COUNT(*) FILTER (WHERE status = 'incomplete') AS incomplete_count,
                    COUNT(*) FILTER (WHERE status IN ('active', 'incomplete') AND pinned = 1) AS pinned_count,
                    COUNT(*) FILTER (WHERE status IN ('active', 'incomplete') AND has_motion = 1) AS motion_count,
                    COALESCE(SUM(ciphertext_size) FILTER (WHERE status IN ('active', 'incomplete')), 0) AS total_bytes,
                    COALESCE(SUM(ciphertext_size) FILTER (WHERE status IN ('active', 'incomplete') AND pinned = 1), 0) AS pinned_bytes
                FROM segments
                """
            ).fetchone()
            per_cam_rows = self._conn.execute(
                """
                SELECT
                    camera_id,
                    COUNT(*) AS segment_count,
                    COALESCE(SUM(ciphertext_size), 0) AS total_bytes,
                    COALESCE(SUM(duration_sec), 0.0) AS total_duration_sec,
                    COUNT(*) FILTER (WHERE pinned = 1) AS pinned_count,
                    COUNT(*) FILTER (WHERE has_motion = 1) AS motion_count
                FROM segments
                WHERE status IN ('active', 'incomplete')
                GROUP BY camera_id
                ORDER BY camera_id ASC
                """
            ).fetchall()
            return {
                "active_count": int(totals["active_count"]),
                "pruned_count": int(totals["pruned_count"]),
                "incomplete_count": int(totals["incomplete_count"]),
                "pinned_count": int(totals["pinned_count"]),
                "motion_count": int(totals["motion_count"]),
                "total_bytes": int(totals["total_bytes"]),
                "pinned_bytes": int(totals["pinned_bytes"]),
                "by_camera": {
                    str(r["camera_id"]): {
                        "segment_count": int(r["segment_count"]),
                        "total_bytes": int(r["total_bytes"]),
                        "total_duration_sec": float(r["total_duration_sec"]),
                        "pinned_count": int(r["pinned_count"]),
                        "motion_count": int(r["motion_count"]),
                    }
                    for r in per_cam_rows
                },
            }

    def upsert_camera_state(
        self,
        *,
        camera_id: str,
        status: str,
        last_error: str | None = None,
        last_frame_at: str | None = None,
        reconnect_count: int = 0,
    ) -> None:
        now = utc_now_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    """
                    INSERT INTO camera_state (
                        camera_id, status, last_error, last_frame_at, reconnect_count, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(camera_id) DO UPDATE SET
                        status = excluded.status,
                        last_error = excluded.last_error,
                        last_frame_at = COALESCE(excluded.last_frame_at, camera_state.last_frame_at),
                        reconnect_count = excluded.reconnect_count,
                        updated_at = excluded.updated_at
                    """,
                    (camera_id, status, last_error, last_frame_at, reconnect_count, now),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def list_camera_states(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM camera_state ORDER BY camera_id ASC"
            ).fetchall()
            return [dict(r) for r in rows]

    def upsert_admin_user(self, username: str, password_hash: str) -> None:
        now = utc_now_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    """
                    INSERT INTO admin_users (username, password_hash, created_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(username) DO UPDATE SET password_hash = excluded.password_hash
                    """,
                    (username, password_hash, now),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def get_admin_user(self, username: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT username, password_hash, created_at FROM admin_users WHERE username = ?",
                (username,),
            ).fetchone()
            return dict(row) if row else None

    @staticmethod
    def _hash_session_token(raw_token: str) -> str:
        return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

    def create_session(self, username: str, ttl_hours: int) -> tuple[str, str]:
        raw_token = secrets.token_urlsafe(32)
        csrf_token = secrets.token_urlsafe(24)
        token_hash = self._hash_session_token(raw_token)
        now = dt.datetime.now(dt.timezone.utc)
        expires = now + dt.timedelta(hours=ttl_hours)

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    "DELETE FROM sessions WHERE expires_at <= ?",
                    (now.isoformat(),),
                )
                self._conn.execute(
                    """
                    INSERT INTO sessions (token_hash, username, csrf_token, created_at, expires_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (token_hash, username, csrf_token, now.isoformat(), expires.isoformat()),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return raw_token, csrf_token

    def get_session(self, raw_token: str) -> dict[str, Any] | None:
        token_hash = self._hash_session_token(raw_token)
        now = dt.datetime.now(dt.timezone.utc)
        with self._lock:
            row = self._conn.execute(
                "SELECT token_hash, username, csrf_token, created_at, expires_at FROM sessions WHERE token_hash = ?",
                (token_hash,),
            ).fetchone()
            if row is None:
                return None
            expires_at = dt.datetime.fromisoformat(str(row["expires_at"]))
            if expires_at <= now:
                self._conn.execute("BEGIN IMMEDIATE")
                try:
                    self._conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
                    self._conn.execute("COMMIT")
                except Exception:
                    self._conn.execute("ROLLBACK")
                return None
            return dict(row)

    def delete_session(self, raw_token: str) -> None:
        token_hash = self._hash_session_token(raw_token)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def prune_expired_sessions(self) -> int:
        now_iso = utc_now_iso()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now_iso,))
                self._conn.execute("COMMIT")
                return cur.rowcount
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
