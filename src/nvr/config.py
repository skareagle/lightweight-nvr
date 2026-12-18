"""Configuration models, secure file permission helpers, and TOML I/O."""

from __future__ import annotations

import os
import re
import stat
import tempfile
import tomllib
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

import tomli_w
from pydantic import BaseModel, Field, field_validator, model_validator

CAMERA_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")


def ensure_secure_dir(path: Path) -> Path:
    """Create directory if needed and enforce owner-only 0700 permissions."""
    path.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(path, 0o700)
    return path


def check_file_permissions(path: Path) -> None:
    """Raise PermissionError if a sensitive file is readable/writable by group or others."""
    if os.name != "posix" or not path.exists():
        return
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & 0o077:
        raise PermissionError(
            f"Insecure permissions on {path}: expected 0600, found {oct(mode)}"
        )


def atomic_write_bytes(path: Path, data: bytes, mode: int = 0o600) -> None:
    """Atomically write bytes to path with strict permissions."""
    ensure_secure_dir(path.parent)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    tmp_path = Path(tmp_name)
    try:
        if os.name == "posix":
            os.fchmod(fd, mode)
        try:
            view = memoryview(data)
            written = 0
            while written < len(view):
                written += os.write(fd, view[written:])
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_path, path)
        if os.name == "posix":
            os.chmod(path, mode)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


class CameraConfig(BaseModel):
    """Configuration for a single RTSP camera."""

    id: str
    name: str
    rtsp_url: str
    secret_ref: str | None = None
    enabled: bool = True
    rtsp_transport: Literal["tcp", "udp"] = "tcp"
    io_timeout_sec: float = Field(default=10.0, gt=0.0, le=300.0)
    segment_seconds: int = Field(default=300, ge=2, le=86400)
    audio_mode: Literal["copy", "aac", "none"] = "copy"
    motion_detection: bool = True
    motion_min_area: float = Field(default=0.01, gt=0.0, le=1.0)
    motion_pixel_delta: int = Field(default=22, ge=1, le=255)
    max_age_days: float | None = Field(default=None, gt=0.0)
    max_storage_gb: float | None = Field(default=None, gt=0.0)

    @field_validator("id")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        if not CAMERA_ID_RE.match(value):
            raise ValueError(
                "Camera id must match ^[a-zA-Z0-9_-]{1,64}$"
            )
        return value

    @field_validator("rtsp_url")
    @classmethod
    def _validate_rtsp_url(cls, value: str) -> str:
        parsed = urlsplit(value)
        if parsed.scheme.lower() not in {"rtsp", "rtsps"}:
            raise ValueError("rtsp_url scheme must be rtsp:// or rtsps://")
        if not parsed.hostname:
            raise ValueError("rtsp_url must contain a valid hostname")
        if parsed.username or parsed.password:
            raise ValueError(
                "Do not embed RTSP credentials in rtsp_url; use secret_ref with "
                "`nvr secret set` or NVR_CAM_<ID>_USER / NVR_CAM_<ID>_PASS"
            )
        return value


class StorageConfig(BaseModel):
    """Storage and rolling retention settings."""

    data_dir: Path = Path("./nvr-data")
    recordings_dir: Path | None = None
    encrypt: bool = True
    chunk_size: int = Field(default=65536, ge=4096, le=1048576)
    default_max_age_days: float = Field(default=14.0, gt=0.0)
    default_max_camera_gb: float = Field(default=50.0, gt=0.0)
    max_total_gb: float = Field(default=200.0, gt=0.0)
    min_free_gb: float = Field(default=5.0, ge=0.0)
    retention_interval_sec: int = Field(default=60, ge=5)


class SecurityConfig(BaseModel):
    """Key management and authentication settings."""

    master_key_file: Path | None = None
    secrets_file: Path | None = None
    session_ttl_hours: int = Field(default=24, ge=1, le=720)
    login_rate_limit_attempts: int = Field(default=5, ge=1, le=100)
    login_rate_limit_window_sec: int = Field(default=60, ge=1, le=3600)


class WebConfig(BaseModel):
    """Local web server and TLS settings."""

    enabled: bool = True
    host: str = "127.0.0.1"
    port: int = Field(default=8443, ge=1, le=65535)
    tls_enabled: bool = True
    tls_cert_file: Path | None = None
    tls_key_file: Path | None = None


class NVRConfig(BaseModel):
    """Top-level NVR configuration."""

    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    storage: StorageConfig = Field(default_factory=StorageConfig)
    security: SecurityConfig = Field(default_factory=SecurityConfig)
    web: WebConfig = Field(default_factory=WebConfig)
    cameras: list[CameraConfig] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_unique_cameras(self) -> NVRConfig:
        seen: set[str] = set()
        for cam in self.cameras:
            if cam.id in seen:
                raise ValueError(f"Duplicate camera id: {cam.id}")
            seen.add(cam.id)
        return self

    @property
    def resolved_data_dir(self) -> Path:
        return self.storage.data_dir

    @property
    def resolved_recordings_dir(self) -> Path:
        return self.storage.recordings_dir or (self.storage.data_dir / "recordings")

    @property
    def resolved_db_path(self) -> Path:
        return self.storage.data_dir / "nvr.db"

    @property
    def resolved_master_key_file(self) -> Path:
        return self.security.master_key_file or (self.storage.data_dir / "master.key")

    @property
    def resolved_secrets_file(self) -> Path:
        return self.security.secrets_file or (self.storage.data_dir / "secrets.enc")

    @property
    def resolved_tls_cert_file(self) -> Path:
        return self.web.tls_cert_file or (self.storage.data_dir / "cert.pem")

    @property
    def resolved_tls_key_file(self) -> Path:
        return self.web.tls_key_file or (self.storage.data_dir / "key.pem")


def _resolve_relative_path(path: Path | None, base_dir: Path) -> Path | None:
    if path is None:
        return None
    if path.is_absolute():
        return path
    return (base_dir / path).resolve()


def load_config(path: Path) -> NVRConfig:
    """Load and validate an NVRConfig from a TOML file."""
    resolved_path = path.resolve()
    with resolved_path.open("rb") as fp:
        raw = tomllib.load(fp)
    cfg = NVRConfig.model_validate(raw)
    base_dir = resolved_path.parent
    cfg.storage.data_dir = _resolve_relative_path(cfg.storage.data_dir, base_dir)  # type: ignore[assignment]
    cfg.storage.recordings_dir = _resolve_relative_path(cfg.storage.recordings_dir, base_dir)
    cfg.security.master_key_file = _resolve_relative_path(cfg.security.master_key_file, base_dir)
    cfg.security.secrets_file = _resolve_relative_path(cfg.security.secrets_file, base_dir)
    cfg.web.tls_cert_file = _resolve_relative_path(cfg.web.tls_cert_file, base_dir)
    cfg.web.tls_key_file = _resolve_relative_path(cfg.web.tls_key_file, base_dir)
    return cfg


def _serialize_value(value: Any) -> Any:
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, dict):
        return {k: _serialize_value(v) for k, v in value.items() if v is not None}
    if isinstance(value, list):
        return [_serialize_value(v) for v in value]
    return value


def save_config(config: NVRConfig, path: Path) -> None:
    """Atomically write NVRConfig to TOML with 0600 permissions."""
    payload = _serialize_value(config.model_dump(mode="python"))
    toml_bytes = tomli_w.dumps(payload).encode("utf-8")
    atomic_write_bytes(path, toml_bytes, mode=0o600)
