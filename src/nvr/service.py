"""NVR daemon supervisor coordinating recorders, retention loop, recovery, and web UI."""

from __future__ import annotations

import logging
import signal
import threading
from pathlib import Path
from typing import Any

import uvicorn

from nvr.config import CameraConfig, NVRConfig, check_file_permissions, ensure_secure_dir, save_config
from nvr.crypto import SecretsVault
from nvr.db import Database
from nvr.live import LiveStreamHub
from nvr.logging_utils import register_secret
from nvr.recorder import CameraRecorder, recover_incomplete_segments
from nvr.retention import RetentionManager
from nvr.tls import generate_self_signed_cert
from nvr.web.app import create_app

logger = logging.getLogger("nvr.service")


class NVRService:
    """Manages recorder threads, retention scheduler, and optional HTTPS web UI."""

    def __init__(
        self,
        *,
        config: NVRConfig,
        db: Database,
        master_key: bytes,
        vault: SecretsVault | None = None,
        config_path: Path | None = None,
    ) -> None:
        self.config = config
        self.db = db
        self.master_key = master_key
        self.vault = vault
        self.config_path = config_path
        self.stop_event = threading.Event()
        self.disk_paused_event = threading.Event()
        self.live_hub = LiveStreamHub()
        self.retention = RetentionManager(config, db, self.disk_paused_event)
        self._cam_lock = threading.Lock()
        self._enable_recorder: bool = False
        self._recorders: dict[str, tuple[CameraRecorder, threading.Event]] = {}
        self._retention_thread: threading.Thread | None = None
        self._uvicorn_server: uvicorn.Server | None = None

    def _retention_loop(self) -> None:
        while not self.stop_event.wait(self.config.storage.retention_interval_sec):
            try:
                self.retention.run_once(dry_run=False)
                self.db.prune_expired_sessions()
            except Exception as exc:
                logger.error("Retention loop error: %s", exc)

    def _ensure_tls_files(self) -> tuple[str, str]:
        cert_path = self.config.resolved_tls_cert_file
        key_path = self.config.resolved_tls_key_file
        if not cert_path.exists() or not key_path.exists():
            logger.info("Generating self-signed TLS certificate at %s", cert_path)
            hostnames = ["localhost", "127.0.0.1"]
            if self.config.web.host not in ("0.0.0.0", "::", "127.0.0.1", "localhost"):
                hostnames.append(self.config.web.host)
            generate_self_signed_cert(cert_path, key_path, hostnames=hostnames)
        check_file_permissions(key_path)
        return str(cert_path), str(key_path)

    def _spawn_recorder_locked(self, cam: CameraConfig) -> None:
        cam_stop_event = threading.Event()
        rec = CameraRecorder(
            config=self.config,
            camera=cam,
            db=self.db,
            master_key=self.master_key,
            vault=self.vault,
            disk_paused_event=self.disk_paused_event,
            stop_event=cam_stop_event,
            live_hub=self.live_hub,
        )
        rec.start()
        self._recorders[cam.id] = (rec, cam_stop_event)

    def add_camera(
        self,
        camera: CameraConfig,
        username: str | None = None,
        password: str | None = None,
    ) -> CameraConfig:
        """Persist a new camera, store encrypted credentials, and hot-start its recorder."""
        with self._cam_lock:
            if any(existing.id == camera.id for existing in self.config.cameras):
                raise ValueError(f"Camera ID already exists: {camera.id}")

            if username or password:
                if self.vault is None:
                    raise ValueError("SecretsVault is required to store camera credentials")
                secret_ref = camera.secret_ref or camera.id
                self.vault.set(secret_ref, username or "", password or "")
                if username:
                    register_secret(username)
                if password:
                    register_secret(password)
                camera = camera.model_copy(update={"secret_ref": secret_ref})

            self.config.cameras.append(camera)
            self.retention._camera_map[camera.id] = camera
            if self.config_path is not None:
                save_config(self.config, self.config_path)

            if self._enable_recorder and not self.stop_event.is_set():
                if camera.enabled:
                    self._spawn_recorder_locked(camera)
                else:
                    self.db.upsert_camera_state(camera_id=camera.id, status="disabled")

            return camera

    def remove_camera(self, camera_id: str) -> bool:
        """Hot-stop a camera's recorder and remove it from config while keeping recordings."""
        with self._cam_lock:
            target = next((c for c in self.config.cameras if c.id == camera_id), None)
            if target is None:
                return False
            self.config.cameras = [c for c in self.config.cameras if c.id != camera_id]
            self.retention._camera_map.pop(camera_id, None)
            rec_entry = self._recorders.pop(camera_id, None)
            if self.config_path is not None:
                save_config(self.config, self.config_path)
            if (
                target.secret_ref is not None
                and self.vault is not None
                and not any(c.secret_ref == target.secret_ref for c in self.config.cameras)
            ):
                self.vault.delete(target.secret_ref)

        if rec_entry is not None:
            rec, cam_stop_event = rec_entry
            cam_stop_event.set()
            rec.join(timeout=10.0)
        self.db.upsert_camera_state(camera_id=camera_id, status="stopped")
        return True

    def shutdown(self) -> None:
        """Signal all components to stop cleanly and seal active segments."""
        if not self.stop_event.is_set():
            logger.info("Shutting down NVR service...")
            self.stop_event.set()
        with self._cam_lock:
            cam_events = [ev for _, ev in self._recorders.values()]
        for ev in cam_events:
            ev.set()
        if self._uvicorn_server is not None:
            self._uvicorn_server.should_exit = True

    def run(self, *, enable_web: bool = True, enable_recorder: bool = True) -> None:
        """Run the NVR service until SIGINT/SIGTERM or shutdown()."""
        ensure_secure_dir(self.config.resolved_data_dir)
        ensure_secure_dir(self.config.resolved_recordings_dir)

        recovered = recover_incomplete_segments(self.config, self.db)
        if recovered:
            logger.warning("Recovered %d incomplete segment(s) from prior run", recovered)

        self.retention.run_once(dry_run=False)

        self._retention_thread = threading.Thread(
            target=self._retention_loop,
            name="nvr-retention",
            daemon=True,
        )
        self._retention_thread.start()

        with self._cam_lock:
            self._enable_recorder = enable_recorder
            if enable_recorder:
                for cam in list(self.config.cameras):
                    if not cam.enabled:
                        self.db.upsert_camera_state(camera_id=cam.id, status="disabled")
                        continue
                    self._spawn_recorder_locked(cam)

        def _handle_sig(signum: int, frame: Any) -> None:
            self.shutdown()

        prev_int = signal.getsignal(signal.SIGINT)
        prev_term = signal.getsignal(signal.SIGTERM)
        if threading.current_thread() is threading.main_thread():
            signal.signal(signal.SIGINT, _handle_sig)
            signal.signal(signal.SIGTERM, _handle_sig)

        try:
            if enable_web and self.config.web.enabled:
                app = create_app(
                    config=self.config,
                    db=self.db,
                    master_key=self.master_key,
                    retention_manager=self.retention,
                    disk_paused_event=self.disk_paused_event,
                    live_hub=self.live_hub,
                    stop_event=self.stop_event,
                    vault=self.vault,
                    config_path=self.config_path,
                    camera_manager=self,
                )
                uv_kwargs: dict[str, Any] = {
                    "host": self.config.web.host,
                    "port": self.config.web.port,
                    "log_config": None,
                    "access_log": True,
                    "timeout_graceful_shutdown": 3,
                }
                if self.config.web.tls_enabled:
                    cert_file, key_file = self._ensure_tls_files()
                    uv_kwargs["ssl_certfile"] = cert_file
                    uv_kwargs["ssl_keyfile"] = key_file

                uv_cfg = uvicorn.Config(app, **uv_kwargs)
                self._uvicorn_server = uvicorn.Server(uv_cfg)
                self._uvicorn_server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
                scheme = "https" if self.config.web.tls_enabled else "http"
                logger.info(
                    "Web UI listening on %s://%s:%d",
                    scheme,
                    self.config.web.host,
                    self.config.web.port,
                )
                self._uvicorn_server.run()
            else:
                while not self.stop_event.wait(0.5):
                    pass
        finally:
            self.shutdown()
            with self._cam_lock:
                active_recorders = [rec for rec, _ in self._recorders.values()]
                self._enable_recorder = False
            for rec in active_recorders:
                rec.join(timeout=15.0)
            with self._cam_lock:
                self._recorders.clear()
            if self._retention_thread is not None:
                self._retention_thread.join(timeout=5.0)
            if threading.current_thread() is threading.main_thread():
                signal.signal(signal.SIGINT, prev_int)
                signal.signal(signal.SIGTERM, prev_term)
