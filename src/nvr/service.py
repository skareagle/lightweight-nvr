"""NVR daemon supervisor coordinating recorders, retention loop, recovery, and web UI."""

from __future__ import annotations

import logging
import signal
import threading
from typing import Any

import uvicorn

from nvr.config import NVRConfig, check_file_permissions, ensure_secure_dir
from nvr.crypto import SecretsVault
from nvr.db import Database
from nvr.live import LiveStreamHub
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
    ) -> None:
        self.config = config
        self.db = db
        self.master_key = master_key
        self.vault = vault
        self.stop_event = threading.Event()
        self.disk_paused_event = threading.Event()
        self.live_hub = LiveStreamHub()
        self.retention = RetentionManager(config, db, self.disk_paused_event)
        self._recorders: list[CameraRecorder] = []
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

    def shutdown(self) -> None:
        """Signal all components to stop cleanly and seal active segments."""
        if not self.stop_event.is_set():
            logger.info("Shutting down NVR service...")
            self.stop_event.set()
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

        if enable_recorder:
            for cam in self.config.cameras:
                if not cam.enabled:
                    self.db.upsert_camera_state(camera_id=cam.id, status="disabled")
                    continue
                rec = CameraRecorder(
                    config=self.config,
                    camera=cam,
                    db=self.db,
                    master_key=self.master_key,
                    vault=self.vault,
                    disk_paused_event=self.disk_paused_event,
                    stop_event=self.stop_event,
                    live_hub=self.live_hub,
                )
                rec.start()
                self._recorders.append(rec)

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
            for rec in self._recorders:
                rec.join(timeout=15.0)
            if self._retention_thread is not None:
                self._retention_thread.join(timeout=5.0)
            if threading.current_thread() is threading.main_thread():
                signal.signal(signal.SIGINT, prev_int)
                signal.signal(signal.SIGTERM, prev_term)
