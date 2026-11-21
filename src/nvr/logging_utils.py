"""Logging configuration with automatic scrubbing of RTSP credentials and registered secrets."""

from __future__ import annotations

import logging
import re
import threading
import traceback
from urllib.parse import quote

_RTSP_CRED_RE = re.compile(r"(rtsps?://)([^:@/\s]+):([^@/\s]+)@", re.IGNORECASE)


class SecretScrubFilter(logging.Filter):
    """Redacts RTSP credentials and registered secret values from log records."""

    def __init__(self) -> None:
        super().__init__()
        self._lock = threading.Lock()
        self._secrets: set[str] = set()

    def register_secret(self, secret: str | None) -> None:
        """Register a sensitive string (and its URL-encoded form) for log redaction."""
        if not secret:
            return
        with self._lock:
            self._secrets.add(secret)
            encoded = quote(secret, safe="")
            if encoded and encoded != secret:
                self._secrets.add(encoded)

    def scrub(self, text: str) -> str:
        """Return text with all credentials and registered secrets replaced."""
        scrubbed = _RTSP_CRED_RE.sub(r"\1***:***@", text)
        with self._lock:
            secrets = sorted(self._secrets, key=len, reverse=True)
        for secret in secrets:
            if secret in scrubbed:
                scrubbed = scrubbed.replace(secret, "***")
        return scrubbed

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
        except Exception:
            rendered = str(record.msg)
        record.msg = self.scrub(rendered)
        record.args = None

        if record.exc_info:
            formatted = "".join(traceback.format_exception(*record.exc_info)).rstrip()
            record.exc_text = self.scrub(formatted)
            record.exc_info = None
        elif record.exc_text:
            record.exc_text = self.scrub(record.exc_text)

        return True


_GLOBAL_SCRUB_FILTER = SecretScrubFilter()


def get_scrub_filter() -> SecretScrubFilter:
    """Return the process-wide SecretScrubFilter instance."""
    return _GLOBAL_SCRUB_FILTER


def register_secret(secret: str | None) -> None:
    """Register a secret globally so all log handlers redact it."""
    _GLOBAL_SCRUB_FILTER.register_secret(secret)


def attach_scrub_filter(target: logging.Logger | logging.Handler) -> None:
    """Attach the shared scrub filter to a logger or handler if not already present."""
    if _GLOBAL_SCRUB_FILTER not in target.filters:
        target.addFilter(_GLOBAL_SCRUB_FILTER)


def configure_logging(level: str = "INFO") -> None:
    """Configure root logging with credential scrubbing enabled."""
    numeric_level = getattr(logging, level.upper(), logging.INFO)
    root = logging.getLogger()
    if not root.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(
            logging.Formatter("%(asctime)s %(levelname)s [%(name)s] %(message)s")
        )
        root.addHandler(handler)
    root.setLevel(numeric_level)

    attach_scrub_filter(root)
    for handler in root.handlers:
        attach_scrub_filter(handler)

    for logger_name in ("nvr", "uvicorn", "uvicorn.error", "uvicorn.access", "libav"):
        logger = logging.getLogger(logger_name)
        attach_scrub_filter(logger)
