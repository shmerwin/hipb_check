"""Optional on-disk cache for Pwned Passwords range responses.

Only API *responses* are stored, keyed by the 5-character hash prefix that is
sent to the API anyway. Passwords and full hashes are never written to disk.
The file names still reveal which prefixes were looked up, which is why the
cache is opt-in.
"""

from __future__ import annotations

import os
import tempfile
import time
from pathlib import Path

DEFAULT_TTL = 24 * 60 * 60  # one day; the dataset changes rarely


def default_cache_dir() -> Path:
    """Return the per-user cache directory (``%LOCALAPPDATA%`` or ``$XDG_CACHE_HOME``)."""
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
    else:
        base = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache"))
    return base / "pwcheck"


class RangeCache:
    """Store range responses as ``<directory>/<PREFIX>.txt`` with a time-to-live."""

    def __init__(self, directory: Path, ttl: float = DEFAULT_TTL) -> None:
        self.directory = directory
        self.ttl = ttl

    def _path(self, prefix: str) -> Path:
        return self.directory / f"{prefix.upper()}.txt"

    def get(self, prefix: str) -> str | None:
        """Return the cached body, or ``None`` if it is missing or older than the TTL."""
        path = self._path(prefix)
        try:
            if time.time() - path.stat().st_mtime > self.ttl:
                return None
            return path.read_bytes().decode("utf-8")
        except (OSError, UnicodeDecodeError):
            return None

    def set(self, prefix: str, body: str) -> None:
        """Write ``body`` atomically (temp file + rename). I/O errors are ignored."""
        try:
            self.directory.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(dir=self.directory, suffix=".tmp")
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as tmp:
                tmp.write(body)
            os.replace(tmp_name, self._path(prefix))
        except OSError:
            # A broken cache must never break the actual check.
            return
