import os
import time
from pathlib import Path

import pytest

from pwcheck.cache import RangeCache, default_cache_dir


def test_roundtrip(tmp_path: Path) -> None:
    cache = RangeCache(tmp_path)
    assert cache.get("ABCDE") is None

    cache.set("abcde", "SUFFIX:1\r\n")
    assert cache.get("ABCDE") == "SUFFIX:1\r\n"
    assert [p.name for p in tmp_path.iterdir()] == ["ABCDE.txt"]


def test_expired_entries_are_ignored(tmp_path: Path) -> None:
    cache = RangeCache(tmp_path, ttl=60)
    cache.set("ABCDE", "SUFFIX:1")

    old = time.time() - 120
    os.utime(tmp_path / "ABCDE.txt", (old, old))
    assert cache.get("ABCDE") is None


def test_unwritable_cache_does_not_raise(tmp_path: Path) -> None:
    blocker = tmp_path / "not-a-directory"
    blocker.write_text("")
    cache = RangeCache(blocker / "cache")

    cache.set("ABCDE", "SUFFIX:1")  # must not raise
    assert cache.get("ABCDE") is None


def test_default_cache_dir_respects_environment(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    assert default_cache_dir() == tmp_path / "pwcheck"
