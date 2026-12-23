"""Unit tests for the Unix RSS unit handling in ``scripts/bench_10k.py``.

Linux reports ``ru_maxrss`` in KiB while macOS reports bytes.  The helper
must normalise both to MiB (and must not report a 1024x-too-small value).
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import SimpleNamespace


def _load_bench_module():
    poc_dir = Path(__file__).resolve().parents[1]
    if str(poc_dir) not in sys.path:
        sys.path.insert(0, str(poc_dir))
    path = poc_dir / "scripts" / "bench_10k.py"
    spec = importlib.util.spec_from_file_location("bench_10k_under_test", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class _FakeResource:
    RUSAGE_SELF = 0

    def __init__(self, value: int) -> None:
        self._value = value

    def getrusage(self, who: int):  # noqa: ARG002 - mimics resource.getrusage
        return SimpleNamespace(ru_maxrss=self._value)


def _rss_for(monkeypatch, system: str, raw_value: int) -> float:
    bench = _load_bench_module()
    monkeypatch.setattr(bench, "platform", SimpleNamespace(system=lambda: system))
    monkeypatch.setattr(bench, "resource", _FakeResource(raw_value))
    return bench._rss_mb()


def test_unix_rss_is_normalised_to_mib(monkeypatch):
    # 102,400 KiB on Linux == 100 MiB
    assert _rss_for(monkeypatch, "Linux", 102_400) == 100.0
    # 104,857,600 bytes on macOS == 100 MiB
    assert _rss_for(monkeypatch, "Darwin", 104_857_600) == 100.0
