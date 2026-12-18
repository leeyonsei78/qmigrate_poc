"""Runtime air-gap guard: blocks and counts every outbound network attempt.

The PoC runs in a financial air-gapped (on-premise) environment. To prove that
the pipeline makes zero external calls, ``run_demo.py`` installs this guard for
the whole run. Any attempt to open a socket, resolve DNS or connect raises
``NetworkBlockedError`` and is counted (the expected count is 0).

This module is the ONLY PoC module allowed to import ``socket``; the static
offline audit (``tools/offline_audit.py``) whitelists it for that reason.
"""
from __future__ import annotations

import datetime as dt
import functools
import socket
from typing import Any

BLOCKED_APIS = (
    "socket.socket.connect",
    "socket.socket.connect_ex",
    "socket.socket.sendto",
    "socket.create_connection",
    "socket.getaddrinfo",
    "socket.gethostbyname",
)

_active_guard: "OfflineGuard | None" = None


class NetworkBlockedError(OSError):
    """Raised when anything tries to touch the network while the guard is active."""


class OfflineGuard:
    """Context manager that monkeypatches socket entry points to fail closed."""

    def __init__(self) -> None:
        self.attempts: list[dict[str, Any]] = []
        self._saved: dict[str, Any] = {}
        self._depth = 0
        self._nested = False
        self.installed = False

    # ---- lifecycle -------------------------------------------------------
    @classmethod
    def current(cls) -> "OfflineGuard | None":
        return _active_guard

    def _record(self, api: str, target: Any) -> None:
        self.attempts.append(
            {
                "ts": dt.datetime.now(dt.timezone.utc).isoformat(),
                "api": api,
                "target": str(target)[:160],
            }
        )

    def _blocked(self, api: str, target: Any):
        self._record(api, target)
        raise NetworkBlockedError(f"network blocked by air-gap guard: {api} {str(target)[:80]}")

    def install(self) -> "OfflineGuard":
        global _active_guard
        if _active_guard is not None:
            _active_guard._depth += 1
            self._nested = True
            return _active_guard
        assert not self.installed
        guard = self

        self._saved = {
            "socket.connect": socket.socket.connect,
            "socket.connect_ex": socket.socket.connect_ex,
            "socket.sendto": socket.socket.sendto,
            "socket.create_connection": socket.create_connection,
            "socket.getaddrinfo": socket.getaddrinfo,
            "socket.gethostbyname": socket.gethostbyname,
        }

        def connect(sock_self, address):  # noqa: ANN001
            return guard._blocked("socket.socket.connect", address)

        def connect_ex(sock_self, address):  # noqa: ANN001
            return guard._blocked("socket.socket.connect_ex", address)

        def sendto(sock_self, data, *args):  # noqa: ANN001
            return guard._blocked("socket.socket.sendto", args[-1] if args else "")

        def create_connection(address, *args, **kwargs):  # noqa: ANN001
            return guard._blocked("socket.create_connection", address)

        def getaddrinfo(host, *args, **kwargs):  # noqa: ANN001
            return guard._blocked("socket.getaddrinfo", host)

        def gethostbyname(host):  # noqa: ANN001
            return guard._blocked("socket.gethostbyname", host)

        socket.socket.connect = connect
        socket.socket.connect_ex = connect_ex
        socket.socket.sendto = sendto
        socket.create_connection = create_connection
        socket.getaddrinfo = getaddrinfo
        socket.gethostbyname = gethostbyname
        self.installed = True
        self._depth = 1
        _active_guard = self
        return self

    def uninstall(self) -> None:
        global _active_guard
        if self._nested:
            self._nested = False
            if _active_guard is not None:
                _active_guard._depth = max(0, _active_guard._depth - 1)
            return
        if not self.installed:
            return
        socket.socket.connect = self._saved["socket.connect"]
        socket.socket.connect_ex = self._saved["socket.connect_ex"]
        socket.socket.sendto = self._saved["socket.sendto"]
        socket.create_connection = self._saved["socket.create_connection"]
        socket.getaddrinfo = self._saved["socket.getaddrinfo"]
        socket.gethostbyname = self._saved["socket.gethostbyname"]
        self.installed = False
        if _active_guard is self:
            _active_guard = None

    def __enter__(self) -> "OfflineGuard":
        return self.install()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.uninstall()

    # ---- evidence --------------------------------------------------------
    @property
    def attempt_count(self) -> int:
        return len(self.attempts)

    def summary(self) -> dict[str, Any]:
        return {
            "enforced": True,
            "blocked_apis": list(BLOCKED_APIS),
            "network_attempts_blocked": len(self.attempts),
            "network_attempts": list(self.attempts),
        }


def run_offline(fn):
    """Decorator: run a callable inside a fresh/reused OfflineGuard."""

    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        guard = OfflineGuard.current() or OfflineGuard()
        with guard:
            return fn(*args, **kwargs)

    return wrapper
