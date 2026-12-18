"""Best-effort memory zeroization helpers for secret buffers.

Python ``bytes`` objects are immutable and cannot be wiped. Secret material in
this PoC is therefore held in mutable ``bytearray`` buffers and overwritten
with zeros as soon as it is no longer needed.

Limitation (documented, not hidden): opaque key objects owned by
``cryptography``/OpenSSL cannot be zeroized from Python. The SDK keeps their
lifetime as short as possible and works on ``bytearray`` copies of raw secrets.
"""
from __future__ import annotations

import ctypes
from contextlib import contextmanager
from typing import Iterator


def zeroize(buf: bytearray | memoryview | None) -> None:
    """Overwrite a mutable buffer in place with zeros (memset, not optimized away)."""
    if buf is None:
        return
    if isinstance(buf, memoryview):
        mv = buf.cast("B")
        if mv.readonly:
            raise TypeError("cannot zeroize a read-only memoryview")
        for i in range(mv.nbytes):
            mv[i] = 0
        return
    if not isinstance(buf, bytearray):
        raise TypeError("zeroize() needs a bytearray or writable memoryview")
    n = len(buf)
    if n:
        addr = ctypes.addressof(ctypes.c_char.from_buffer(buf))
        ctypes.memset(addr, 0, n)


def secret(data: bytes | bytearray) -> bytearray:
    """Copy secret bytes into a mutable zeroizable buffer."""
    return bytearray(data)


@contextmanager
def secret_buffer(data: bytes | bytearray) -> Iterator[bytearray]:
    """Context manager: yields a bytearray copy and zeroizes it on exit."""
    buf = bytearray(data)
    try:
        yield buf
    finally:
        zeroize(buf)


def is_zeroized(buf: bytearray) -> bool:
    return all(b == 0 for b in buf)
