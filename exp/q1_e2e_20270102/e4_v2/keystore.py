#!/usr/bin/env python3
"""A real SoftHSM2-backed TCP keystore used by E4v2."""
from __future__ import annotations

import base64
import os
import secrets
import shutil
import socketserver
import subprocess
import threading
from pathlib import Path

import pkcs11
from pkcs11 import Attribute, KeyType, Mechanism


ROOT = Path("/tmp/q1e4v2-softhsm")
TOKEN_DIR = ROOT / "tokens"
CONF = ROOT / "softhsm2.conf"
MODULE = "/usr/lib/softhsm/libsofthsm2.so"
TOKEN_LABEL = "q1e4v2"
USER_PIN = "1234"
SO_PIN = "12345678"
ACTIVE_FILE = ROOT / "active-label"
LOCK = threading.Lock()


def initialise_token() -> None:
    TOKEN_DIR.mkdir(parents=True, exist_ok=True)
    CONF.write_text(
        f"directories.tokendir = {TOKEN_DIR}\nobjectstore.backend = file\nlog.level = ERROR\n",
        encoding="utf-8",
    )
    os.environ["SOFTHSM2_CONF"] = str(CONF)
    util = shutil.which("softhsm2-util")
    if not util or not Path(MODULE).exists():
        raise RuntimeError("SoftHSM2 utility or PKCS#11 module is unavailable")
    library = pkcs11.lib(MODULE)
    tokens = list(library.get_tokens(token_label=TOKEN_LABEL))
    if not tokens:
        proc = subprocess.run(
            [util, "--module", MODULE, "--init-token", "--free", "--label", TOKEN_LABEL,
             "--pin", USER_PIN, "--so-pin", SO_PIN],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False,
        )
        if proc.returncode:
            raise RuntimeError(f"softhsm2-util failed: {proc.stderr.strip() or proc.stdout.strip()}")
    token = None
    for _ in range(20):
        matching = list(library.get_tokens(token_label=TOKEN_LABEL))
        if matching:
            token = matching[0]
            break
        all_tokens = list(library.get_tokens())
        if all_tokens:
            token = all_tokens[0]
            break
    if token is None:
        raise RuntimeError("SoftHSM2 token was not visible after initialization")
    with token.open(user_pin=USER_PIN, rw=True) as session:
        labels = [str(obj[Attribute.LABEL]) for obj in session.get_objects({Attribute.LABEL: "q1e4v2-kek-v1"})]
        if not labels:
            session.generate_key(
                KeyType.AES,
                key_length=256,
                label="q1e4v2-kek-v1",
                store=True,
                template={
                    Attribute.SENSITIVE: True,
                    Attribute.EXTRACTABLE: False,
                    Attribute.ENCRYPT: True,
                    Attribute.DECRYPT: True,
                },
            )
    if not ACTIVE_FILE.exists():
        ACTIVE_FILE.write_text("q1e4v2-kek-v1", encoding="ascii")


def active_key(session, requested_label: str | None = None):
    label = requested_label or ACTIVE_FILE.read_text(encoding="ascii").strip()
    objects = list(session.get_objects({Attribute.LABEL: label, Attribute.CLASS: 4}))
    if not objects:
        raise RuntimeError(f"active SoftHSM2 key is missing: {label}")
    return objects[0], label


def crypt(command: str) -> str:
    parts = command.split(" ", 1)
    op = parts[0]
    argument = parts[1] if len(parts) == 2 else ""
    library = pkcs11.lib(MODULE)
    token = list(library.get_tokens(token_label=TOKEN_LABEL))[0]
    with token.open(user_pin=USER_PIN, rw=True) as session:
        if op == "DEC" and " " in argument:
            encoded, requested_label = argument.split(" ", 1)
        else:
            encoded, requested_label = argument, None
        key, label = active_key(session, requested_label)
        if op == "ENC":
            plain = argument.encode("utf-8")
            nonce = secrets.token_bytes(16)
            cipher = key.encrypt(plain, mechanism=Mechanism.AES_CBC_PAD, mechanism_param=nonce)
            return "ENC " + base64.b64encode(nonce + cipher).decode("ascii") + " " + label
        if op == "DEC":
            raw = base64.b64decode(encoded.encode("ascii"), validate=True)
            plain = key.decrypt(raw[16:], mechanism=Mechanism.AES_CBC_PAD, mechanism_param=raw[:16])
            return "DEC " + base64.b64encode(plain).decode("ascii") + " " + label
        if op == "ROTATE":
            existing_numbers = []
            for obj in session.get_objects():
                try:
                    object_label = str(obj[Attribute.LABEL])
                    if object_label.startswith("q1e4v2-kek-v"):
                        existing_numbers.append(int(object_label.rsplit("v", 1)[1]))
                except (TypeError, ValueError):
                    continue
            number = max(existing_numbers, default=0) + 1
            new_label = f"q1e4v2-kek-v{number}"
            session.generate_key(
                KeyType.AES,
                key_length=256,
                label=new_label,
                store=True,
                template={
                    Attribute.SENSITIVE: True,
                    Attribute.EXTRACTABLE: False,
                    Attribute.ENCRYPT: True,
                    Attribute.DECRYPT: True,
                },
            )
            ACTIVE_FILE.write_text(new_label, encoding="ascii")
            return "ROTATE " + new_label
        if op == "STATE":
            return "STATE " + label
    raise ValueError(f"unknown keystore operation: {op}")


class Handler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        line = self.rfile.readline(65536)
        if not line:
            return
        try:
            with LOCK:
                response = crypt(line.decode("utf-8").rstrip("\r\n"))
        except Exception as exc:
            response = f"ERROR {exc.__class__.__name__}: {exc}"
        self.wfile.write((response + "\n").encode("utf-8"))
        self.wfile.flush()


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> None:
    initialise_token()
    with Server(("0.0.0.0", 7070), Handler) as server:
        server.serve_forever()


if __name__ == "__main__":
    main()
