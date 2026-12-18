#!/usr/bin/env python3
"""Static air-gap audit + offline wheelhouse inventory for the Q-Migrate PoC.

Checks every runtime module for imports/calls that could reach the network and
reports the contents of ``offline/wheelhouse`` (offline dependencies).

Run from poc/:  python3 tools/offline_audit.py
"""
from __future__ import annotations

import ast
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

POC_DIR = Path(__file__).resolve().parent.parent

FORBIDDEN_MODULES = {
    "socket", "ssl", "http", "urllib", "urllib2", "urllib3", "requests", "httpx",
    "aiohttp", "websocket", "websockets", "smtplib", "ftplib", "poplib", "imaplib",
    "telnetlib", "paramiko", "boto3", "botocore", "googleapiclient", "google",
    "azure", "pycurl", "httplib2", "xmlrpc", "dns", "asyncssh", "grpc",
}
# offline_guard.py is the ONLY module allowed to import socket: it blocks sockets.
ALLOWED_IMPORT_EXCEPTIONS = {"src/offline_guard.py"}

FORBIDDEN_CALL_PATTERNS = (
    r"\burlopen\s*\(",
    r"\brequests\.(get|post|put|patch|delete|request)\s*\(",
    r"\bhttpx\.(get|post|put|patch|delete|request|Client|AsyncClient)\b",
    r"\baiohttp\.ClientSession\b",
    r"\bsocket\.socket\s*\(",
    r"\bsocket\.create_connection\s*\(",
    r"\bsubprocess\.(run|Popen|call|check_output)\s*\([^)]*(curl|wget)",
    r"\bos\.system\s*\(",
)


def _runtime_files(poc_root: Path) -> list[Path]:
    files = sorted((poc_root / "src").glob("*.py"))
    files += sorted((poc_root / "examples").glob("*.py"))
    files += [poc_root / "run_demo.py"]
    files += [poc_root / "tools" / "offline_audit.py"]
    return [f for f in files if f.exists()]


def static_network_audit(poc_root: Path = POC_DIR) -> dict[str, Any]:
    poc_root = Path(poc_root)
    files = _runtime_files(poc_root)
    import_findings: list[dict[str, Any]] = []
    text_findings: list[dict[str, Any]] = []
    files_scanned: list[str] = []

    for path in files:
        rel = path.relative_to(poc_root).as_posix()
        files_scanned.append(rel)
        src = path.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=rel)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".")[0]
                    if root in FORBIDDEN_MODULES and rel not in ALLOWED_IMPORT_EXCEPTIONS:
                        import_findings.append({"file": rel, "line": node.lineno, "module": alias.name})
            elif isinstance(node, ast.ImportFrom):
                if node.level and node.level > 0:
                    continue  # relative import inside the package
                root = (node.module or "").split(".")[0]
                if root in FORBIDDEN_MODULES and rel not in ALLOWED_IMPORT_EXCEPTIONS:
                    import_findings.append({"file": rel, "line": node.lineno, "module": node.module})
        if rel in ALLOWED_IMPORT_EXCEPTIONS or rel == "tools/offline_audit.py":
            continue
        for lineno, line in enumerate(src.splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            for pat in FORBIDDEN_CALL_PATTERNS:
                if re.search(pat, line):
                    text_findings.append({"file": rel, "line": lineno, "pattern": pat, "snippet": stripped[:120]})

    return {
        "files_scanned": len(files_scanned),
        "file_list": files_scanned,
        "forbidden_modules_checked": sorted(FORBIDDEN_MODULES),
        "allowed_import_exceptions": sorted(ALLOWED_IMPORT_EXCEPTIONS),
        "forbidden_imports_found": len(import_findings),
        "import_findings": import_findings,
        "forbidden_call_pattern_hits": len(text_findings),
        "call_findings": text_findings,
        "clean": not import_findings and not text_findings,
    }


def wheelhouse_info(poc_root: Path = POC_DIR) -> dict[str, Any]:
    wh = Path(poc_root) / "offline" / "wheelhouse"
    if not wh.is_dir():
        return {"dir": "offline/wheelhouse", "exists": False, "wheel_count": 0, "total_bytes": 0, "files": []}
    files = sorted(p for p in wh.iterdir() if p.is_file())
    entries = []
    for p in files:
        entries.append(
            {
                "file": p.name,
                "bytes": p.stat().st_size,
                "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
            }
        )
    lock = Path(poc_root) / "offline" / "requirements-lock.txt"
    return {
        "dir": "offline/wheelhouse",
        "exists": True,
        "wheel_count": sum(1 for p in files if p.suffix == ".whl"),
        "total_bytes": sum(p.stat().st_size for p in files),
        "files": [p.name for p in files],
        "entries": entries,
        "requirements_lock": {
            "path": "offline/requirements-lock.txt",
            "exists": lock.exists(),
            "sha256": hashlib.sha256(lock.read_bytes()).hexdigest() if lock.exists() else None,
        },
    }


def run_offline_audit(poc_root: Path = POC_DIR) -> dict[str, Any]:
    return {
        "static_audit": static_network_audit(poc_root),
        "wheelhouse": wheelhouse_info(poc_root),
    }


def main() -> int:
    result = run_offline_audit(POC_DIR)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["static_audit"]["clean"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
