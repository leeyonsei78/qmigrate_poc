"""Q-Migrate B2B 데모 웹앱 엔진 (오프라인 · 표준 라이브러리 + SQLite).

5단계 시연 흐름을 하나의 상태 머신으로 구현한다:
  1) 초기화 / 레거시 상태 (RSA-2048-OAEP 래핑 DEK + AES-256-GCM, fixture 9건)
  2) CBOM 스캔 & HNDL 우선순위 (`src/scanner.py`, `src/prioritizer.py`)
  3) 무중단 PQC 전환 (Mode A DEK 재래핑 / Mode B 재암호화, `src/migrator.py`)
  4) Dual-Read 무중단 조회 & 신규 PQC 저장 (`src/app_crypto.py`, `src/key_manager.py`)
  5) SHA-256 무결성 검증 & 1바이트 변조 탐지

모든 상태(키스토어·감사 로그·SQLite)는 로컬 작업 디렉터리에만 저장되며 외부
네트워크 호출은 없다.
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import os
import re
import sqlite3
import sys
import threading
from pathlib import Path
from typing import Any

POC_DIR = Path(__file__).resolve().parent.parent
if str(POC_DIR) not in sys.path:
    sys.path.insert(0, str(POC_DIR))

from src import prioritizer, scanner  # noqa: E402
from src.app_crypto import (  # noqa: E402
    GENERATION_PQC,
    DBCryptoService,
    classify_envelope,
    envelope_to_json,
)
from src.envelope import SUITE_MLKEM768  # noqa: E402
from src.key_manager import DECRYPT_ONLY, LocalKeyManager  # noqa: E402
from src.migrator import (  # noqa: E402
    Migrator,
    decrypt_legacy_record,
    decrypt_migrated_record,
)

POLICY_KEY_ID = "appdb-policy"
FIELD_KEY_ID = "appdb-field"
DEFAULT_PASSPHRASE = "qmigrate-demo-passphrase"
DEFAULT_WORKSPACE = POC_DIR / "out" / "demo_web"

GEN_LEGACY = "legacy"
GEN_MIGRATED = "migrated-pqc"
GEN_NEW = "new-pqc"

GEN_LABELS = {
    GEN_LEGACY: "레거시 RSA-2048",
    GEN_MIGRATED: "PQC ML-KEM-768",
    GEN_NEW: "신규 PQC ML-KEM-768",
}

_RECORD_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{2,39}$")


class DemoError(Exception):
    """Domain error with an HTTP status hint for the demo server."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def _preview(data: bytes, limit: int = 180) -> str:
    text = data.decode("utf-8", errors="replace").replace("\r", " ").replace("\n", " ")
    return text if len(text) <= limit else text[:limit] + "…"


def _payload_cipher_sha(blob: dict[str, Any]) -> str | None:
    """SHA-256 of the record's payload/field ciphertext (for Mode A proof)."""
    for key in ("payload_ciphertext_b64", "field_ciphertext_b64", "legacy_ciphertext_b64"):
        value = blob.get(key)
        if isinstance(value, str) and value:
            try:
                return _sha256_hex(_b64d(value))
            except Exception:  # noqa: BLE001
                return None
    chunks = blob.get("legacy_ciphertext_chunks_b64")
    if isinstance(chunks, list) and chunks:
        try:
            return _sha256_hex(b"".join(_b64d(c) for c in chunks))
        except Exception:  # noqa: BLE001
            return None
    return None


class DemoEngine:
    """Thread-safe state engine behind the demo web UI / HTTP API."""

    def __init__(
        self,
        workspace_dir: str | Path | None = None,
        fixtures_dir: str | Path | None = None,
        passphrase: str | None = None,
    ):
        self.workspace = Path(workspace_dir) if workspace_dir else DEFAULT_WORKSPACE
        self.fixtures = Path(fixtures_dir) if fixtures_dir else POC_DIR / "fixtures"
        self.passphrase = passphrase or os.environ.get("QMIGRATE_DEMO_PASSPHRASE") or DEFAULT_PASSPHRASE
        self._lock = threading.RLock()
        self._clear_runtime()

    # ------------------------------------------------------------------ lifecycle
    def _paths(self) -> dict[str, Path]:
        return {
            "keystore": self.workspace / "keystore.json",
            "audit": self.workspace / "keystore.audit.jsonl",
            "db": self.workspace / "demo.sqlite",
        }

    def _clear_runtime(self) -> None:
        self.km: LocalKeyManager | None = None
        self.svc: DBCryptoService | None = None
        self.migrator: Migrator | None = None
        self.conn: sqlite3.Connection | None = None
        self.initialized = False
        self.fixture_records: list[dict[str, Any]] = []
        self.records_by_id: dict[str, dict[str, Any]] = {}
        self.cbom: dict[str, Any] | None = None
        self.plan: dict[str, Any] | None = None
        self.last_migration: dict[str, Any] | None = None
        self.last_tamper: dict[str, Any] | None = None
        self.last_verify: dict[str, Any] | None = None

    def _close_runtime(self) -> None:
        if self.conn is not None:
            try:
                self.conn.close()
            except Exception:  # noqa: BLE001
                pass
        if self.km is not None and not self.km.is_locked:
            try:
                self.km.lock()
            except Exception:  # noqa: BLE001
                pass
        self._clear_runtime()

    def close(self) -> None:
        with self._lock:
            self._close_runtime()

    def _require_initialized(self) -> None:
        if not self.initialized or self.km is None or self.conn is None:
            raise DemoError("아직 초기화되지 않았습니다. 먼저 1단계 '레거시 DB 초기화'를 실행하세요.", 409)

    # ------------------------------------------------------------------ step 1
    def reset(self) -> dict[str, Any]:
        """Step 1 — create keystore and seed legacy RSA-2048/AES-256-GCM rows."""
        with self._lock:
            self._close_runtime()
            self.workspace.mkdir(parents=True, exist_ok=True)
            paths = self._paths()
            for path in paths.values():
                if path.exists():
                    path.unlink()

            km = LocalKeyManager.create(paths["keystore"], self.passphrase, paths["audit"])
            envelope_pem = (self.fixtures / "keys" / "legacy_rsa2048_envelope_private.pem").read_bytes()
            field_pem = (self.fixtures / "keys" / "legacy_rsa2048_field_private.pem").read_bytes()
            km.import_legacy_rsa_key(
                POLICY_KEY_ID,
                envelope_pem,
                status=DECRYPT_ONLY,
                note="legacy RSA-2048 envelope key (dual-read only)",
            )
            km.import_legacy_rsa_key(
                FIELD_KEY_ID,
                field_pem,
                status=DECRYPT_ONLY,
                note="legacy RSA-2048 direct-field key (dual-read only)",
            )
            km.rotate_key(POLICY_KEY_ID, suite=SUITE_MLKEM768, note="active PQC envelope key (ML-KEM-768)")
            km.rotate_key(FIELD_KEY_ID, suite=SUITE_MLKEM768, note="active PQC field key (ML-KEM-768)")

            self.km = km
            self.svc = DBCryptoService(km)
            self.migrator = Migrator(km, self.fixtures)
            self.conn = sqlite3.connect(str(paths["db"]), check_same_thread=False)
            self.conn.row_factory = sqlite3.Row
            self._create_schema()

            self.fixture_records = prioritizer.load_records_from_fixtures(self.fixtures)
            self.records_by_id = {r["record_id"]: r for r in self.fixture_records}
            self._seed_legacy_rows()
            self.initialized = True
            km.audit.append(
                "DEMO_INITIALIZED",
                legacy_records=len(self.fixture_records),
                policy_key=f"{POLICY_KEY_ID} v1 RSA-2048(decrypt_only) / v2 {SUITE_MLKEM768}(active)",
                field_key=f"{FIELD_KEY_ID} v1 RSA-2048(decrypt_only) / v2 {SUITE_MLKEM768}(active)",
            )
            return {"ok": True, "message": "레거시 DB와 봉인 키스토어를 초기화했습니다."}

    def _create_schema(self) -> None:
        assert self.conn is not None
        self.conn.executescript(
            """
            DROP TABLE IF EXISTS insurance_records;
            CREATE TABLE insurance_records (
                record_id TEXT PRIMARY KEY,
                customer_label TEXT NOT NULL,
                data_class TEXT NOT NULL,
                field_name TEXT NOT NULL,
                mode TEXT NOT NULL,
                generation TEXT NOT NULL,
                suite TEXT NOT NULL,
                key_id TEXT,
                key_version INTEGER,
                cipher_blob TEXT NOT NULL,
                payload_sha256 TEXT,
                payload_bytes INTEGER,
                payload_ciphertext_sha256 TEXT,
                mode_a_payload_unchanged INTEGER,
                origin TEXT NOT NULL DEFAULT 'fixture',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                migrated_at TEXT
            );
            """
        )
        self.conn.commit()

    def _seed_legacy_rows(self) -> None:
        assert self.conn is not None and self.migrator is not None
        now = _utc_now()
        for rec in self.fixture_records:
            rid = rec["record_id"]
            mode = str(rec["mode"]).upper()
            legacy_key = self.migrator.legacy_private_key(rec)
            plaintext = decrypt_legacy_record(rec, legacy_key)
            key_id = POLICY_KEY_ID if mode == "A" else FIELD_KEY_ID
            self.conn.execute(
                """
                INSERT INTO insurance_records(
                    record_id, customer_label, data_class, field_name, mode, generation, suite,
                    key_id, key_version, cipher_blob, payload_sha256, payload_bytes,
                    payload_ciphertext_sha256, mode_a_payload_unchanged, origin,
                    created_at, updated_at, migrated_at
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    rid,
                    "합성 고객 " + rid[-6:],
                    rec.get("data_class") or "-",
                    rec.get("field_name") or "-",
                    mode,
                    GEN_LEGACY,
                    rec.get("legacy_scheme") or "RSA-2048-OAEP + AES-256-GCM",
                    key_id,
                    1,
                    json.dumps(rec, ensure_ascii=False),
                    _sha256_hex(plaintext),
                    len(plaintext),
                    _payload_cipher_sha(rec),
                    1 if mode == "A" else None,
                    "fixture",
                    now,
                    now,
                    None,
                ),
            )
        self.conn.commit()

    # ------------------------------------------------------------------ step 2
    def scan(self) -> dict[str, Any]:
        """Step 2 — CBOM scan + HNDL-aware WSPT priority plan."""
        with self._lock:
            self._require_initialized()
            assert self.km is not None
            cbom = scanner.scan_fixtures(self.fixtures)
            plan = prioritizer.build_priority_plan(cbom, self.fixture_records)
            self.cbom = cbom
            self.plan = plan

            rows = {r["record_id"]: r for r in self._fetch_rows()}
            for unit in plan["units"]:
                row = rows.get(unit["record_id"])
                unit["db_generation"] = row["generation"] if row else "missing"
                unit["db_generation_label"] = GEN_LABELS.get(row["generation"], row["generation"]) if row else "미존재"

            self.km.audit.append(
                "CBOM_SCANNED",
                files=cbom["qmigrate_summary"]["files_scanned_count"],
                components=cbom["qmigrate_summary"]["components_total"],
                occurrences=cbom["qmigrate_summary"]["occurrences_total"],
                quantum_vulnerable=cbom["qmigrate_summary"]["quantum_vulnerable_occurrences"],
            )
            self.km.audit.append(
                "PRIORITY_PLAN_BUILT",
                units=plan["unit_count"],
                tiers=plan["tiers_summary"],
                top_record=plan["units"][0]["record_id"] if plan["units"] else None,
            )
            return self.snapshot()

    def _cbom_summary(self) -> dict[str, Any] | None:
        if not self.cbom:
            return None
        s = self.cbom["qmigrate_summary"]
        by_algorithm = [
            {
                "algorithm": alg["algorithm"],
                "rule_id": alg["rule_id"],
                "category": alg["category"],
                "quantum_vulnerable": alg["quantum_vulnerable"],
                "classical_status": alg["classical_status"],
                "occurrences": alg["occurrences"],
                "components": alg["components"],
            }
            for alg in s["by_algorithm"].values()
        ]
        by_algorithm.sort(key=lambda a: (-a["occurrences"], a["algorithm"]))
        return {
            "files_scanned_count": s["files_scanned_count"],
            "components_total": s["components_total"],
            "occurrences_total": s["occurrences_total"],
            "quantum_vulnerable_occurrences": s["quantum_vulnerable_occurrences"],
            "classically_weak_occurrences": s["classically_weak_occurrences"],
            "by_algorithm": by_algorithm,
        }

    def _priority_summary(self) -> dict[str, Any] | None:
        if not self.plan:
            return None
        db_rows = {r["record_id"]: r for r in self._fetch_rows()} if self.conn is not None else {}
        units = []
        for u in self.plan["units"]:
            db_row = db_rows.get(u["record_id"])
            db_gen = db_row["generation"] if db_row else None
            units.append(
                {
                    "rank": u["rank"],
                    "record_id": u["record_id"],
                    "data_class": u["data_class"],
                    "mode": u["mode"],
                    "legacy_scheme": u["legacy_scheme"],
                    "retention_years": u["retention_years"],
                    "sensitivity": u["sensitivity"],
                    "exposure": u["exposure"],
                    "plaintext_bytes": u["plaintext_bytes"],
                    "wspt_score": u["wspt_score"],
                    "risk_weight_w": u["risk_weight_w"],
                    "priority_tier": u["priority_tier"],
                    "hndl_risk_label": u["hndl_risk_label"],
                    "mosca": u["mosca"],
                    "db_generation": db_gen,
                    "db_generation_label": GEN_LABELS.get(db_gen, db_gen) if db_gen else "미존재",
                }
            )
        return {
            "unit_count": self.plan["unit_count"],
            "tier_summary": self.plan["tiers_summary"],
            "risk_label_summary": self.plan["risk_label_summary"],
            "method": self.plan["method"]["name"],
            "units": units,
        }

    # ------------------------------------------------------------------ step 3
    def _fetch_rows(self) -> list[dict[str, Any]]:
        assert self.conn is not None
        return [dict(r) for r in self.conn.execute("SELECT * FROM insurance_records").fetchall()]

    def _ordered_ids(self, ids: list[str] | None = None) -> list[str]:
        rows = self._fetch_rows()
        by_id = {r["record_id"]: r for r in rows}
        if self.plan:
            order = [u["record_id"] for u in self.plan["units"]]
        else:
            order = sorted(by_id)
        if ids is None:
            return [rid for rid in order if rid in by_id] + [rid for rid in sorted(by_id) if rid not in order]
        wanted = set(ids)
        ordered = [rid for rid in order if rid in wanted]
        ordered += [rid for rid in ids if rid in by_id and rid not in ordered]
        return ordered

    def migrate(self, record_ids: list[str] | None = None, migrate_all: bool = False) -> dict[str, Any]:
        """Step 3 — migrate selected (or all) legacy rows to ML-KEM-768."""
        with self._lock:
            self._require_initialized()
            assert self.conn is not None and self.km is not None and self.migrator is not None
            rows = {r["record_id"]: r for r in self._fetch_rows()}

            if not migrate_all:
                if not isinstance(record_ids, list) or not record_ids:
                    raise DemoError("전환할 record_ids 를 하나 이상 선택하거나 all=true 를 보내세요.", 400)
                unknown = [rid for rid in record_ids if rid not in rows]
                if unknown:
                    raise DemoError(f"존재하지 않는 record_id: {', '.join(unknown)}", 404)
                unique_ids = list(dict.fromkeys(str(x) for x in record_ids))
                targets = [rid for rid in self._ordered_ids(unique_ids) if rows[rid]["generation"] == GEN_LEGACY]
            else:
                targets = [rid for rid in self._ordered_ids() if rows[rid]["generation"] == GEN_LEGACY]

            if not targets:
                return {
                    "ok": True,
                    "migrated": [],
                    "skipped": record_ids or [],
                    "message": "전환할 레거시 레코드가 없습니다.",
                }

            migrated_results: list[dict[str, Any]] = []
            now = _utc_now()
            for rid in targets:
                row = rows[rid]
                rec = json.loads(row["cipher_blob"])
                mode = str(rec["mode"]).upper()
                before_sha = _payload_cipher_sha(rec)
                migrated_doc = self.migrator.migrate_record(
                    rec, envelope_key_id=POLICY_KEY_ID, field_key_id=FIELD_KEY_ID, audit=True
                )
                after_sha = _payload_cipher_sha(migrated_doc)
                payload_unchanged = bool(mode == "A" and before_sha and before_sha == after_sha)

                # Independent read-back check through the migrator decrypt path.
                plaintext = decrypt_migrated_record(migrated_doc, self.km)
                sha = _sha256_hex(plaintext)
                if row["payload_sha256"] and sha != row["payload_sha256"]:
                    raise DemoError(f"전환 후 원문 해시 불일치: {rid}", 500)

                self.conn.execute(
                    """
                    UPDATE insurance_records
                    SET generation=?, suite=?, key_id=?, key_version=?, cipher_blob=?,
                        payload_ciphertext_sha256=?, mode_a_payload_unchanged=?,
                        migrated_at=?, updated_at=?
                    WHERE record_id=?
                    """,
                    (
                        GEN_MIGRATED,
                        migrated_doc["kem_suite"],
                        migrated_doc["key_id"],
                        migrated_doc["key_version"],
                        json.dumps(migrated_doc, ensure_ascii=False),
                        after_sha,
                        1 if payload_unchanged else 0,
                        now,
                        now,
                        rid,
                    ),
                )
                migrated_results.append(
                    {
                        "record_id": rid,
                        "data_class": row["data_class"],
                        "mode": mode,
                        "suite": migrated_doc["kem_suite"],
                        "key_id": migrated_doc["key_id"],
                        "key_version": migrated_doc["key_version"],
                        "payload_unchanged": payload_unchanged if mode == "A" else None,
                        "payload_ciphertext_before_sha256": before_sha,
                        "payload_ciphertext_after_sha256": after_sha,
                        "payload_bytes": len(plaintext),
                        "plaintext_sha256": sha,
                        "readback_verified": True,
                        "migrated_at": now,
                    }
                )
            self.conn.commit()

            counts = self._counts()
            self.km.audit.append(
                "MIGRATION_COMPLETED",
                migrated=len(migrated_results),
                mode_a=sum(1 for r in migrated_results if r["mode"] == "A"),
                mode_b=sum(1 for r in migrated_results if r["mode"] == "B"),
                remaining_legacy=counts["legacy"],
                mixed_state=bool(counts["legacy"] > 0 and counts["migrated"] > 0),
            )
            self.last_migration = {
                "count": len(migrated_results),
                "mode_a": sum(1 for r in migrated_results if r["mode"] == "A"),
                "mode_b": sum(1 for r in migrated_results if r["mode"] == "B"),
                "results": migrated_results,
                "counts_after": counts,
                "mixed_state": bool(counts["legacy"] > 0 and counts["migrated"] > 0),
                "completed_at": now,
            }
            return {
                "ok": True,
                "count": len(migrated_results),
                "migrated": migrated_results,
                "counts": counts,
                "mixed_state": self.last_migration["mixed_state"],
                "state": self.snapshot(),
            }

    def _counts(self) -> dict[str, int]:
        counts = {"total": 0, "legacy": 0, "migrated": 0, "new_pqc": 0}
        if self.conn is None:
            return counts
        for row in self.conn.execute("SELECT generation, COUNT(*) AS n FROM insurance_records GROUP BY generation"):
            gen = row["generation"]
            n = int(row["n"])
            counts["total"] += n
            if gen == GEN_LEGACY:
                counts["legacy"] = n
            elif gen == GEN_MIGRATED:
                counts["migrated"] = n
            elif gen == GEN_NEW:
                counts["new_pqc"] = n
        return counts

    # ------------------------------------------------------------------ step 4
    def _decrypt_row(self, row: dict[str, Any]) -> dict[str, Any]:
        """Dual-read: route a stored row to its generation-specific decrypt path."""
        assert self.km is not None and self.migrator is not None and self.svc is not None
        blob = json.loads(row["cipher_blob"])
        gen = row["generation"]
        base = {
            "record_id": row["record_id"],
            "customer_label": row["customer_label"],
            "data_class": row["data_class"],
            "field_name": row["field_name"],
            "mode": row["mode"],
            "generation": gen,
            "generation_label": GEN_LABELS.get(gen, gen),
            "suite": row["suite"],
            "key_id": row["key_id"],
            "key_version": row["key_version"],
            "origin": row["origin"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "migrated_at": row["migrated_at"],
            "mode_a_payload_unchanged": (
                bool(row["mode_a_payload_unchanged"])
                if row["mode_a_payload_unchanged"] is not None
                else None
            ),
            "stored_payload_sha256": row["payload_sha256"],
            "stored_payload_bytes": row["payload_bytes"],
            "payload_ciphertext_sha256": row["payload_ciphertext_sha256"],
            "envelope_id": blob.get("envelope_id"),
        }
        try:
            if gen == GEN_LEGACY:
                plaintext = decrypt_legacy_record(blob, self.migrator.legacy_private_key(blob))
                decrypt_path = f"legacy RSA-2048 (Mode {row['mode']})"
            elif gen == GEN_MIGRATED:
                plaintext = decrypt_migrated_record(blob, self.km)
                decrypt_path = f"PQC ML-KEM-768 (Mode {row['mode']})"
            elif gen == GEN_NEW:
                plaintext = self.svc.decrypt_from_db(blob)  # app_crypto 3-generation dual-read SDK
                decrypt_path = "app_crypto Dual-Read SDK (신규 PQC)"
            else:
                raise ValueError(f"unknown generation: {gen}")
        except Exception as exc:  # noqa: BLE001
            base.update(
                {
                    "decrypt_ok": False,
                    "decrypt_path": None,
                    "error": f"{exc.__class__.__name__}: {exc}",
                    "plaintext_preview": None,
                    "plaintext_bytes": None,
                    "plaintext_sha256": None,
                    "sha256_matches": False,
                    "wrapped_dek_bytes": self._wrapped_dek_bytes(blob),
                    "envelope_meta": self._envelope_meta(blob, gen),
                }
            )
            return base

        sha = _sha256_hex(plaintext)
        base.update(
            {
                "decrypt_ok": True,
                "decrypt_path": decrypt_path,
                "error": None,
                "plaintext_preview": _preview(plaintext),
                "plaintext_bytes": len(plaintext),
                "plaintext_sha256": sha,
                "sha256_matches": (row["payload_sha256"] is None) or (sha == row["payload_sha256"]),
                "wrapped_dek_bytes": self._wrapped_dek_bytes(blob),
                "envelope_meta": self._envelope_meta(blob, gen),
            }
        )
        return base

    @staticmethod
    def _wrapped_dek_bytes(blob: dict[str, Any]) -> int | None:
        value = blob.get("wrapped_dek_b64") or blob.get("legacy_wrapped_dek_b64")
        if isinstance(value, str) and value:
            try:
                return len(_b64d(value))
            except Exception:  # noqa: BLE001
                return None
        return None

    @staticmethod
    def _envelope_meta(blob: dict[str, Any], gen: str) -> dict[str, Any]:
        meta = {
            "envelope_id": blob.get("envelope_id"),
            "fmt": blob.get("fmt"),
            "suite": blob.get("suite") or blob.get("kem_suite"),
            "key_id": blob.get("key_id"),
            "key_version": blob.get("key_version"),
            "created_at": blob.get("created_at"),
        }
        migration = blob.get("migration")
        if isinstance(migration, dict):
            meta["migrated_at"] = migration.get("migrated_at")
            meta["scheme"] = migration.get("scheme")
        if gen == GEN_NEW:
            meta["algorithms"] = blob.get("algorithms")
        return meta

    def list_records(self) -> dict[str, Any]:
        with self._lock:
            self._require_initialized()
            rows = self._fetch_rows()
            order = self._ordered_ids()
            by_id = {r["record_id"]: r for r in rows}
            records = [self._decrypt_row(by_id[rid]) for rid in order if rid in by_id]
            counts = self._counts()
            counts["mixed"] = bool(counts["legacy"] > 0 and counts["migrated"] > 0)
            return {
                "ok": True,
                "records": records,
                "counts": counts,
                "dual_read_all_ok": all(r["decrypt_ok"] and r["sha256_matches"] for r in records),
            }

    def add_customer(self, data: dict[str, Any]) -> dict[str, Any]:
        """Step 4 — save a new web-form customer record as an ML-KEM-768 envelope."""
        with self._lock:
            self._require_initialized()
            assert self.conn is not None and self.km is not None and self.svc is not None
            if not isinstance(data, dict):
                raise DemoError("요청 본문은 JSON 객체여야 합니다.", 400)
            name = str(data.get("name", "")).strip()
            product = str(data.get("product", "")).strip()
            memo = str(data.get("memo", "") or "").strip()
            amount_raw = data.get("amount", "")
            if not name or not product:
                raise DemoError("고객명과 상품명은 필수입니다.", 400)
            if len(name) > 80 or len(product) > 120 or len(memo) > 500:
                raise DemoError("입력 길이 제한을 초과했습니다 (고객명 80 / 상품명 120 / 메모 500자).", 400)
            amount: int | None = None
            if amount_raw not in (None, ""):
                try:
                    amount = int(float(str(amount_raw)))
                except (TypeError, ValueError) as exc:
                    raise DemoError("계약금액은 숫자여야 합니다.", 400) from exc
                if amount < 0:
                    raise DemoError("계약금액은 0 이상이어야 합니다.", 400)

            record_id = str(data.get("record_id", "") or "").strip()
            if record_id:
                if not _RECORD_ID_RE.match(record_id):
                    raise DemoError("record_id 형식이 올바르지 않습니다 (영문/숫자/-/_ 3~40자).", 400)
                exists = self.conn.execute(
                    "SELECT 1 FROM insurance_records WHERE record_id=?", (record_id,)
                ).fetchone()
                if exists:
                    raise DemoError(f"이미 존재하는 record_id 입니다: {record_id}", 409)
            else:
                seq = 1
                while True:
                    candidate = f"CUST-2026-{seq:04d}"
                    row = self.conn.execute(
                        "SELECT 1 FROM insurance_records WHERE record_id=?", (candidate,)
                    ).fetchone()
                    if not row:
                        record_id = candidate
                        break
                    seq += 1

            payload = {
                "유형": "신규 고객계약(웹 등록)",
                "고객명": name,
                "상품명": product,
                "계약금액(원)": amount,
                "메모": memo,
                "등록경로": "Q-Migrate Demo Web",
            }
            plaintext_text = json.dumps(payload, ensure_ascii=False, sort_keys=True)
            plaintext = plaintext_text.encode("utf-8")
            aad = f"insurance:customer:{record_id}"

            env_doc = self.svc.encrypt_for_db(plaintext_text, POLICY_KEY_ID, aad=aad)
            generation = classify_envelope(env_doc)
            if generation != GENERATION_PQC or env_doc["suite"] != SUITE_MLKEM768:
                raise DemoError("신규 레코드가 활성 ML-KEM-768 봉투로 생성되지 않았습니다.", 500)
            roundtrip = self.svc.decrypt_from_db(env_doc)
            if roundtrip != plaintext:
                raise DemoError("신규 레코드 저장 전 복호화 왕복 검증에 실패했습니다.", 500)

            now = _utc_now()
            # Keep the plaintext name inside the encrypted envelope only; the list
            # column carries a masked label (defence-in-depth demo hygiene).
            masked_label = (name[0] + "**") if name else "고객"
            self.conn.execute(
                """
                INSERT INTO insurance_records(
                    record_id, customer_label, data_class, field_name, mode, generation, suite,
                    key_id, key_version, cipher_blob, payload_sha256, payload_bytes,
                    payload_ciphertext_sha256, mode_a_payload_unchanged, origin,
                    created_at, updated_at, migrated_at
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    record_id,
                    masked_label,
                    "신규 고객계약(웹 등록)",
                    "customer_profile",
                    "NEW",
                    GEN_NEW,
                    env_doc["suite"],
                    env_doc["key_id"],
                    int(env_doc["key_version"]),
                    envelope_to_json(env_doc),
                    _sha256_hex(plaintext),
                    len(plaintext),
                    _sha256_hex(_b64d(env_doc["ciphertext_b64"])),
                    None,
                    "web",
                    now,
                    now,
                    None,
                ),
            )
            self.conn.commit()
            wrapped_bytes = len(_b64d(env_doc["wrapped_dek_b64"]))
            self.km.audit.append(
                "NEW_RECORD_SAVED_PQC",
                record_id=record_id,
                suite=env_doc["suite"],
                key_id=env_doc["key_id"],
                key_version=env_doc["key_version"],
                envelope_id=env_doc.get("envelope_id"),
                wrapped_dek_bytes=wrapped_bytes,
            )
            row = dict(self.conn.execute("SELECT * FROM insurance_records WHERE record_id=?", (record_id,)).fetchone())
            rec = self._decrypt_row(row)
            return {
                "ok": True,
                "record": rec,
                "envelope": {
                    "fmt": env_doc["fmt"],
                    "envelope_id": env_doc["envelope_id"],
                    "suite": env_doc["suite"],
                    "key_id": env_doc["key_id"],
                    "key_version": env_doc["key_version"],
                    "algorithms": env_doc["algorithms"],
                    "wrapped_dek_bytes": wrapped_bytes,
                    "generation": generation,
                    "decrypt_path": rec["decrypt_path"],
                    "roundtrip_verified": True,
                },
                "counts": self._counts(),
                "state": self.snapshot(),
            }

    # ------------------------------------------------------------------ step 5
    def verify_integrity(self, record_ids: list[str] | None = None) -> dict[str, Any]:
        """Step 5 — decrypt every row via dual-read and compare SHA-256."""
        with self._lock:
            self._require_initialized()
            assert self.km is not None
            rows = {r["record_id"]: r for r in self._fetch_rows()}
            if record_ids:
                missing = [rid for rid in record_ids if rid not in rows]
                if missing:
                    raise DemoError(f"존재하지 않는 record_id: {', '.join(missing)}", 404)
                order = [rid for rid in self._ordered_ids([str(x) for x in record_ids]) if rid in rows]
            else:
                order = [rid for rid in self._ordered_ids() if rid in rows]

            results = []
            for rid in order:
                rec = self._decrypt_row(rows[rid])
                match = bool(rec["decrypt_ok"] and rec["sha256_matches"])
                results.append(
                    {
                        "record_id": rid,
                        "generation": rec["generation"],
                        "generation_label": rec["generation_label"],
                        "decrypt_ok": rec["decrypt_ok"],
                        "sha256_match": match,
                        "stored_sha256": rec["stored_payload_sha256"],
                        "computed_sha256": rec["plaintext_sha256"],
                        "error": rec["error"],
                    }
                )
            total = len(results)
            matched = sum(1 for r in results if r["sha256_match"])
            mismatched = total - matched
            summary = {
                "total": total,
                "matched": matched,
                "mismatched": mismatched,
                "all_match": total > 0 and mismatched == 0,
                "match_rate": (matched / total) if total else 0.0,
                "results": results,
                "verified_at": _utc_now(),
            }
            self.km.audit.append(
                "INTEGRITY_VERIFIED",
                total=total,
                matched=matched,
                mismatched=mismatched,
                all_match=summary["all_match"],
            )
            self.last_verify = summary
            return {"ok": True, **summary, "state": self.snapshot()}

    def _tamper_target_field(self, row: dict[str, Any]) -> str:
        gen = row["generation"]
        mode = row["mode"]
        blob = json.loads(row["cipher_blob"])
        if gen == GEN_LEGACY:
            if mode == "A":
                return "payload_ciphertext_b64"
            if "legacy_ciphertext_b64" in blob:
                return "legacy_ciphertext_b64"
            if blob.get("legacy_ciphertext_chunks_b64"):
                return "legacy_ciphertext_chunks_b64:0"
        if gen == GEN_MIGRATED:
            return "payload_ciphertext_b64" if mode == "A" else "field_ciphertext_b64"
        if gen == GEN_NEW:
            return "ciphertext_b64"
        for key in ("ciphertext_b64", "payload_ciphertext_b64", "field_ciphertext_b64", "legacy_ciphertext_b64"):
            if isinstance(blob.get(key), str):
                return key
        raise DemoError(f"변조할 암호문 필드를 찾을 수 없습니다: {row['record_id']}", 500)

    def tamper_test(self, record_id: str | None = None, restore: bool = True) -> dict[str, Any]:
        """Step 5 — flip 1 bit in the stored ciphertext and verify it is blocked."""
        with self._lock:
            self._require_initialized()
            assert self.conn is not None and self.km is not None
            rows = {r["record_id"]: r for r in self._fetch_rows()}
            if record_id:
                if record_id not in rows:
                    raise DemoError(f"존재하지 않는 record_id: {record_id}", 404)
            else:
                order = self._ordered_ids()
                if not order:
                    raise DemoError("변조 테스트할 레코드가 없습니다.", 400)
                record_id = order[0]

            original_row = rows[record_id]
            original_blob_text = original_row["cipher_blob"]
            blob = json.loads(original_blob_text)
            field = self._tamper_target_field(original_row)

            if field.endswith(":0"):
                key = field.split(":", 1)[0]
                chunks = list(blob[key])
                raw_orig = _b64d(chunks[0])
                raw_bad = bytearray(raw_orig)
                raw_bad[0] ^= 0x01
                chunks[0] = base64.b64encode(bytes(raw_bad)).decode("ascii")
                blob[key] = chunks
            else:
                raw_orig = _b64d(blob[field])
                raw_bad = bytearray(raw_orig)
                raw_bad[0] ^= 0x01
                blob[field] = base64.b64encode(bytes(raw_bad)).decode("ascii")

            tampered_blob_text = json.dumps(blob, ensure_ascii=False)
            self.conn.execute(
                "UPDATE insurance_records SET cipher_blob=?, updated_at=? WHERE record_id=?",
                (tampered_blob_text, _utc_now(), record_id),
            )
            self.conn.commit()

            tampered_row = dict(original_row)
            tampered_row["cipher_blob"] = tampered_blob_text
            result = self._decrypt_row(tampered_row)
            blocked = not result["decrypt_ok"]
            error_message = result["error"]

            if restore:
                self.conn.execute(
                    "UPDATE insurance_records SET cipher_blob=?, updated_at=? WHERE record_id=?",
                    (original_row["cipher_blob"], original_row["updated_at"], record_id),
                )
                self.conn.commit()

            event = "TAMPER_TEST_BLOCKED" if blocked else "TAMPER_TEST_UNDETECTED"
            entry = self.km.audit.append(
                event,
                record_id=record_id,
                generation=original_row["generation"],
                field=field,
                byte_flipped=1,
                bit_mask="0x01",
                error=error_message,
                restored=bool(restore),
            )
            outcome = {
                "record_id": record_id,
                "generation": original_row["generation"],
                "generation_label": GEN_LABELS.get(original_row["generation"], original_row["generation"]),
                "mode": original_row["mode"],
                "field": field,
                "byte_flipped": 1,
                "original_ciphertext_sha256": _sha256_hex(raw_orig),
                "tampered_ciphertext_sha256": _sha256_hex(bytes(raw_bad)),
                "blocked": blocked,
                "error": error_message,
                "restored": bool(restore),
                "audit_event": event,
                "audit_seq": entry.get("seq"),
                "tested_at": _utc_now(),
            }
            self.last_tamper = outcome
            return {"ok": True, **outcome, "state": self.snapshot()}

    # ------------------------------------------------------------------ snapshot / audit
    def keys_info(self) -> list[dict[str, Any]]:
        if self.km is None:
            return []
        out = []
        for k in self.km.list_keys():
            out.append(
                {
                    "key_id": k["key_id"],
                    "version": k["version"],
                    "suite": k["suite"],
                    "status": k["status"],
                    "destroyed": k.get("destroyed", False),
                    "created_at": k.get("created_at"),
                    "note": k.get("note", ""),
                }
            )
        out.sort(key=lambda k: (k["key_id"], k["version"]))
        return out

    def audit_log(self, limit: int = 50) -> dict[str, Any]:
        with self._lock:
            if self.km is None:
                return {"ok": True, "initialized": False, "chain_ok": True, "chain_message": "not initialized", "total": 0, "entries": []}
            limit = max(1, min(int(limit), 500))
            entries = self.km.audit.entries()
            chain_ok, chain_msg = self.km.audit.verify_chain()
            recent = []
            for e in reversed(entries[-limit:]):
                recent.append(
                    {
                        "seq": e.get("seq"),
                        "ts": e.get("ts"),
                        "event": e.get("event"),
                        "fields": {k: v for k, v in e.items() if k not in ("seq", "ts", "event", "hash", "prev_hash")},
                        "hash": e.get("hash"),
                        "prev_hash": e.get("prev_hash"),
                    }
                )
            return {
                "ok": True,
                "initialized": True,
                "chain_ok": chain_ok,
                "chain_message": chain_msg,
                "total": len(entries),
                "entries": recent,
            }

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            base: dict[str, Any] = {
                "ok": True,
                "initialized": self.initialized,
                "offline": True,
                "counts": self._counts() if self.initialized else {"total": 0, "legacy": 0, "migrated": 0, "new_pqc": 0},
                "keys": [],
                "sealer": None,
                "cbom": None,
                "priority": None,
                "last_migration": self.last_migration,
                "last_tamper": self.last_tamper,
                "last_verify": self.last_verify,
                "audit": None,
                "workspace": {
                    "db": "demo.sqlite",
                    "keystore": "keystore.json",
                    "audit": "keystore.audit.jsonl",
                },
            }
            if not self.initialized or self.km is None:
                return base
            counts = self._counts()
            counts["mixed"] = bool(counts["legacy"] > 0 and counts["migrated"] > 0)
            desc = self.km.describe()
            chain_ok, chain_msg = self.km.audit.verify_chain()
            base.update(
                {
                    "counts": counts,
                    "keys": self.keys_info(),
                    "sealer": desc.get("sealer"),
                    "cbom": self._cbom_summary(),
                    "priority": self._priority_summary(),
                    "audit": {
                        "chain_ok": chain_ok,
                        "chain_message": chain_msg,
                        "entries": len(self.km.audit.entries()),
                    },
                }
            )
            return base
