# Recall review sheet (p1e holdout v2, BLIND — no scanner findings) — seed 20270202, pool 185 files, sample 100

## R001 | Aryan-20-04/mdrap :: benchmarks/experiments/exp5_rigor_manifest.py | 158 lines | kw_lines=2
```
      8| from __future__ import annotations
      9| 
>>   10| import hashlib
     11| import json
     12| import os
   ---
     87| 
     88|     # Synthetic dataset hash for reproducibility verification
>>   89|     hasher = hashlib.sha256()
     90|     hasher.update(f"MDRAP_BENCHMARK_SEED_42_COUNT_{dataset_records}".encode("utf-8"))
     91|     dataset_hash = hasher.hexdigest()
   ---
```
## R002 | Aryan-20-04/mdrap :: benchmarks/run_phase2_soak.py | 565 lines | kw_lines=2
```
     16| 
     17| import argparse
>>   18| import hashlib
     19| import json
     20| import os
   ---
    409|     if os.path.exists(events_file):
    410|         file_sz = os.path.getsize(events_file)
>>  411|         hasher = hashlib.sha256()
    412|         with open(events_file, "rb") as fp:
    413|             for line in fp:
   ---
```
## R003 | Aryan-20-04/mdrap :: benchmarks/stage_c/run_c5_soak.py | 641 lines | kw_lines=3
```
     16| import argparse
     17| import gc
>>   18| import hashlib
     19| import json
     20| import math
   ---
    448|     )
    449|     for ef in exporter_files:
>>  450|         h = hashlib.sha256()
    451|         with open(ef, "r", encoding="utf-8") as f:
    452|             for line in f:
   ---
    588|     # Compute manifest SHA-256
    589|     with open(out_json_path, "rb") as fp:
>>  590|         manifest_hash = hashlib.sha256(fp.read()).hexdigest()
    591|     print(f"\n[COMPLETE] 2-Hour Soak complete. Manifest written to:\n  {out_json_path}")
    592|     print(f"Manifest SHA-256: {manifest_hash}")
   ---
```
## R004 | Aryan-20-04/mdrap :: packages/mdrap-analytics/mdrap_analytics/__init__.py | 474 lines | kw_lines=3
```
     14| 
     15| from dataclasses import dataclass
>>   16| import hashlib
     17| import math
     18| import time
   ---
    260|         # 3. Cryptographic Merkle leaf hash for audit proof
    261|         leaf_payload = f"{record.trade_id}|{record.symbol}|{record.side}|{record.price}|{record.shares}|{record.timestamp}|{bid}|{ask}|{slippage_cents:.4f}"
>>  262|         leaf_hash = hashlib.sha256(leaf_payload.encode("utf-8")).hexdigest()
    263| 
    264|         m = TCAMetrics(
   ---
    369|         # Compute Merkle Root Hash across all leaf hashes
    370|         concat_hashes = "".join(m.merkle_leaf_hash for m in metrics)
>>  371|         merkle_root = hashlib.sha256(concat_hashes.encode("utf-8")).hexdigest()
    372| 
    373|         compliance_status = (
   ---
```
## R005 | Aryan-20-04/mdrap :: packages/mdrap-audit/mdrap_audit/__init__.py | 456 lines | kw_lines=5
```
      7| from __future__ import annotations
      8| 
>>    9| import hashlib
     10| import hmac
     11| import json
   ---
     21| def sha256_bytes(data: bytes) -> bytes:
     22|     """Compute raw 32-byte SHA-256 digest."""
>>   23|     return hashlib.sha256(data).digest()
     24| 
     25| 
   ---
     26| def sha256_hex(data: bytes) -> str:
     27|     """Compute 64-char lowercase hexadecimal SHA-256 digest."""
>>   28|     return hashlib.sha256(data).hexdigest()
     29| 
     30| 
   ---
    437|             "utf-8"
    438|         )
>>  439|         sig = hmac.new(self.secret_key, statement, hashlib.sha256).hexdigest()
    440| 
    441|         return AuditAttestationCertificate(
   ---
    453|             "utf-8"
    454|         )
>>  455|         expected_sig = hmac.new(self.secret_key, statement, hashlib.sha256).hexdigest()
    456|         return hmac.compare_digest(cert.signature, expected_sig)
   ---
```
## R006 | Aryan-20-04/mdrap :: packages/mdrap-strategies/mdrap_strategies/backends/testnet.py | 251 lines | kw_lines=2
```
     14| from __future__ import annotations
     15| 
>>   16| import hashlib
     17| import hmac
     18| import http.client
   ---
     91|             self.api_secret.encode("utf-8"),
     92|             query_string.encode("utf-8"),
>>   93|             hashlib.sha256,
     94|         ).hexdigest()
     95|         return f"{query_string}&signature={sig}"
   ---
```
## R007 | Aryan-20-04/mdrap :: packages/mdrap-strategies/mdrap_strategies/risk_engine.py | 353 lines | kw_lines=1
```
     21| from __future__ import annotations
     22| 
>>   23| import hashlib
     24| import json
     25| import logging
   ---
```
## R008 | Aryan-20-04/mdrap :: scripts/gen_claims.py | 592 lines | kw_lines=3
```
     42|     repo_root: str | os.PathLike[str] = _REPO_ROOT,
     43| ) -> str | None:
>>   44|     """Validate manifest commit provenance via full SHA-1 format and Git ancestry.
     45| 
     46|     Returns None when valid, or a diagnostic error string when invalid or unverifiable.
   ---
     49|     if not isinstance(commit, str) or not _FULL_SHA1_RE.fullmatch(commit):
     50|         return (
>>   51|             "Field 'commit' must be a full 40-character lowercase Git SHA-1 identifier, "
     52|             f"found {commit!r}"
     53|         )
   ---
    377|     elif not isinstance(commit_val, str) or not _FULL_SHA1_RE.fullmatch(commit_val):
    378|         mismatches.append(
>>  379|             "Field 'commit' must be a full 40-character lowercase Git SHA-1 identifier, "
    380|             f"found {commit_val!r}"
    381|         )
   ---
```
## R009 | Aryan-20-04/mdrap :: src/mdrap/cli/operations.py | 2355 lines | kw_lines=2
```
    686| def cmd_incident(args):
    687|     """Manage data quality incidents and forensic evidence."""
>>  688|     import hashlib
    689|     from datetime import datetime, timezone
    690|     from ..incidents import IncidentManager
   ---
    821|         quality_status = lead_prov.get("quality_status", "SUSPICIOUS")
    822|         payload_sha256 = lead_prov.get(
>>  823|             "payload_sha256", hashlib.sha256(b"incident").hexdigest()
    824|         )
    825| 
   ---
```
## R010 | Aryan-20-04/mdrap :: src/mdrap/config_loader.py | 484 lines | kw_lines=2
```
      8| from __future__ import annotations
      9| 
>>   10| import hashlib
     11| import json
     12| import os
   ---
    298|     else:
    299|         data = cfg
>>  300|     return hashlib.sha256(data).hexdigest()
    301| 
    302| 
   ---
```
## R011 | Aryan-20-04/mdrap :: src/mdrap/databento_feed.py | 654 lines | kw_lines=2
```
     15| from __future__ import annotations
     16| 
>>   17| import hashlib
     18| import hmac
     19| import io
   ---
    600|                                 self.api_key.encode("utf-8"),
    601|                                 challenge.encode("utf-8"),
>>  602|                                 hashlib.sha256,
    603|                             ).hexdigest()
    604|                         break
   ---
```
## R012 | Aryan-20-04/mdrap :: src/mdrap/demo_runner.py | 360 lines | kw_lines=4
```
     12| 
     13| from datetime import datetime, timezone
>>   14| import hashlib
     15| import hmac
     16| import json
   ---
    146|     leaf_hash: str, proof: list[tuple[str, str]], root: str
    147| ) -> bool:
>>  148|     curr = hashlib.sha256(b"\x00" + leaf_hash.encode("utf-8")).hexdigest()
    149|     for sibling_hex, pos in proof:
    150|         if pos.upper() == "R":
   ---
>>  151|             curr = hashlib.sha256(
    152|                 b"\x01" + bytes.fromhex(curr) + bytes.fromhex(sibling_hex)
    153|             ).hexdigest()
   ---
    154|         else:
>>  155|             curr = hashlib.sha256(
    156|                 b"\x01" + bytes.fromhex(sibling_hex) + bytes.fromhex(curr)
    157|             ).hexdigest()
   ---
```
## R013 | Aryan-20-04/mdrap :: src/mdrap/engine.py | 3137 lines | kw_lines=6
```
     13| import copy
     14| from dataclasses import dataclass, field
>>   15| import hashlib
     16| import json
     17| import logging
   ---
    616|                             snap_state_dict, sort_keys=True, separators=(",", ":")
    617|                         ).encode("utf-8")
>>  618|                         actual_sha = hashlib.sha256(canonical_bytes).hexdigest()
    619|                         if actual_sha != snap_sha:
    620|                             failed_offsets_snap.add(snap_off)
   ---
   2810|             st_dict, sort_keys=True, separators=(",", ":")
   2811|         ).encode("utf-8")
>> 2812|         state_sha256 = hashlib.sha256(canonical_bytes).hexdigest()
   2813| 
   2814|         if isinstance(target, (str, Path)):
   ---
   2846|                     st_dict, sort_keys=True, separators=(",", ":")
   2847|                 ).encode("utf-8")
>> 2848|                 actual_sha = hashlib.sha256(canonical_bytes).hexdigest()
   2849|                 if actual_sha != expected_sha:
   2850|                     raise ValueError(
   ---
   3000|             st_dict, sort_keys=True, separators=(",", ":")
   3001|         ).encode("utf-8")
>> 3002|         state_sha256 = hashlib.sha256(canonical_bytes).hexdigest()
   3003| 
   3004|         snap_data = {
   ---
   3038|             verify_data.get("state", {}), sort_keys=True, separators=(",", ":")
   3039|         ).encode("utf-8")
>> 3040|         if hashlib.sha256(verify_bytes).hexdigest() != state_sha256:
   3041|             try:
   3042|                 os.remove(tmp_path)
   ---
```
## R014 | Aryan-20-04/mdrap :: src/mdrap/historical_verifier.py | 341 lines | kw_lines=5
```
     12| import argparse
     13| import dataclasses
>>   14| import hashlib
     15| import json
     16| import os
   ---
    165|                 report.last_seq = offset
    166| 
>>  167|                 hashes.append(hashlib.sha256(frame_hdr + payload).digest())
    168| 
    169|         report.merkle_root = self._compute_merkle_root(hashes)
   ---
    226|                 report.records_scanned += 1
    227|                 report.crc32_valid_count += 1
>>  228|                 hashes.append(hashlib.sha256(slot_bytes).digest())
    229| 
    230|         report.merkle_root = self._compute_merkle_root(hashes)
   ---
    282|         """Compute SHA-256 Merkle root from leaf node hashes."""
    283|         if not hashes:
>>  284|             return hashlib.sha256(b"").hexdigest()
    285| 
    286|         current = list(hashes)
   ---
    289|             for i in range(0, len(current), 2):
    290|                 if i + 1 < len(current):
>>  291|                     combined = hashlib.sha256(current[i] + current[i + 1]).digest()
    292|                 else:
    293|                     combined = current[i]
   ---
```
## R015 | Aryan-20-04/mdrap :: src/mdrap/incidents.py | 488 lines | kw_lines=1
```
      8| 
      9| from dataclasses import asdict, dataclass, field
>>   10| import hashlib
     11| import json
     12| import sqlite3
   ---
```
## R016 | Aryan-20-04/mdrap :: src/mdrap/ingestlog.py | 2231 lines | kw_lines=4
```
     10| import bisect
     11| from dataclasses import asdict, dataclass, field
>>   12| import hashlib
     13| import json
     14| import logging
   ---
   1354|         import builtins
   1355| 
>> 1356|         h = hashlib.sha256()
   1357|         with builtins.open(filepath, "rb") as f:
   1358|             while True:
   ---
   1398|             for s in manifest.segments
   1399|         )
>> 1400|         manifest.manifest_hash = hashlib.sha256(
   1401|             manifest_body.encode("utf-8")
   1402|         ).hexdigest()
   ---
   1587|             for s in manifest.segments
   1588|         )
>> 1589|         recomputed_manifest_hash = hashlib.sha256(
   1590|             manifest_body.encode("utf-8")
   1591|         ).hexdigest()
   ---
```
## R017 | Aryan-20-04/mdrap :: src/mdrap/provenance.py | 933 lines | kw_lines=8
```
     18| from dataclasses import asdict, dataclass, field
     19| from enum import Enum
>>   20| import hashlib
     21| import json
     22| import logging
   ---
     60|     """Compute deterministic SHA-256 hash of a raw message payload."""
     61|     if wire is None:
>>   62|         return hashlib.sha256(b"").hexdigest()
     63|     if isinstance(wire, bytes):
     64|         payload_bytes = wire
   ---
     69|     else:
     70|         payload_bytes = str(wire).encode("utf-8")
>>   71|     return hashlib.sha256(payload_bytes).hexdigest()
     72| 
     73| 
   ---
    102|                 self,
    103|                 "lineage_hash",
>>  104|                 hashlib.sha256(manifest.encode("utf-8")).hexdigest(),
    105|             )
    106| 
   ---
    844|     """Compute deterministic lineage hash binding raw frame and canonical outcome."""
    845|     manifest = f"{event_id}:{raw_id}:{provider}:{instrument}:{data_mode}:{payload_sha256}:{quality_status}:{processing_timestamp}"
>>  846|     return hashlib.sha256(manifest.encode("utf-8")).hexdigest()
    847| 
    848| 
   ---
    915|     if expected_root is not None:
    916|         leaf_input = evidence["integrity"].get("entry_hash") or claimed_lineage_hash
>>  917|         curr = hashlib.sha256(b"\x00" + leaf_input.encode("utf-8")).hexdigest()
    918|         if merkle_proof:
    919|             for sibling_hex, pos in merkle_proof:
   ---
    920|                 if pos.upper() == "R":
>>  921|                     curr = hashlib.sha256(
    922|                         b"\x01" + bytes.fromhex(curr) + bytes.fromhex(sibling_hex)
    923|                     ).hexdigest()
   ---
    924|                 else:
>>  925|                     curr = hashlib.sha256(
    926|                         b"\x01" + bytes.fromhex(sibling_hex) + bytes.fromhex(curr)
    927|                     ).hexdigest()
   ---
```
## R018 | Aryan-20-04/mdrap :: src/mdrap/replay.py | 844 lines | kw_lines=6
```
     15| 
     16| import contextlib
>>   17| import hashlib
     18| import json
     19| import sqlite3
   ---
    551|         if not raw_events:
    552|             report["is_equivalent"] = True
>>  553|             report["state_hash"] = hashlib.sha256(b"EMPTY_STATE").hexdigest()
    554|             report["events_hash"] = hashlib.sha256(b"EMPTY_EVENTS").hexdigest()
    555|             return report
   ---
    556| 
   ---
    568|             state_dict = final_state.to_dict()
    569|             state_json = json.dumps(state_dict, sort_keys=True)
>>  570|             run_state_hash = hashlib.sha256(state_json.encode("utf-8")).hexdigest()
    571| 
    572|             canonical_records = []
   ---
    605|                     )
    606|             events_json = json.dumps(canonical_records, sort_keys=True)
>>  607|             run_events_hash = hashlib.sha256(events_json.encode("utf-8")).hexdigest()
    608| 
    609|             report["runs"].append(
   ---
    824|             sort_keys=True,
    825|         )
>>  826|         state_hash = hashlib.sha256(digest_manifest.encode("utf-8")).hexdigest()
    827| 
    828|         # Update incident record with reproduction proof
   ---
```
## R019 | Aryan-20-04/mdrap :: src/mdrap/security.py | 1338 lines | kw_lines=7
```
     14| import builtins
     15| import enum
>>   16| import hashlib
     17| import hmac
     18| import json
   ---
     60|         raise ValueError("MDRAP_API_KEY_SALT is required to hash API keys")
     61|     return hmac.new(
>>   62|         salt.encode("utf-8"), token.encode("utf-8"), hashlib.sha256
     63|     ).hexdigest()
     64| 
   ---
    204|     def hash_leaf(data: str) -> str:
    205|         """Leaf hash with 0x00 domain separator prefix."""
>>  206|         return hashlib.sha256(b"\x00" + data.encode("utf-8")).hexdigest()
    207| 
    208|     @staticmethod
   ---
    209|     def hash_node(left_hex: str, right_hex: str) -> str:
    210|         """Internal node hash with 0x01 domain separator prefix."""
>>  211|         return hashlib.sha256(
    212|             b"\x01" + bytes.fromhex(left_hex) + bytes.fromhex(right_hex)
    213|         ).hexdigest()
   ---
    217|         """Compute the Merkle root hash of a sequence of leaf strings."""
    218|         if not leaf_data_list:
>>  219|             return hashlib.sha256(b"").hexdigest()
    220| 
    221|         current_level = [cls.hash_leaf(x) for x in leaf_data_list]
   ---
    504|     def _hash_candidates(key: str) -> tuple[str, str]:
    505|         """Return (salted_hash, legacy_sha256_hash) for dual-lookups."""
>>  506|         return (hash_api_key(key), hashlib.sha256(key.encode("utf-8")).hexdigest())
    507| 
    508|     def __contains__(self, key: object) -> bool:
   ---
    552|             hmac.compare_digest(legacy_ent.token_hash or "", h_legacy)
    553|             or hmac.compare_digest(
>>  554|                 hashlib.sha256(key.encode("utf-8")).hexdigest(), h_legacy
    555|             )
    556|         ):
   ---
```
## R020 | Aryan-20-04/mdrap :: src/mdrap/shm.py | 1342 lines | kw_lines=2
```
     19| from collections.abc import Generator
     20| from enum import Enum
>>   21| import hashlib
     22| import logging
     23| import os
   ---
     57|     if not prefix_raw:
     58|         prefix_raw = "shm"
>>   59|     digest = hashlib.sha256(clean.encode("utf-8")).hexdigest()[:16]
     60|     return f"{prefix_raw}_{digest}"
     61| 
   ---
```
## R021 | Aryan-20-04/mdrap :: src/mdrap/storage_audit.py | 549 lines | kw_lines=4
```
      6| from __future__ import annotations
      7| 
>>    8| import hashlib
      9| import hmac
     10| import json
   ---
    129|         ts = timestamp if timestamp is not None else time.time()
    130|         leaves = [
>>  131|             hashlib.sha256(
    132|                 json.dumps(row, default=str, sort_keys=True).encode("utf-8")
    133|             ).digest()
   ---
    348|         count, head = self.get_audit_anchor()
    349|         msg = f"{count}:{head}".encode("utf-8")
>>  350|         sig = hmac.new(secret_key, msg, hashlib.sha256).hexdigest()
    351|         return {"count": count, "head": head, "signature": sig}
    352| 
   ---
    366|         expected_sig = checkpoint.get("signature", "")
    367|         msg = f"{count}:{head}".encode("utf-8")
>>  368|         computed_sig = hmac.new(secret_key, msg, hashlib.sha256).hexdigest()
    369|         return hmac.compare_digest(computed_sig, expected_sig)
    370| 
   ---
```
## R022 | Aryan-20-04/mdrap :: tools/demo/run_demo.py | 456 lines | kw_lines=1
```
     28| 
     29| import argparse
>>   30| import hashlib
     31| import json
     32| import os
   ---
```
## R023 | Aryan-20-04/mdrap :: tools/replay_l2.py | 2889 lines | kw_lines=2
```
     29| from datetime import datetime
     30| import gzip
>>   31| import hashlib
     32| import heapq
     33| import json
   ---
   1709|     )
   1710| 
>> 1711|     digest = hashlib.sha256()
   1712| 
   1713|     e2e_lat_ns: list[int] = []
   ---
```
## R024 | Aryan-20-04/mdrap :: tools/run_live_observation.py | 242 lines | kw_lines=2
```
     21| from mdrap.storage import Store
     22| from mdrap.provenance import ProvenanceTracker, EventProvenance
>>   23| import hashlib
     24| 
     25| 
   ---
     94|             "utf-8"
     95|         )
>>   96|         payload_hash = hashlib.sha256(payload_bytes).hexdigest()
     97| 
     98|         q_status_str = (
   ---
```
## R025 | GravitLauncher/Launcher :: components/launcher-api/src/main/java/pro/gravit/launcher/base/events/request/GetPublicKeyRequestEvent.java | 26 lines | kw_lines=5
```
      8| public class GetPublicKeyRequestEvent extends RequestEvent {
      9|     public byte[] rsaPublicKey;
>>   10|     public byte[] ecdsaPublicKey;
     11| 
     12|     public GetPublicKeyRequestEvent(byte[] rsaPublicKey, byte[] ecdsaPublicKey) {
   ---
     13|         this.rsaPublicKey = rsaPublicKey;
     14|         this.ecdsaPublicKey = ecdsaPublicKey;
   ---
     15|     }
     16| 
   ---
>>   17|     public GetPublicKeyRequestEvent(RSAPublicKey rsaPublicKey, ECPublicKey ecdsaPublicKey) {
     18|         this.rsaPublicKey = rsaPublicKey.getEncoded();
     19|         this.ecdsaPublicKey = ecdsaPublicKey.getEncoded();
   ---
     20|     }
     21| 
   ---
```
## R026 | GravitLauncher/Launcher :: components/launcher-api/src/main/java/pro/gravit/launcher/base/request/RequestFeatureHttpAPIImpl.java | 558 lines | kw_lines=2
```
    263|             var res = result.getOrThrow();
    264|             try {
>>  265|                 var privateKey = SecurityHelper.toPrivateECDSAKey(Base64.getDecoder().decode(Launcher.getConfig().ecdsaBuildPrivateKey));
    266|                 var publicKey = SecurityHelper.toPublicECDSAKey(Base64.getDecoder().decode(Launcher.getConfig().ecdsaBuildPublicKey));
    267|                 var signedData = SecurityHelper.sign(Base64.getDecoder().decode(result.result().data()), privateKey);
   ---
    268|                 return HttpHelper.sendAsync(client, HttpRequest.newBuilder()
   ---
```
## R027 | GravitLauncher/Launcher :: components/launcher-client/src/main/java/pro/gravit/launcher/client/ClientLauncherEntryPoint.java | 331 lines | kw_lines=1
```
    169|         AuthService.uuid = params.playerProfile.uuid;
    170|         KeyService.serverRsaPublicKey = Launcher.getConfig().rsaPublicKey;
>>  171|         KeyService.serverEcPublicKey = Launcher.getConfig().ecdsaPublicKey;
    172|         modulesManager.invokeEvent(new ClientProcessReadyEvent(params));
    173|         logger.debug("Starting JVM and client WatchService");
   ---
```
## R028 | GravitLauncher/Launcher :: components/launchserver/src/main/java/pro/gravit/launchserver/auth/core/openid/OpenIDAuthCoreProvider.java | 183 lines | kw_lines=2
```
    118|                 .claim("preferred_username", user.getUsername())
    119|                 .expiration(Date.from(Instant.now().plus(24, ChronoUnit.HOURS)))
>>  120|                 .signWith(server.keyAgreementManager.ecdsaPrivateKey)
    121|                 .compact();
    122|     }
   ---
    126|             var parser = Jwts.parser()
    127|                     .requireIssuer("LaunchServer")
>>  128|                     .verifyWith(server.keyAgreementManager.ecdsaPublicKey)
    129|                     .build();
    130|             var claims = parser.parseSignedClaims(accessToken);
   ---
```
## R029 | GravitLauncher/Launcher :: components/launchserver/src/main/java/pro/gravit/launchserver/binary/SignerJar.java | 278 lines | kw_lines=1
```
    260| 
    261|     /**
>>  262|      * Signs the .SIG file and writes the signature (.RSA file) to the JAR.
    263|      *
    264|      * @throws RuntimeException if the signing failed
   ---
```
## R030 | GravitLauncher/Launcher :: components/launchserver/src/main/java/pro/gravit/launchserver/command/hash/IndexAssetCommand.java | 115 lines | kw_lines=1
```
    104| 
    105|             // Add to index and copy file
>>  106|             String digest = SecurityHelper.toHex(SecurityHelper.digest(DigestAlgorithm.SHA1, file));
    107|             IndexObject obj = new IndexObject(attrs.size(), digest);
    108|             objects.add(name, Launcher.gsonManager.gson.toJsonTree(obj));
   ---
```
## R031 | GravitLauncher/Launcher :: components/launchserver/src/main/java/pro/gravit/launchserver/config/LaunchServerConfig.java | 321 lines | kw_lines=1
```
    227|         public String keyAlias = "myname";
    228|         public String keyPass = "mypass";
>>  229|         public String metaInfKeyName = "SIGNUMO.RSA";
    230|         public String metaInfSfName = "SIGNUMO.SF";
    231|         public String signAlgo = "SHA256WITHRSA";
   ---
```
## R032 | GravitLauncher/Launcher :: components/launchserver/src/main/java/pro/gravit/launchserver/helper/SignHelper.java | 165 lines | kw_lines=5
```
     97|     }
     98| 
>>   99|     public static MessageDigest hasher() {
    100|         try {
    101|             return MessageDigest.getInstance(hashFunctionName);
   ---
    102|         } catch (NoSuchAlgorithmException e) {
    103|             return null;
   ---
    110|     public static class HashingOutputStream extends OutputStream {
    111|         public final OutputStream out;
>>  112|         public final MessageDigest hasher;
    113| 
    114|         public HashingOutputStream(OutputStream out, MessageDigest hasher) {
   ---
    115|             this.out = out;
    116|             this.hasher = hasher;
   ---
    154|      */
    155|     public static class HashingNonClosingOutputStream extends HashingOutputStream {
>>  156|         public HashingNonClosingOutputStream(OutputStream out, MessageDigest hasher) {
    157|             super(out, hasher);
    158|         }
   ---
```
## R033 | GravitLauncher/Launcher :: components/launchserver/src/main/java/pro/gravit/launchserver/manangers/KeyAgreementManager.java | 79 lines | kw_lines=19
```
     18| 
     19| public class KeyAgreementManager {
>>   20|     public final ECPublicKey ecdsaPublicKey;
     21|     public final ECPrivateKey ecdsaPrivateKey;
     22|     public final RSAPublicKey rsaPublicKey;
   ---
     23|     public final RSAPrivateKey rsaPrivateKey;
   ---
     25|     public final Path keyDirectory;
     26| 
>>   27|     public KeyAgreementManager(ECPublicKey ecdsaPublicKey, ECPrivateKey ecdsaPrivateKey, RSAPublicKey rsaPublicKey, RSAPrivateKey rsaPrivateKey, String legacySalt) {
     28|         this.ecdsaPublicKey = ecdsaPublicKey;
     29|         this.ecdsaPrivateKey = ecdsaPrivateKey;
   ---
     30|         this.rsaPublicKey = rsaPublicKey;
   ---
     31|         this.rsaPrivateKey = rsaPrivateKey;
   ---
     36|     public KeyAgreementManager(Path keyDirectory) throws IOException, InvalidKeySpecException {
     37|         this.keyDirectory = keyDirectory;
>>   38|         Path ecdsaPublicKeyPath = keyDirectory.resolve("ecdsa_id.pub"), ecdsaPrivateKeyPath = keyDirectory.resolve("ecdsa_id");
     39|         Logger logger = LogManager.getLogger();
     40|         if (IOHelper.isFile(ecdsaPublicKeyPath) && IOHelper.isFile(ecdsaPrivateKeyPath)) {
   ---
     41|             logger.info("Reading ECDSA keypair");
     42|             ecdsaPublicKey = SecurityHelper.toPublicECDSAKey(IOHelper.read(ecdsaPublicKeyPath));
   ---
     43|             ecdsaPrivateKey = SecurityHelper.toPrivateECDSAKey(IOHelper.read(ecdsaPrivateKeyPath));
   ---
     44|         } else {
   ---
     45|             logger.info("Generating ECDSA keypair");
   ---
     46|             KeyPair pair = SecurityHelper.genECDSAKeyPair(new SecureRandom());
     47|             ecdsaPublicKey = (ECPublicKey) pair.getPublic();
   ---
     48|             ecdsaPrivateKey = (ECPrivateKey) pair.getPrivate();
     49| 
   ---
     50|             // Write key pair list
   ---
>>   51|             logger.info("Writing ECDSA keypair list");
     52|             IOHelper.write(ecdsaPublicKeyPath, ecdsaPublicKey.getEncoded());
     53|             IOHelper.write(ecdsaPrivateKeyPath, ecdsaPrivateKey.getEncoded());
   ---
     54|         }
   ---
     55|         Path rsaPublicKeyPath = keyDirectory.resolve("rsa_id.pub"), rsaPrivateKeyPath = keyDirectory.resolve("rsa_id");
   ---
     56|         if (IOHelper.isFile(rsaPublicKeyPath) && IOHelper.isFile(rsaPrivateKeyPath)) {
>>   57|             logger.info("Reading RSA keypair");
     58|             rsaPublicKey = SecurityHelper.toPublicRSAKey(IOHelper.read(rsaPublicKeyPath));
     59|             rsaPrivateKey = SecurityHelper.toPrivateRSAKey(IOHelper.read(rsaPrivateKeyPath));
   ---
     60|         } else {
>>   61|             logger.info("Generating RSA keypair");
     62|             KeyPair pair = SecurityHelper.genRSAKeyPair(new SecureRandom());
     63|             rsaPublicKey = (RSAPublicKey) pair.getPublic();
   ---
     65| 
     66|             // Write key pair list
>>   67|             logger.info("Writing RSA keypair list");
     68|             IOHelper.write(rsaPublicKeyPath, rsaPublicKey.getEncoded());
     69|             IOHelper.write(rsaPrivateKeyPath, rsaPrivateKey.getEncoded());
   ---
```
## R034 | GravitLauncher/Launcher :: components/launchserver/src/main/java/pro/gravit/launchserver/socket/response/management/GetPublicKeyResponse.java | 18 lines | kw_lines=1
```
     14|     @Override
     15|     public void execute(ChannelHandlerContext ctx, Client client) {
>>   16|         sendResult(new GetPublicKeyRequestEvent(server.keyAgreementManager.rsaPublicKey, server.keyAgreementManager.ecdsaPublicKey));
     17|     }
     18| }
   ---
```
## R035 | GravitLauncher/Launcher :: components/launchserver/src/main/java/pro/gravit/launchserver/socket/response/update/LauncherResponse.java | 104 lines | kw_lines=2
```
     67|                 .claim("checkSign", true)
     68|                 .setExpiration(Date.from(LocalDateTime.now().plusSeconds(server.config.netty.security.launcherTokenExpire).toInstant(ZoneOffset.UTC)))
>>   69|                 .signWith(server.keyAgreementManager.ecdsaPrivateKey, SignatureAlgorithm.ES256)
     70|                 .compact();
     71|     }
   ---
     77|         public LauncherTokenVerifier(LaunchServer server) {
     78|             parser = Jwts.parser()
>>   79|                     .verifyWith(server.keyAgreementManager.ecdsaPublicKey)
     80|                     .requireIssuer("LaunchServer")
     81|                     .build();
   ---
```
## R036 | GravitLauncher/Launcher :: components/serverwrapper/src/main/java/pro/gravit/launcher/server/setup/ServerWrapperSetup.java | 163 lines | kw_lines=1
```
     97|                 GetPublicKeyRequestEvent publicKeyRequestEvent = new GetPublicKeyRequest().request();
     98|                 wrapper.config.encodedServerRsaPublicKey = publicKeyRequestEvent.rsaPublicKey;
>>   99|                 wrapper.config.encodedServerEcPublicKey = publicKeyRequestEvent.ecdsaPublicKey;
    100|                 break;
    101|             } catch (Throwable e) {
   ---
```
## R037 | Hamidooh/witness-vault :: src/witness_vault/cli.py | 291 lines | kw_lines=1
```
    178|     print(f"    Public Hint:   {data.get('public_hint') or '(none)'}")
    179|     print(f"    Sealed At:     {data.get('sealed_at', 'unknown')}")
>>  180|     print(f"    Cipher:        {data.get('cipher', 'AES-256-GCM')}")
    181|     print(f"    KDF:           {data.get('kdf', 'PBKDF2-HMAC-SHA256')}")
    182|     print(f"    Iterations:    {data.get('iterations', 600000):,}")
   ---
```
## R038 | Hamidooh/witness-vault :: src/witness_vault/template.py | 815 lines | kw_lines=3
```
    447|         <div class="spec-item">
    448|           <div>ENCRYPTION CIPHER</div>
>>  449|           <div class="spec-val">AES-256-GCM</div>
    450|         </div>
    451|         <div class="spec-item">
   ---
    620|           { name: 'PBKDF2', salt: salt, iterations: iterations, hash: 'SHA-256' },
    621|           baseKey,
>>  622|           { name: 'AES-GCM', length: 256 },
    623|           false,
    624|           ['decrypt']
   ---
    626| 
    627|         const decryptedBuffer = await window.crypto.subtle.decrypt(
>>  628|           { name: 'AES-GCM', iv: iv },
    629|           key,
    630|           ciphertext
   ---
```
## R039 | HathorNetwork/hathor-core :: hathor/__init__.py | 67 lines | kw_lines=2
```
     29|     VertexId,
     30| )
>>   31| from hathor.nanocontracts.utils import json_dumps, sha3, verify_ecdsa
     32| from hathor.version import __version__
     33| 
   ---
     62|     'VertexId',
     63|     'sha3',
>>   64|     'verify_ecdsa',
     65|     'json_dumps',
     66|     '__version__',
   ---
```
## R040 | HathorNetwork/hathor-core :: hathor/consensus/poa/poa.py | 96 lines | kw_lines=3
```
      4| from __future__ import annotations
      5| 
>>    6| import hashlib
      7| from dataclasses import dataclass
      8| from typing import TYPE_CHECKING
   ---
     29|     poa_data += vertex_serializer.serialize_block_base_graph(block)  # Block-level graph without poa fields
     30|     poa_data += block.get_struct_nonce()
>>   31|     hashed_poa_data = hashlib.sha256(poa_data).digest()
     32|     return hashed_poa_data
     33| 
   ---
     87|         public_key = get_public_key_from_bytes_compressed(public_key_bytes)
     88|         try:
>>   89|             public_key.verify(block.signature, hashed_poa_data, ec.ECDSA(hashes.SHA256()))
     90|         except CryptographyInvalidSignature:
     91|             # the signer_id is correct, but not the signature
   ---
```
## R041 | HathorNetwork/hathor-core :: hathor/nanocontracts/execution/block_executor.py | 376 lines | kw_lines=2
```
      6| from __future__ import annotations
      7| 
>>    8| import hashlib
      9| import traceback
     10| from dataclasses import dataclass
   ---
    223|             yield NCEndTransaction(tx=tx)
    224| 
>>  225|         seed_hasher = hashlib.sha256(block.hash)
    226| 
    227|         for tx in nc_sorted_calls:
   ---
```
## R042 | HathorNetwork/hathor-core :: hathor/nanocontracts/utils.py | 102 lines | kw_lines=5
```
      4| from __future__ import annotations
      5| 
>>    6| import hashlib
      7| from types import ModuleType
      8| 
   ---
     24|     json_dumps,
     25|     sha3,
>>   26|     verify_ecdsa,
     27| )
     28| 
   ---
     58|     assert isinstance(nano_header.tx, Transaction)
     59|     data = nano_header.tx.get_sighash_all_data()
>>   60|     signature = privkey.sign(data, ec.ECDSA(hashes.SHA256()))
     61| 
     62|     nano_header.nc_script = P2PKH.create_input_data(public_key_bytes=pubkey_bytes, signature=signature)
   ---
     73|     assert isinstance(nano_header.tx, Transaction)
     74|     data = nano_header.tx.get_sighash_all_data()
>>   75|     data_hash = hashlib.sha256(data).digest()
     76|     signature = privkey.sign(data_hash)
     77| 
   ---
     98|     assert isinstance(nano_header.tx, Transaction)
     99|     data = nano_header.tx.get_sighash_all_data()
>>  100|     signatures = [privkey.sign(data, ec.ECDSA(hashes.SHA256())) for privkey in sign_privkeys]
    101| 
    102|     nano_header.nc_script = MultiSig.create_input_data(redeem_script, signatures)
   ---
```
## R043 | HathorNetwork/hathor-core :: hathor/p2p/peer.py | 565 lines | kw_lines=12
```
     24| 
     25| import base64
>>   26| import hashlib
     27| import json
     28| from dataclasses import dataclass, field
   ---
     36| from cryptography.hazmat.backends import default_backend
     37| from cryptography.hazmat.primitives import hashes, serialization
>>   38| from cryptography.hazmat.primitives.asymmetric import padding, rsa
     39| from OpenSSL.crypto import X509, PKey
     40| from structlog import get_logger
   ---
     65| 
     66| 
>>   67| def _parse_pubkey(pubkey_string: str) -> rsa.RSAPublicKey:
     68|     """ Helper function to parse a public key from string."""
     69|     public_key_der = base64.b64decode(pubkey_string)
   ---
     73| 
     74| 
>>   75| def _parse_privkey(privkey_string: str) -> rsa.RSAPrivateKeyWithSerialization:
     76|     """ Helper function to parse a private key from string."""
     77|     private_key_der = base64.b64decode(privkey_string)
   ---
     81| 
     82| 
>>   83| def _calculate_peer_id(public_key: rsa.RSAPublicKey) -> PeerId:
     84|     """ Helper function to calculate a peer id from a public key."""
     85|     public_der = public_key.public_bytes(
   ---
     87|         format=serialization.PublicFormat.SubjectPublicKeyInfo,
     88|     )
>>   89|     h1 = hashlib.sha256(public_der)
     90|     h2 = hashlib.sha256(h1.digest())
     91|     return PeerId(h2.digest())
   ---
     92| 
   ---
    263| 
    264|     _peer: UnverifiedPeer
>>  265|     public_key: rsa.RSAPublicKey
    266| 
    267|     @property
   ---
    387| 
    388|     _public_peer: PublicPeer
>>  389|     private_key: rsa.RSAPrivateKeyWithSerialization
    390|     _source_file: str | None = None
    391| 
   ---
    399| 
    400|     @property
>>  401|     def public_key(self) -> rsa.RSAPublicKey:
    402|         return self._public_peer.public_key
    403| 
   ---
    467|         It also calculates the id of this peer, based on its public key.
    468|         """
>>  469|         # https://security.stackexchange.com/questions/5096/rsa-vs-dsa-for-ssh-authentication-keys
    470|         private_key = rsa.generate_private_key(
    471|             public_exponent=65537,
   ---
    472|             key_size=key_size,
   ---
```
## R044 | HathorNetwork/hathor-core :: hathor/p2p/utils.py | 250 lines | kw_lines=1
```
     11| from cryptography.hazmat.backends import default_backend
     12| from cryptography.hazmat.primitives import hashes
>>   13| from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
     14| from cryptography.hazmat.primitives.serialization import load_pem_private_key
     15| from cryptography.x509 import Certificate
   ---
```
## R045 | HathorNetwork/hathor-core :: hathor/stratum/stratum.py | 962 lines | kw_lines=1
```
      3| 
      4| from abc import ABC, abstractmethod
>>    5| from hashlib import sha256
      6| from itertools import count
      7| from json import JSONDecodeError
   ---
```
## R046 | HathorNetwork/hathor-core :: hathor/transaction/base_transaction.py | 1069 lines | kw_lines=8
```
      6| import base64
      7| import datetime
>>    8| import hashlib
      9| import time
     10| import weakref
   ---
     32| 
     33| if TYPE_CHECKING:
>>   34|     from _hashlib import HASH
     35| 
     36|     from hathor.conf.settings import HathorSettings
   ---
    534|         :rtype: bytes
    535|         """
>>  536|         funds_hash = hashlib.sha256()
    537|         funds_hash.update(self.get_funds_struct())
    538|         return funds_hash.digest()
   ---
    544|         :rtype: bytes
    545|         """
>>  546|         h = hashlib.sha256()
    547|         h.update(self.get_graph_struct())
    548|         h.update(self.get_headers_struct())
   ---
    563| 
    564|         :return: A partial hash of the transaction
>>  565|         :rtype: :py:class:`_hashlib.HASH`
    566|         """
    567|         calculate_hash1 = hashlib.sha256()
   ---
    568|         calculate_hash1.update(self.get_mining_header_without_nonce())
    569|         return calculate_hash1
   ---
    575| 
    576|         :param part1: A partial hash of the transaction, usually from `calculate_hash1`
>>  577|         :type part1: :py:class:`_hashlib.HASH`
    578| 
    579|         :return: The transaction hash
   ---
    582|         part1.update(self.nonce.to_bytes(self.HASH_NONCE_SIZE, byteorder='big', signed=False))
    583|         # SHA256D gets the hash in littlean format. Reverse the bytes to get the big-endian representation.
>>  584|         return hashlib.sha256(part1.digest()).digest()[::-1]
    585| 
    586|     def calculate_hash(self) -> bytes:
   ---
```
## R047 | HathorNetwork/hathor-core :: hathor/transaction/scripts/opcode.py | 665 lines | kw_lines=2
```
    253|         raise ScriptError('OP_CHECKSIG: pubkey is not a public key') from e
    254|     try:
>>  255|         public_key.verify(signature, context.extras.tx.get_sighash_all_data(), ec.ECDSA(hashes.SHA256()))
    256|         # valid, push true to stack
    257|         context.stack.append(1)
   ---
    306|         raise ScriptError('OP_CHECKDATASIG: pubkey is not a public key') from e
    307|     try:
>>  308|         public_key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
    309|         # valid, push true to stack
    310|         context.stack.append(data)
   ---
```
## R048 | HathorNetwork/hathor-core :: hathor/wallet/hd_wallet.py | 323 lines | kw_lines=3
```
      2| # SPDX-License-Identifier: Apache-2.0
      3| 
>>    4| import hashlib
      5| from typing import TYPE_CHECKING, Any, Optional
      6| 
   ---
     16|     from pycoin.key.Key import Key
     17| 
>>   18| # TODO pycoin BIP32 uses their own ecdsa library to generate key that does not use OpenSSL
     19| # We must check if this brings any security problem to us later
     20| 
   ---
    319|             :rtype: tuple[bytes, bytes]
    320|         """
>>  321|         prehashed_msg = hashlib.sha256(hashlib.sha256(data_to_sign).digest()).digest()
    322|         signature = private_key.sign(prehashed_msg)
    323|         return private_key.sec(), signature
   ---
```
## R049 | HathorNetwork/hathor-core :: hathor/wallet/util.py | 98 lines | kw_lines=4
```
      2| # SPDX-License-Identifier: Apache-2.0
      3| 
>>    4| import hashlib
      5| from typing import Optional
      6| 
   ---
     70|     address.extend(redeem_script_hash)
     71| 
>>   72|     checksum = hashlib.sha256(hashlib.sha256(address).digest()).digest()[:4]
     73|     address.extend(checksum)
     74| 
   ---
     94|     private_key = get_private_key_from_bytes(private_key_bytes, password=password)
     95|     data_to_sign = tx.get_sighash_all()
>>   96|     hashed_data = hashlib.sha256(data_to_sign).digest()
     97|     signature = private_key.sign(hashed_data, ec.ECDSA(hashes.SHA256()))
     98|     return signature
   ---
   ---
```
## R050 | HathorNetwork/hathor-core :: hathor/wallet/wallet.py | 212 lines | kw_lines=3
```
      2| # SPDX-License-Identifier: Apache-2.0
      3| 
>>    4| import hashlib
      5| import json
      6| import os
   ---
    208|         """
    209|         public_key_bytes = get_public_key_bytes_compressed(private_key.public_key())
>>  210|         hashed_data = hashlib.sha256(data_to_sign).digest()
    211|         signature = private_key.sign(hashed_data, ec.ECDSA(hashes.SHA256()))
    212|         return public_key_bytes, signature
   ---
   ---
```
## R051 | HathorNetwork/hathor-core :: hathor_cli/events_simulator/external_scenario.py | 54 lines | kw_lines=2
```
      2| # SPDX-License-Identifier: Apache-2.0
      3| 
>>    4| import hashlib
      5| import importlib.util
      6| from pathlib import Path
   ---
     38|         if not file_path.is_file():
     39|             raise ValueError(f'External scenario file not found: {file_path}')
>>   40|         module_name = '_hathor_external_' + hashlib.md5(str(file_path).encode()).hexdigest()[:8]
     41|         spec = importlib.util.spec_from_file_location(module_name, file_path)
     42|         if spec is None:
   ---
```
## R052 | HathorNetwork/hathor-core :: hathor_cli/oracle_encode_data.py | 60 lines | kw_lines=1
```
     38|         private_key_bytes = base64.b64decode(key_file.read())
     39|     private_key = get_private_key_from_bytes(private_key_bytes)
>>   40|     signature = private_key.sign(binary_data, ec.ECDSA(hashes.SHA256()))
     41|     print('signature (base64):', base64.b64encode(signature).decode('utf-8'))
     42| 
   ---
```
## R053 | HathorNetwork/hathor-core :: hathorlib/hathorlib/base_transaction.py | 790 lines | kw_lines=8
```
      4| import base64
      5| import datetime
>>    6| import hashlib
      7| from abc import ABC, abstractmethod
      8| from enum import IntEnum
   ---
     11| from typing import Any, ClassVar, Dict, List, Optional, Tuple, Type
     12| 
>>   13| from _hashlib import HASH
     14| 
     15| from hathorlib.conf import HathorSettings
   ---
    379|         :rtype: bytes
    380|         """
>>  381|         funds_hash = hashlib.sha256()
    382|         funds_hash.update(self.get_funds_struct())
    383|         return funds_hash.digest()
   ---
    389|         :rtype: bytes
    390|         """
>>  391|         h = hashlib.sha256()
    392|         h.update(self.get_graph_struct())
    393|         h.update(self.get_headers_struct())
   ---
    408| 
    409|         :return: A partial hash of the transaction
>>  410|         :rtype: :py:class:`_hashlib.HASH`
    411|         """
    412|         calculate_hash1 = hashlib.sha256()
   ---
    413|         calculate_hash1.update(self.get_mining_header_without_nonce())
    414|         return calculate_hash1
   ---
    420| 
    421|         :param part1: A partial hash of the transaction, usually from `calculate_hash1`
>>  422|         :type part1: :py:class:`_hashlib.HASH`
    423| 
    424|         :return: The transaction hash
   ---
    427|         part1.update(self.nonce.to_bytes(self.HASH_NONCE_SIZE, byteorder='big', signed=False))
    428|         # SHA256D gets the hash in littlean format. Reverse the bytes to get the big-endian representation.
>>  429|         return hashlib.sha256(part1.digest()).digest()[::-1]
    430| 
    431|     def calculate_hash(self) -> bytes:
   ---
```
## R054 | HathorNetwork/hathor-core :: hathorlib/hathorlib/nanocontracts/rng.py | 79 lines | kw_lines=2
```
      6| from typing import Sequence, TypeVar, final
      7| 
>>    8| from cryptography.hazmat.primitives.ciphers import Cipher, CipherContext, algorithms
      9| 
     10| from hathorlib.nanocontracts.faux_immutable import FauxImmutable, __set_faux_immutable__
   ---
     33| 
     34|         algorithm = algorithms.ChaCha20(key, nonce)
>>   35|         cipher = Cipher(algorithm, mode=None)
     36|         __set_faux_immutable__(self, '__encryptor', cipher.encryptor())
     37| 
   ---
```
## R055 | HathorNetwork/hathor-core :: hathorlib/hathorlib/nanocontracts/simulator/simulator.py | 624 lines | kw_lines=2
```
      7| 
      8| import contextlib
>>    9| import hashlib
     10| import importlib.util
     11| import sys
   ---
    114| 
    115|         # RNG seed state (mirrors block_executor's seed_hasher)
>>  116|         self._seed_hasher = hashlib.sha256(b'simulator')
    117| 
    118|         # Start the first block
   ---
```
## R056 | HathorNetwork/hathor-core :: hathorlib/hathorlib/nanocontracts/utils.py | 112 lines | kw_lines=6
```
      4| from __future__ import annotations
      5| 
>>    6| import hashlib
      7| from collections.abc import Callable
      8| from typing import Any
   ---
     43| def derive_child_contract_id(parent_id: ContractId, salt: bytes, blueprint_id: BlueprintId) -> ContractId:
     44|     """Derives the contract id for a nano contract created by another (parent) contract."""
>>   45|     h = hashlib.sha256()
     46|     h.update(CHILD_CONTRACT_ID_PREFIX)
     47|     h.update(parent_id)
   ---
     53| def derive_child_token_id(parent_id: ContractId, token_symbol: str, *, salt: bytes = b'') -> TokenUid:
     54|     """Derive the token id for a token created by a (parent) contract."""
>>   55|     h = hashlib.sha256()
     56|     h.update(CHILD_TOKEN_ID_PREFIX)
     57|     h.update(parent_id)
   ---
     63| def sha3(data: bytes) -> bytes:
     64|     """Calculate the SHA3-256 of some data."""
>>   65|     return hashlib.sha3_256(data).digest()
     66| 
     67| 
   ---
>>   68| def verify_ecdsa(public_key: bytes, data: bytes, signature: bytes) -> bool:
     69|     """Verify a cryptographic signature using a compressed public key for a SECP256K1 curve."""
     70|     from hathorlib.nanocontracts.exception import NCFail
   ---
     78| 
     79|     try:
>>   80|         pubkey.verify(signature, data, ec.ECDSA(hashes.SHA256()))
     81|         return True
     82|     except InvalidSignature:
   ---
```
## R057 | HathorNetwork/hathor-core :: hathorlib/hathorlib/utils/address.py | 212 lines | kw_lines=6
```
      2| # SPDX-License-Identifier: Apache-2.0
      3| 
>>    4| import hashlib
      5| from typing import Optional, cast
      6| 
   ---
     22|         :rtype: bytes
     23|     """
>>   24|     return hashlib.sha256(hashlib.sha256(address_bytes).digest()).digest()[:4]
     25| 
     26| 
   ---
    194| 
    195| try:
>>  196|     hashlib.new('ripemd160', b'')
    197| except Exception:
    198|     # XXX: the source says "Test-only pure Python RIPEMD160 implementation", however for our case this is acceptable
   ---
    202|     def get_hash160(public_key_bytes: bytes) -> bytes:
    203|         """The input is hashed twice: first with SHA-256 and then with RIPEMD-160"""
>>  204|         key_hash = hashlib.sha256(public_key_bytes)
    205|         return cast(bytes, pycoin.contrib.ripemd160.ripemd160(key_hash.digest()))
    206| else:
   ---
    207|     def get_hash160(public_key_bytes: bytes) -> bytes:
    208|         """The input is hashed twice: first with SHA-256 and then with RIPEMD-160"""
>>  209|         key_hash = hashlib.sha256(public_key_bytes)
    210|         h = hashlib.new('ripemd160')
    211|         h.update(key_hash.digest())
   ---
    212|         return h.digest()
   ---
```
## R058 | Kyros-494/kyros-ai :: server/kyros/intelligence/integrity.py | 299 lines | kw_lines=3
```
     18| from __future__ import annotations
     19| 
>>   20| import hashlib
     21| import json
     22| import secrets
   ---
     74|     canonical = json.dumps(hash_input, sort_keys=True, separators=(",", ":"))
     75| 
>>   76|     return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
     77| 
     78| 
   ---
    110|     """Hash two nodes together to form a parent node."""
    111|     combined = left + right
>>  112|     return hashlib.sha256(combined.encode("utf-8")).hexdigest()
    113| 
    114| 
   ---
```
## R059 | Kyros-494/kyros-ai :: server/kyros/middleware/auth.py | 247 lines | kw_lines=2
```
     19| 
     20| import contextlib
>>   21| import hashlib
     22| import hmac
     23| import json
   ---
     60| def hash_api_key(api_key: str) -> str:
     61|     """Hash an API key with SHA-256. Keys are never stored in plaintext."""
>>   62|     return hmac.new(b"kyros-api-key-pepper", api_key.encode("utf-8"), hashlib.sha256).hexdigest()
     63| 
     64| 
   ---
```
## R060 | Sega757/Chronos-V3-the-Architecture-of-Conjunctive-Transparency-C-T- :: sccs-ace-platform/sccs_core/chronos_logos.py | 101 lines | kw_lines=4
```
      3| import time
      4| import uuid
>>    5| import hashlib
      6| import os
      7| from cryptography.hazmat.primitives.asymmetric import ed25519
   ---
     55| 
     56| def generate_merkle_root(values):
>>   57|     hashes = [hashlib.sha256(str(v).encode('utf-8')).hexdigest() for v in values]
     58| 
     59|     while len(hashes) > 1:
   ---
     63|         for i in range(0, len(hashes), 2):
     64|             combined = hashes[i] + hashes[i+1]
>>   65|             new_hashes.append(hashlib.sha256(combined.encode('utf-8')).hexdigest())
     66|         hashes = new_hashes
     67| 
   ---
     87|     canonical_str = canonical_json(payload)
     88| 
>>   89|     payload_hash = hashlib.sha256(canonical_str.encode('utf-8')).digest()
     90|     message_to_sign = merkle_root.encode('utf-8') + payload_hash
     91|     signature = private_key.sign(message_to_sign)
   ---
```
## R061 | Sega757/Chronos-V3-the-Architecture-of-Conjunctive-Transparency-C-T- :: sccs-ace-platform/sccs_core/posp_consensus.py | 75 lines | kw_lines=2
```
     51|                 """
     52| 
>>   53|                 import hashlib
     54|                 phash = hashlib.sha256(f"slash_{node_id}".encode()).hexdigest()
     55| 
   ---
     56|                 cur.execute(query, (
   ---
```
## R062 | Sega757/Chronos-V3-the-Architecture-of-Conjunctive-Transparency-C-T- :: services/system1_hypothesis_generator/src/generator.py | 62 lines | kw_lines=2
```
     10| from __future__ import annotations
     11| 
>>   12| import hashlib
     13| from dataclasses import dataclass
     14| from typing import Protocol
   ---
     43|             raise GenerationBackendError("query must be non-empty")
     44| 
>>   45|         seed = int.from_bytes(hashlib.sha256(query.encode("utf-8")).digest()[:8], "big")
     46|         rng = np.random.default_rng(seed)
     47| 
   ---
```
## R063 | Sega757/Chronos-V3-the-Architecture-of-Conjunctive-Transparency-C-T- :: services/system2_chronos_verifier/src/server.py | 232 lines | kw_lines=2
```
     10| 
     11| import functools
>>   12| import hashlib
     13| import logging
     14| import os
   ---
     59|     (~140x speedup).
     60|     """
>>   61|     seed = int.from_bytes(hashlib.sha256(content.encode("utf-8")).digest()[:8], "big")
     62|     rng = np.random.default_rng(seed)
     63|     arr = rng.normal(size=16)
   ---
```
## R064 | SimpleLegal/pocket_protector :: pocket_protector/file_keys.py | 614 lines | kw_lines=3
```
     10| import collections
     11| import datetime
>>   12| import hashlib
     13| try:
     14|     from cStringIO import StringIO
   ---
     89|     passphrase = creds.passphrase.encode('utf8')
     90| 
>>   91|     valet_key = hashlib.sha512(passphrase + salt + name).digest()
     92|     # valet key can be used to share credentials
     93|     # without exposing password
   ---
     94|     return nacl.pwhash.argon2id.kdf(
     95|         nacl.public.PrivateKey.SIZE,
>>   96|         valet_key, hashlib.sha512(salt + name).digest()[:16],
     97|         opslimit=OPSLIMIT,
     98|         memlimit=MEMLIMIT)
   ---
```
## R065 | c0r0n3r/cryptolyzer :: cryptolyzer/common/vulnerability.py | 222 lines | kw_lines=3
```
    129|         `Anonymous Diffie-Hellman <https://en.wikipedia.org/wiki/Key-agreement_protocol#Exponential_key_exchange>`__ key
    130|         exchange algorithm.
>>  131|     :param null_encryption: Cipher suite does use `no/null null <https://en.wikipedia.org/wiki/Null_encryption>`__
    132|         encryption
    133|     :param rc4: Cipher suite uses `RC4 stream ciphers <https://en.wikipedia.org/wiki/RC4#Security>`__.
   ---
    134|     :param non_forward_secret: Cipher suite uses key exchange algorithm which does not provide
    135|         `forward secrecy <https://en.wikipedia.org/wiki/Forward_secrecy>`__
   ---
    136|     """
   ---
```
## R066 | c0r0n3r/cryptolyzer :: cryptolyzer/ike/all.py | 99 lines | kw_lines=1
```
     38|             attr.validators.instance_of((AnalyzerResultIkev1Ciphers, AnalyzerResultIkev2Ciphers))
     39|         ),
>>   40|         metadata={'human_readable_name': 'Supported Cipher Suites'}
     41|     )
     42|     extensions: typing.Optional[typing.Union[AnalyzerResultIkev1Extensions, AnalyzerResultIkev2Extensions]] = attr.ib(
   ---
```
## R067 | c0r0n3r/cryptolyzer :: cryptolyzer/ike/ciphers.py | 867 lines | kw_lines=1
```
    137|         # ENCR_CHACHA20_POLY1305) MUST NOT carry a Key Length attribute,
    138|         # so key_length is None on the wire. Take the single bulk cipher
>>  139|         # directly. Variable-key entries (multiple bulk_ciphers — AES,
    140|         # Camellia, Blowfish, …) match the wire key_length to the
    141|         # corresponding per-keysize cipher.
   ---
```
## R068 | c0r0n3r/cryptolyzer :: cryptolyzer/ssh/pubkeys.py | 224 lines | kw_lines=8
```
     87|     _KEY_EXCHANGE_INIT_MESSAGES_BY_TYPE = collections.OrderedDict([
     88|         ((SshHostKeyType.HOST_KEY, Authentication.DSS), SshKeyExchangeInitHostKeyDSS()),
>>   89|         ((SshHostKeyType.HOST_KEY, Authentication.ECDSA), SshKeyExchangeInitHostKeyECDSA()),
     90|         ((SshHostKeyType.HOST_KEY, Authentication.EDDSA), SshKeyExchangeInitHostKeyED25519()),
     91|         ((SshHostKeyType.HOST_KEY, Authentication.RSA), SshKeyExchangeInitHostKeyRSA()),
   ---
     92|         ((SshHostKeyType.HOST_CERTIFICATE, Authentication.DSS), SshKeyExchangeInitHostCertificateV00DSS()),
     93|         ((SshHostKeyType.HOST_CERTIFICATE, Authentication.RSA), SshKeyExchangeInitHostCertificateV00RSA()),
   ---
     94|         ((SshHostKeyType.HOST_CERTIFICATE, Authentication.DSS), SshKeyExchangeInitHostCertificateV01DSS()),
     95|         ((SshHostKeyType.HOST_CERTIFICATE, Authentication.RSA), SshKeyExchangeInitHostCertificateV01RSA()),
   ---
     96|         ((SshHostKeyType.HOST_CERTIFICATE, Authentication.ECDSA), SshKeyExchangeInitHostCertificateV01ECDSA()),
     97|         ((SshHostKeyType.HOST_CERTIFICATE, Authentication.EDDSA), SshKeyExchangeInitHostCertificateV01ED25519()),
   ---
     98|         ((SshHostKeyType.X509_CERTIFICATE, Authentication.DSS), SshKeyExchangeInitX509CertificateDSS()),
   ---
>>   99|         ((SshHostKeyType.X509_CERTIFICATE, Authentication.RSA), SshKeyExchangeInitX509CertificateRSA()),
    100|         ((SshHostKeyType.X509_CERTIFICATE_CHAIN, Authentication.DSS), SshKeyExchangeInitX509CertificateChainDSA()),
    101|         ((SshHostKeyType.X509_CERTIFICATE_CHAIN, Authentication.ECDSA), SshKeyExchangeInitX509CertificateChainECDSA()),
   ---
    102|         ((SshHostKeyType.X509_CERTIFICATE_CHAIN, Authentication.RSA), SshKeyExchangeInitX509CertificateChainRSA()),
    103|     ])
   ---
    104| 
   ---
```
## R069 | c0r0n3r/cryptolyzer :: cryptolyzer/ssh/server.py | 333 lines | kw_lines=1
```
     39| 
     40| 
>>   41| # Public RSA host-key material only: a fixed ~2048-bit odd modulus (public data, never a private key) paired
     42| # with the standard public exponent. It lets the offline mock server present a parseable host key during key
     43| # exchange; the client verifies no signature, so no private key is ever needed.
   ---
```
## R070 | cojen/TuplDB :: src/main/java/org/cojen/tupl/ext/CipherCrypto.java | 548 lines | kw_lines=48
```
     33| import java.util.function.Supplier;
     34| 
>>   35| import javax.crypto.Cipher;
     36| import javax.crypto.CipherInputStream;
     37| import javax.crypto.KeyGenerator;
   ---
     49| 
     50| /**
>>   51|  * Crypto implementation which uses {@link Cipher} and defaults to the AES algorithm. An
     52|  * encrypted salt-sector initialization vector <a
     53|  * href="https://en.wikipedia.org/wiki/Disk_encryption_theory#ESSIV">(ESSIV)</a> scheme is
   ---
     74|     }
     75| 
>>   76|     private final LocalPool<Cipher> mHeaderPageCipher = new LocalPool<>(this::newHpCipher, -4);
     77|     private final LocalPool<Cipher> mDataPageCipher = new LocalPool<>(this::newDpCipher, -4);
     78|     private final SecretKey mRootKey;
   ---
     79|     private final int mKeySize;
   ---
     85|      * Construct with an existing key, which is wrapped with {@link SecretKeySpec}, although
     86|      * additional keys might need to be generated. The key size must be permitted by the
>>   87|      * underlying algorithm, which for AES must be 128, 192, or 256 bits (16, 24, or 32 bytes).
     88|      */
     89|     public static Supplier<Crypto> factory(byte[] encodedKey) {
   ---
     94|      * Construct with an existing key, although additional keys might need to be generated.
     95|      *
>>   96|      * @param keySize key size in bits for additional keys (with AES: 128, 192, or 256)
     97|      */
     98|     public static Supplier<Crypto> factory(SecretKey key, int keySize) {
   ---
    103|      * Construct with a new key, available from the {@link #secretKey secretKey} method.
    104|      *
>>  105|      * @param keySize key size in bits (with AES: 128, 192, or 256)
    106|      */
    107|     public CipherCrypto(int keySize) throws GeneralSecurityException {
   ---
    112|      * Construct with an existing key, which is wrapped with {@link SecretKeySpec}, although
    113|      * additional keys might need to be generated. The key size must be permitted by the
>>  114|      * underlying algorithm, which for AES must be 128, 192, or 256 bits (16, 24, or 32 bytes).
    115|      */
    116|     public CipherCrypto(byte[] encodedKey) {
   ---
    121|      * Construct with an existing key, although additional keys might need to be generated.
    122|      *
>>  123|      * @param keySize key size in bits for additional keys (with AES: 128, 192, or 256)
    124|      */
    125|     public CipherCrypto(SecretKey key, int keySize) {
   ---
    176| 
    177|         if (pageIndex <= 1) {
>>  178|             LocalPool.Entry<Cipher> entry = mHeaderPageCipher.access();
    179|             try {
    180|                 Cipher cipher = entry.get();
   ---
    181|                 initCipher(cipher, Cipher.ENCRYPT_MODE, mRootKey);
    182| 
   ---
    183|                 // Store IV and additional keys at end of header page, which (presently) has at
   ---
>>  184|                 // least 196 bytes available. Max AES block size is 32 bytes, so required space
    185|                 // is 99 bytes. If block size is 64 bytes, required header space is 195 bytes.
    186| 
   ---
    214|             }
    215|         } else {
>>  216|             LocalPool.Entry<Cipher> entry = mDataPageCipher.access();
    217|             try {
    218|                 Cipher cipher = entry.get();
   ---
    219|                 IvParameterSpec ivSpec = generateDataPageIv(cipher, pageIndex, dataIvSalt, dataKey);
    220|                 initCipher(cipher, Cipher.ENCRYPT_MODE, dataKey, ivSpec);
   ---
    221| 
    222|                 if (cipherDoFinal(cipher, srcAddr, srcOffset, pageSize, dstAddr, dstOffset)
   ---
    256|             pageSize = pageSize - headerIv.length - 1;
    257| 
>>  258|             LocalPool.Entry<Cipher> entry = mHeaderPageCipher.access();
    259|             try {
    260|                 Cipher cipher = entry.get();
   ---
    261|                 initCipher(cipher, Cipher.DECRYPT_MODE, mRootKey, new IvParameterSpec(headerIv));
    262| 
   ---
    263|                 if (cipherDoFinal(cipher, srcAddr, srcOffset, pageSize, dstAddr, dstOffset)
   ---
    281|             }
    282|         } else {
>>  283|             LocalPool.Entry<Cipher> entry = mDataPageCipher.access();
    284|             try {
    285|                 Cipher cipher = entry.get();
   ---
    286|                 SecretKey dataKey = mDataKey;
    287|                 IvParameterSpec ivSpec = generateDataPageIv
   ---
    288|                     (cipher, pageIndex, mDataIvSalt, dataKey);
>>  289|                 initCipher(cipher, Cipher.DECRYPT_MODE, dataKey, ivSpec);
    290| 
    291|                 if (cipherDoFinal(cipher, srcAddr, srcOffset, pageSize, dstAddr, dstOffset)
   ---
    300|     }
    301| 
>>  302|     private IvParameterSpec generateDataPageIv(Cipher cipher, long pageIndex,
    303|                                                byte[] salt, SecretKey dataKey)
    304|         throws GeneralSecurityException
   ---
    306|         var iv = new byte[cipher.getBlockSize()];
    307|         Utils.encodeLongLE(iv, 0, pageIndex);
>>  308|         initCipher(cipher, Cipher.ENCRYPT_MODE, dataKey, new IvParameterSpec(iv));
    309|         byte[] fin = cipher.doFinal(salt);
    310|         // The length of the initialization vector is limited by the cipher block size.
   ---
    316|         throws GeneralSecurityException, IOException
    317|     {
>>  318|         Cipher cipher = newStreamCipher();
    319|         initCipher(cipher, Cipher.ENCRYPT_MODE, mRootKey);
    320|         byte[] iv = cipher.getIV();
   ---
    321|         checkBlockLength(iv, 256);
   ---
    335|         var iv = new byte[length + 1];
    336|         Utils.readFully(in, iv, 0, iv.length);
>>  337|         Cipher cipher = newStreamCipher();
    338|         initCipher(cipher, Cipher.DECRYPT_MODE, mRootKey, new IvParameterSpec(iv));
    339|         return new CipherInputStream(in, cipher);
   ---
    340|     }
   ---
    364| 
    365|     /**
>>  366|      * Returns "AES" by default; override to change the algorithm.
    367|      */
    368|     protected String algorithm() {
   ---
>>  369|         return "AES";
    370|     }
    371| 
   ---
    382| 
    383|     /**
>>  384|      * Called to instantiate all {@link Cipher} instances, with the given transformation.
    385|      */
    386|     protected Cipher newCipher(String transformation) throws GeneralSecurityException {
   ---
    387|         return Cipher.getInstance(transformation);
    388|     }
   ---
    389| 
   ---
    390|     /**
>>  391|      * Called to instantiate a {@link Cipher} for encrypting and decrypting regular database
    392|      * pages, using the fixed instance {@link #algorithm algorithm}. Default mode applied is
    393|      * CTR, with no padding.
   ---
    394|      */
>>  395|     protected Cipher newPageCipher() throws GeneralSecurityException {
    396|         return newCipher(algorithm() + "/CTR/NoPadding");
    397|     }
   ---
    398| 
    399|     /**
>>  400|      * Called to instantiate a {@link Cipher} for encrypting and decrypting header pages and
    401|      * redo logs, using the fixed instance {@link #algorithm algorithm}. Default mode applied
    402|      * is CTR, with no padding.
   ---
    403|      */
>>  404|     protected Cipher newStreamCipher() throws GeneralSecurityException {
    405|         return newCipher(algorithm() + "/CTR/NoPadding");
    406|     }
   ---
    407| 
    408|     /**
>>  409|      * Called to initialize a new or re-used {@link Cipher}, generating a random initialization
    410|      * vector.
    411|      */
   ---
>>  412|     protected void initCipher(Cipher cipher, int opmode, SecretKey key)
    413|         throws GeneralSecurityException
    414|     {
   ---
    417| 
    418|     /**
>>  419|      * Called to initialize a new or re-used {@link Cipher}, using the given initialization
    420|      * vector.
    421|      */
   ---
>>  422|     protected void initCipher(Cipher cipher, int opmode, SecretKey key, IvParameterSpec ivSpec)
    423|         throws GeneralSecurityException
    424|     {
   ---
    427| 
    428|     /**
>>  429|      * Returns a new Cipher for header pages.
    430|      */
    431|     private Cipher newHpCipher() {
   ---
    432|         try {
    433|             return newStreamCipher();
   ---
    438| 
    439|     /**
>>  440|      * Returns a new Cipher for data pages.
    441|      */
    442|     private Cipher newDpCipher() {
   ---
    443|         try {
    444|             return newPageCipher();
   ---
    475|     }
    476| 
>>  477|     private static int cipherDoFinal(Cipher cipher,
    478|                                      long srcPage, int srcStart, int srcLen,
    479|                                      long dstPage, int dstStart)
   ---
    491|     private static class Out extends OutputStream {
    492|         private final OutputStream mOut;
>>  493|         private final Cipher mCipher;
    494| 
    495|         private byte[] mBuffer;
   ---
    496| 
>>  497|         Out(OutputStream out, Cipher cipher) {
    498|             mOut = out;
    499|             mCipher = cipher;
   ---
```
## R071 | darnitdevorg/darnit :: packages/darnit-amber/src/darnit_amber/run.py | 545 lines | kw_lines=3
```
     20| 
     21| import base64
>>   22| import hashlib
     23| import json
     24| import os
   ---
    124|     req = urllib.request.Request(url, headers={"User-Agent": "darnit-amber"})
    125|     opener = urllib.request.build_opener(_HttpsOnlyRedirectHandler, urllib.request.HTTPSHandler)
>>  126|     h = hashlib.sha256()
    127|     try:
    128|         with opener.open(req, timeout=120) as resp:
   ---
    224|         archive_file = local
    225|         with open(local, "rb") as f:
>>  226|             actual_sha256 = hashlib.file_digest(f, "sha256").hexdigest()
    227|         subject = LOCAL_SUBJECT
    228| 
   ---
```
## R072 | darnitdevorg/darnit :: packages/darnit-baseline/src/darnit_baseline/attestation/signing.py | 120 lines | kw_lines=2
```
     14| # Optional imports for attestation support
     15| try:
>>   16|     import hashlib
     17| 
     18|     from sigstore.dsse import DigestSet, StatementBuilder, Subject
   ---
     80|     # Sigstore requires standard hash algorithms (sha256, etc.), not gitCommit
     81|     # We include the commit in the subject name and use sha256 of commit as digest
>>   82|     commit_digest = hashlib.sha256(commit.encode()).hexdigest()
     83| 
     84|     subject = Subject(
   ---
```
## R073 | darnitdevorg/darnit :: packages/darnit-baseline/src/darnit_baseline/formatters/sarif.py | 579 lines | kw_lines=2
```
      9| """
     10| 
>>   11| import hashlib
     12| import os
     13| from datetime import UTC, datetime
   ---
    536|     """
    537|     content = f"{control_id}:{repo}:{status}"
>>  538|     return hashlib.sha256(content.encode()).hexdigest()[:16]
    539| 
    540| 
   ---
```
## R074 | darnitdevorg/darnit :: packages/darnit-baseline/src/darnit_baseline/pending_data.py | 106 lines | kw_lines=3
```
      1| """Audit evidence retained only across context-confirmation writes."""
      2| 
>>    3| import hashlib
      4| import json
      5| import os
   ---
     18|         cwd=local_path, check=True, capture_output=True, timeout=10,
     19|     ).stdout.split(b"\0")
>>   20|     digest = hashlib.sha256()
     21|     for name in sorted(set(paths) - {b"", b".project/darnit.yaml"}):
     22|         path = Path(local_path) / os.fsdecode(name)
   ---
     44|         local_path, get_context_definitions(local_path), target=target, detect=False,
     45|     )
>>   46|     digest = hashlib.sha256(json.dumps(resolved.usable(), sort_keys=True, default=str).encode())
     47|     path = Path(local_path) / ".project/darnit.yaml"
     48|     if not path.resolve().is_relative_to(Path(local_path).resolve()):
   ---
```
## R075 | darnitdevorg/darnit :: packages/darnit/src/darnit/config/context_keys.py | 117 lines | kw_lines=2
```
      8| from __future__ import annotations
      9| 
>>   10| import hashlib
     11| import json
     12| from typing import TYPE_CHECKING, Any
   ---
    115| def value_digest(key: str, value: Any) -> str:
    116|     """``sha256:`` digest of the normalized value; a confirmation applies only while it matches."""
>>  117|     return "sha256:" + hashlib.sha256(_canonical_json(key, value).encode("utf-8")).hexdigest()
   ---
```
## R076 | darnitdevorg/darnit :: packages/darnit/src/darnit/config/merger.py | 796 lines | kw_lines=2
```
     20| """
     21| 
>>   22| import hashlib
     23| import os
     24| from dataclasses import dataclass, field
   ---
    373|     if use_cache:
    374|         # An edit can leave both the timestamp and file size unchanged.
>>  375|         digest = hashlib.sha256(contents).digest()
    376|         cached = _framework_config_cache.get(resolved)
    377|         if cached is not None and cached[0] == digest and cached[1]._source_path == str(path):
   ---
```
## R077 | darnitdevorg/darnit :: packages/darnit/src/darnit/config/operator/loader.py | 211 lines | kw_lines=2
```
     11| from __future__ import annotations
     12| 
>>   13| import hashlib
     14| import os
     15| import stat
   ---
    194|         config=config,
    195|         source=str(resolved),
>>  196|         digest=hashlib.sha256(raw).hexdigest(),
    197|         permission_check=permission_check,
    198|         strict=strict,
   ---
```
## R078 | darnitdevorg/darnit :: packages/darnit/src/darnit/core/audit_cache.py | 401 lines | kw_lines=2
```
     40| from __future__ import annotations
     41| 
>>   42| import hashlib
     43| import subprocess
     44| from datetime import UTC, datetime
   ---
     98| 
     99|     resolved = str(Path(local_path).resolve())
>>  100|     repo_hash = hashlib.sha256(resolved.encode()).hexdigest()[:16]
    101|     return user_cache_root() / "audit-cache" / repo_hash
    102| 
   ---
```
## R079 | darnitdevorg/darnit :: packages/darnit/src/darnit/remediation/manifest.py | 293 lines | kw_lines=2
```
     11| from __future__ import annotations
     12| 
>>   13| import hashlib
     14| import json
     15| import os
   ---
    105|     if canonical is None:
    106|         real = os.path.realpath(local_path).encode("utf-8", "surrogateescape")
>>  107|         canonical = f"{LOCAL_HOST}/checkout/{hashlib.sha256(real).hexdigest()[:32]}"
    108|     return canonical
    109| 
   ---
```
## R080 | darnitdevorg/darnit :: packages/darnit/src/darnit/server/tools/judgments.py | 693 lines | kw_lines=2
```
    150|     framework_name: str,
    151| ) -> str:
>>  152|     import hashlib
    153|     import json
    154| 
   ---
    236|         keys = []
    237|         for path, content in judged_content(result["evidence"]["llm_consultation"]).items():
>>  238|             digest = "sha256:" + hashlib.sha256(content.encode("utf-8")).hexdigest()
    239|             key = path
    240|             n = 1
   ---
```
## R081 | darnitdevorg/darnit :: packages/darnit/src/darnit/sieve/mcp_trust.py | 223 lines | kw_lines=2
```
     45| from __future__ import annotations
     46| 
>>   47| import hashlib
     48| import json
     49| import logging
   ---
    107|     except OSError as err:
    108|         return False, f"Sigstore verification failed: cannot read {binary_path}: {err}"
>>  109|     binary_sha256 = hashlib.sha256(binary_bytes).digest()
    110|     binary_sha256_hex = binary_sha256.hex()
    111| 
   ---
```
## R082 | darnitdevorg/darnit :: packages/darnit/src/darnit/stores/selection.py | 231 lines | kw_lines=2
```
     25| from __future__ import annotations
     26| 
>>   27| import hashlib
     28| from collections.abc import Callable
     29| from pathlib import Path
   ---
    154|     report_root = report_root or (repo_path / ".darnit" / "reports")
    155|     if cache_root is None:
>>  156|         _repo_hash = hashlib.sha256(str(repo_path.resolve()).encode()).hexdigest()[:16]
    157|         cache_root = user_cache_root() / "audit-cache" / _repo_hash
    158| 
   ---
```
## R083 | darnitdevorg/darnit :: packages/darnit/src/darnit/trust/assertions.py | 350 lines | kw_lines=2
```
     13| from __future__ import annotations
     14| 
>>   15| import hashlib
     16| import json
     17| from collections.abc import Callable, Collection, Iterable, Mapping
   ---
    235|         "evidence": None if evidence is None else {"source": evidence.source, "value": evidence.value},
    236|     }
>>  237|     return hashlib.sha256(json.dumps(payload, sort_keys=True, default=str).encode("utf-8")).hexdigest()
    238| 
    239| 
   ---
```
## R084 | mhoeher/opentodolist :: src/android/src/net/rpdev/OpenTodoList/CryptoUtils.java | 229 lines | kw_lines=11
```
      2| 
      3| import android.content.Context;
>>    4| import android.security.KeyPairGeneratorSpec;
      5| 
      6| import java.io.ByteArrayInputStream;
   ---
     10| import java.security.InvalidAlgorithmParameterException;
     11| import java.security.InvalidKeyException;
>>   12| import java.security.KeyPairGenerator;
     13| import java.security.KeyStore;
     14| import java.security.KeyStoreException;
   ---
     20| import java.util.Calendar;
     21| 
>>   22| import javax.crypto.Cipher;
     23| import javax.crypto.CipherInputStream;
     24| import javax.crypto.CipherOutputStream;
   ---
    100|             KeyStore.Entry entry = keyStore.getEntry(alias, null);
    101|             if (entry instanceof KeyStore.PrivateKeyEntry) {
>>  102|                 Cipher cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
    103|                 cipher.init(Cipher.DECRYPT_MODE, ((KeyStore.PrivateKeyEntry)entry).getPrivateKey());
    104|                 CipherInputStream inputStream = new CipherInputStream(
   ---
    105|                         new ByteArrayInputStream(cipherText), cipher);
   ---
    169|         end.add(Calendar.YEAR, 99);
    170| 
>>  171|         KeyPairGeneratorSpec.Builder builder = new KeyPairGeneratorSpec.Builder(context);
    172|         builder.setAlias(alias);
    173|         builder.setSubject(new X500Principal("CN=OpenTodoList, O=Android Authority"));
   ---
    175|         builder.setStartDate(start.getTime());
    176|         builder.setEndDate(end.getTime());
>>  177|         KeyPairGeneratorSpec spec = builder.build();
    178| 
    179|         KeyPairGenerator generator = KeyPairGenerator.getInstance(
   ---
    180|                 "RSA",
    181|                 "AndroidKeyStore");
   ---
    182|         generator.initialize(spec);
   ---
    202|                 PublicKey publicKey = ((KeyStore.PrivateKeyEntry)entry)
    203|                         .getCertificate().getPublicKey();
>>  204|                 Cipher cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
    205|                 cipher.init(Cipher.ENCRYPT_MODE, publicKey);
    206|                 ByteArrayOutputStream outputStream = new ByteArrayOutputStream();
   ---
    207|                 CipherOutputStream cipherOutputStream = new CipherOutputStream(outputStream, cipher);
   ---
```
## R085 | neow3j/neow3j :: core/src/main/java/io/neow3j/crypto/Bip32ECKeyPair.java | 184 lines | kw_lines=1
```
    129|             Arrays.fill(il, (byte) 0);
    130|             BigInteger privateKey =
>>  131|                     getPrivateKey().getInt().add(ilInt).mod(NeoConstants.secp256r1DomainParams().getN());
    132|             ECPrivateKey ecPrivateKey = new ECPrivateKey(privateKey);
    133|             ECPublicKey ecPublicKey = Sign.publicKeyFromPrivate(ecPrivateKey);
   ---
```
## R086 | neow3j/neow3j :: core/src/main/java/io/neow3j/crypto/ECKeyPair.java | 487 lines | kw_lines=14
```
     23| import java.security.InvalidAlgorithmParameterException;
     24| import java.security.KeyPair;
>>   25| import java.security.KeyPairGenerator;
     26| import java.security.NoSuchAlgorithmException;
     27| import java.security.NoSuchProviderException;
   ---
>>   28| import java.security.spec.ECGenParameterSpec;
     29| import java.util.Arrays;
     30| import java.util.Objects;
   ---
    101|         ECDSASigner signer = new ECDSASigner(new HMacDSAKCalculator(new SHA256Digest()));
    102|         ECPrivateKeyParameters privKey = new ECPrivateKeyParameters(privateKey.getInt(),
>>  103|                 NeoConstants.secp256r1DomainParams());
    104|         signer.init(true, privKey);
    105|         return signer.generateSignature(messageHash);
   ---
    156| 
    157|     /**
>>  158|      * Creates a secp256r1 EC key pair from the private key.
    159|      *
    160|      * @param privateKey the private key.
   ---
    166| 
    167|     /**
>>  168|      * Creates a secp256r1 EC key pair from the private key.
    169|      *
    170|      * @param privateKey the private key.
   ---
    176| 
    177|     /**
>>  178|      * <p>Create a fresh secp256r1 EC keypair.</p>
    179|      *
    180|      * @return the created {@link ECKeyPair}.
   ---
    193|             InvalidAlgorithmParameterException {
    194| 
>>  195|         KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("ECDSA", BouncyCastleProvider.PROVIDER_NAME);
    196| 
    197|         ECGenParameterSpec ecGenParameterSpec = new ECGenParameterSpec("secp256r1");
   ---
    198|         keyPairGenerator.initialize(ecGenParameterSpec, SecureRandomUtils.secureRandom());
    199|         return keyPairGenerator.generateKeyPair();
   ---
    315|          * It can be in compressed or uncompressed format.
    316|          * <p>
>>  317|          * Assumes the public key EC point is from the secp256r1 named curve.
    318|          *
    319|          * @param publicKey the public key in hex format.
   ---
    329|          */
    330|         public ECPublicKey(ECPoint ecPoint) {
>>  331|             if (!ecPoint.getCurve().equals(NeoConstants.secp256r1CurveParams().getCurve())) {
    332|                 throw new IllegalArgumentException("Given EC point is not of the required curve.");
    333|             }
   ---
    340|          * It can be in compressed or uncompressed format.
    341|          * <p>
>>  342|          * Assumes the public key EC point is from the secp256r1 named curve.
    343|          *
    344|          * @param publicKey the public key.
   ---
    345|          */
    346|         public ECPublicKey(byte[] publicKey) {
>>  347|             this.ecPoint = NeoConstants.secp256r1CurveParams().getCurve().decodePoint(publicKey);
    348|         }
    349| 
   ---
    422| 
    423|         /**
>>  424|          * Deserializes an EC point, which is assumed to be on the secp256r1 curve.
    425|          *
    426|          * @param reader the binary reader to read bytes from.
   ---
    430|         public void deserialize(BinaryReader reader) throws DeserializationException {
    431|             try {
>>  432|                 ecPoint = NeoConstants.secp256r1CurveParams().getCurve()
    433|                         .decodePoint(reader.readBytes(NeoConstants.PUBLIC_KEY_SIZE_COMPRESSED));
    434|             } catch (IOException e) {
   ---
```
## R087 | neow3j/neow3j :: core/src/main/java/io/neow3j/crypto/Hash.java | 189 lines | kw_lines=3
```
      4| 
      5| import java.nio.charset.StandardCharsets;
>>    6| import java.security.MessageDigest;
      7| import java.security.NoSuchAlgorithmException;
      8| 
   ---
     58|     public static byte[] ripemd160(byte[] input) {
     59|         try {
>>   60|             MessageDigest md = MessageDigest.getInstance("RipeMD160");
     61|             return md.digest(input);
     62|         } catch (NoSuchAlgorithmException e) {
   ---
    136|     public static byte[] sha256(byte[] input) {
    137|         try {
>>  138|             MessageDigest digest = MessageDigest.getInstance("SHA-256");
    139|             return digest.digest(input);
    140|         } catch (NoSuchAlgorithmException e) {
   ---
```
## R088 | neow3j/neow3j :: core/src/main/java/io/neow3j/crypto/NEP2.java | 207 lines | kw_lines=8
```
      8| 
      9| import javax.crypto.BadPaddingException;
>>   10| import javax.crypto.Cipher;
     11| import javax.crypto.IllegalBlockSizeException;
     12| import javax.crypto.NoSuchPaddingException;
   ---
     88|         System.arraycopy(nep2Data, 7, encrypted, 0, 32);
     89| 
>>   90|         byte[] decrypted = performCipherOperation(Cipher.DECRYPT_MODE, encrypted, derivedKeyHalf2);
     91| 
     92|         byte[] plainPrivateKey = xor(decrypted, derivedKeyHalf1);
   ---
    122|      * @param scryptParams the scrypt parameters used for encryption.
    123|      * @return the NEP-2 encrypted private key.
>>  124|      * @throws CipherException if the AES/ECB/NoPadding cipher operation fails.
    125|      */
    126|     public static String encrypt(String password, ECKeyPair ecKeyPair, ScryptParams scryptParams)
   ---
    138|      * @param r         the "r" parameter for {@link SCrypt#generate(byte[], byte[], int, int, int, int)} method.
    139|      * @return the NEP-2 encrypted private key.
>>  140|      * @throws CipherException if the AES/ECB/NoPadding cipher operation fails.
    141|      */
    142|     public static String encrypt(String password, ECKeyPair ecKeyPair, int n, int p, int r) throws CipherException {
   ---
    151| 
    152|         byte[] encryptedHalf1 = performCipherOperation(
>>  153|                 Cipher.ENCRYPT_MODE,
    154|                 xorPrivateKeyAndDerivedHalf(standardPair, derivedHalf1, 0, 16),
    155|                 derivedHalf2);
   ---
    156| 
    157|         byte[] encryptedHalf2 = performCipherOperation(
>>  158|                 Cipher.ENCRYPT_MODE,
    159|                 xorPrivateKeyAndDerivedHalf(standardPair, derivedHalf1, 16, 32),
    160|                 derivedHalf2);
   ---
    188|     public static byte[] performCipherOperation(int mode, byte[] data, byte[] encryptKey) throws CipherException {
    189|         try {
>>  190|             Cipher cipher = Cipher.getInstance("AES/ECB/NoPadding", BouncyCastleProvider.PROVIDER_NAME);
    191| 
    192|             SecretKeySpec secretKeySpec = new SecretKeySpec(encryptKey, "AES");
   ---
    193|             cipher.init(mode, secretKeySpec);
    194|             return cipher.doFinal(data);
   ---
```
## R089 | neow3j/neow3j :: core/src/main/java/io/neow3j/crypto/exceptions/CipherException.java | 20 lines | kw_lines=1
```
      2| 
      3| /**
>>    4|  * Cipher exception wrapper.
      5|  */
      6| public class CipherException extends Exception {
   ---
```
## R090 | neow3j/neow3j :: devpack/src/main/java/io/neow3j/devpack/Crypto.java | 39 lines | kw_lines=2
```
     14|      * usually the transaction.
     15|      * <p>
>>   16|      * The ECC curve secp256r1 and hash algorithm SHA256 is assumed.
     17|      *
     18|      * @param publicKey the public key.
   ---
     28|      * usually the transaction.
     29|      * <p>
>>   30|      * The ECC curve secp256r1 is assumed.
     31|      *
     32|      * @param signatures the signatures.
   ---
```
## R091 | pgcodekeeper/pgcodekeeper :: ru.taximaxim.codekeeper.ui/src/ru/taximaxim/codekeeper/ui/xmlstore/DbXmlStore.java | 491 lines | kw_lines=7
```
     36| import java.util.Map.Entry;
     37| 
>>   38| import javax.crypto.Cipher;
     39| import javax.crypto.CipherInputStream;
     40| import javax.crypto.CipherOutputStream;
   ---
     71| 
     72|     private static final String CIPHER_KEY = PLUGIN_ID.THIS + ".cipherSecret"; //$NON-NLS-1$
>>   73|     private static final String KEY_GENERATOR_ALGORITHM = "AES";
     74|     private static final String CIPHER_ALGORITHM = "AES/GCM/NoPadding"; //$NON-NLS-1$
     75|     private static final int KEY_SIZE = 256;
   ---
     76|     private static final int IV_LENGTH = 16;
   ---
    416|         byte[] iv = new byte[IV_LENGTH];
    417|         Utils.getRandom().nextBytes(iv);
>>  418|         Cipher cipher = createCipher(secret, CIPHER_ALGORITHM, iv, Cipher.ENCRYPT_MODE);
    419| 
    420|         try (OutputStream out = Files.newOutputStream(outputFile)) {
   ---
    458|                 throw new IOException(Messages.DbXmlStore_iv_found_error);
    459|             }
>>  460|             Cipher cipher = createCipher(secret, algorithm, iv, Cipher.DECRYPT_MODE);
    461| 
    462|             try (CipherInputStream cipherIn = new CipherInputStream(in, cipher);
   ---
    468|     }
    469| 
>>  470|     private Cipher createCipher(SecretKey secret, String algorithm, byte[] iv, int mode)
    471|             throws GeneralSecurityException {
    472|         AlgorithmParameterSpec spec;
   ---
    476|             spec = new IvParameterSpec(iv);
    477|         }
>>  478|         Cipher cipher = Cipher.getInstance(algorithm);
    479|         cipher.init(mode, secret, spec);
    480|         return cipher;
   ---
```
## R092 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm.fast/src/main/java/toolgood/algorithm/fast/FastFunctionFactory.java | 312 lines | kw_lines=3
```
    144|             case FastToken.HEX2OCT: return new Function_HEX2OCT(funcs);
    145|             case FastToken.HMACMD5: return new Function_HMACMD5(funcs);
>>  146|             case FastToken.HMACSHA1: return new Function_HMACSHA1(funcs);
    147|             case FastToken.HMACSHA256: return new Function_HMACSHA256(funcs);
    148|             case FastToken.HMACSHA512: return new Function_HMACSHA512(funcs);
   ---
    188|             case FastToken.LOWER: return new Function_LOWER(funcs);
    189|             case FastToken.MAX: return new Function_MAX(funcs);
>>  190|             case FastToken.MD5: return new Function_MD5(funcs);
    191|             case FastToken.MEDIAN: return new Function_MEDIAN(funcs);
    192|             case FastToken.MID: return new Function_MID(funcs);
   ---
    248|             case FastToken.SECOND: return new Function_SECOND(funcs);
    249|             case FastToken.SERIESSUM: return new Function_SERIESSUM(funcs);
>>  250|             case FastToken.SHA1: return new Function_SHA1(funcs);
    251|             case FastToken.SHA256: return new Function_SHA256(funcs);
    252|             case FastToken.SHA512: return new Function_SHA512(funcs);
   ---
```
## R093 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm.fast/src/main/java/toolgood/algorithm/fast/FastToken.java | 694 lines | kw_lines=11
```
     35|     public static final int FORECAST = 123, FV = 124, GAMMADIST = 125, GAMMAINV = 126, GAMMALN = 127, GCD = 128;
     36|     public static final int GEOMEAN = 129, GESTEP = 130, HARMEAN = 131, HAS = 132, HASVALUE = 133, HEX2BIN = 134;
>>   37|     public static final int HEX2DEC = 135, HEX2OCT = 136, HMACMD5 = 137, HMACSHA1 = 138;
     38|     public static final int HMACSHA256 = 139, HMACSHA512 = 140, HOUR = 141, HTMLDECODE = 142;
     39|     public static final int HTMLENCODE = 143, HYPGEOMDIST = 144, IF = 145, IFERROR = 146, IFS = 147, INDEXOF = 148;
   ---
     44|     public static final int LASTINDEXOF = 169, LCM = 170, LEFT = 171, LEN = 172, LN = 173, LOG = 174;
     45|     public static final int LOG10 = 175, LOGINV = 176, LOGNORMDIST = 177, LOOKCEILING = 178;
>>   46|     public static final int LOOKFLOOR = 179, LOWER = 180, MAX = 181, MD5 = 182, MEDIAN = 183, MID = 184;
     47|     public static final int MIN = 185, MINUTE = 186, MIRR = 187, MOD = 188, MODE = 189, MONTH = 190;
     48|     public static final int MROUND = 191, MULTINOMIAL = 192, NEGBINOMDIST = 193, NETWORKDAYS = 194;
   ---
     55|     public static final int REPLACE = 229, REPT = 230, RIGHT = 231, RMB = 232, ROMAN = 233, ROUND = 234;
     56|     public static final int ROUNDDOWN = 235, ROUNDUP = 236, SEARCH = 237, SEC = 238, SECH = 239, SECOND = 240;
>>   57|     public static final int SERIESSUM = 241, SHA1 = 242, SHA256 = 243, SHA512 = 244, SIGN = 245, SIN = 246;
     58|     public static final int SINH = 247, SLN = 248, SLOPE = 249, SMALL = 250, SPLIT = 251, SQRT = 252;
     59|     public static final int SQRTPI = 253, STARTSWITH = 254, STDEV = 255, STDEVP = 256;
   ---
    173|         IsFunctionHead[T] = true;
    174|         IsFunctionHead[RMB] = true;
>>  175|         IsFunctionHead[MD5] = true;
    176|         IsFunctionHead[SHA1] = true;
    177|         IsFunctionHead[SHA256] = true;
   ---
    178|         IsFunctionHead[SHA512] = true;
   ---
    294|         IsFunctionHead[ISREGEX] = true;
    295|         IsFunctionHead[HMACMD5] = true;
>>  296|         IsFunctionHead[HMACSHA1] = true;
    297|         IsFunctionHead[HMACSHA256] = true;
    298|         IsFunctionHead[HMACSHA512] = true;
   ---
    376|         IsMethodHead[URLENCODE] = true;
    377|         IsMethodHead[URLDECODE] = true;
>>  378|         IsMethodHead[MD5] = true;
    379|         IsMethodHead[SHA1] = true;
    380|         IsMethodHead[SHA256] = true;
   ---
    381|         IsMethodHead[SHA512] = true;
   ---
    566|         IsParameter2[REGEXREPLACE] = true;
    567|         IsParameter2[ISREGEX] = true;
>>  568|         IsParameter2[MD5] = true;
    569|         IsParameter2[SHA1] = true;
    570|         IsParameter2[SHA256] = true;
   ---
    571|         IsParameter2[SHA512] = true;
   ---
    572|         IsParameter2[HMACMD5] = true;
>>  573|         IsParameter2[HMACSHA1] = true;
    574|         IsParameter2[HMACSHA256] = true;
    575|         IsParameter2[HMACSHA512] = true;
   ---
```
## R094 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm.fast/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_MD5.java | 66 lines | kw_lines=4
```
      2| 
      3| import java.nio.charset.StandardCharsets;
>>    4| import java.security.MessageDigest;
      5| import java.util.List;
      6| import java.util.function.BiFunction;
   ---
     24| 	@Override
     25| 	public String Name() {
>>   26| 		return "MD5";
     27| 	}
     28| 
   ---
     39| 	private String GetMd5String(byte[] buffer) {
     40| 		try {
>>   41| 			MessageDigest md5 = MessageDigest.getInstance("MD5");
     42| 			byte[] retVal = md5.digest(buffer);
     43| 			return bytesToHex(retVal);
   ---
     44| 		} catch (Exception e) {
   ---
```
## R095 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm.fast/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_SHA256.java | 66 lines | kw_lines=2
```
      2| 
      3| import java.nio.charset.StandardCharsets;
>>    4| import java.security.MessageDigest;
      5| import java.util.List;
      6| import java.util.function.BiFunction;
   ---
     39| 	private String GetSha256String(byte[] buffer) {
     40| 		try {
>>   41| 			MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
     42| 			byte[] retVal = sha256.digest(buffer);
     43| 			return bytesToHex(retVal);
   ---
```
## R096 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm.fast/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_SHA512.java | 66 lines | kw_lines=2
```
      2| 
      3| import java.nio.charset.StandardCharsets;
>>    4| import java.security.MessageDigest;
      5| import java.util.List;
      6| import java.util.function.BiFunction;
   ---
     39| 	private String GetSha512String(byte[] buffer) {
     40| 		try {
>>   41| 			MessageDigest sha512 = MessageDigest.getInstance("SHA-512");
     42| 			byte[] retVal = sha512.digest(buffer);
     43| 			return bytesToHex(retVal);
   ---
```
## R097 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_HMACSHA1.java | 77 lines | kw_lines=5
```
     16| import toolgood.algorithm.internals.functions.Function_2;
     17| 
>>   18| public final class Function_HMACSHA1 extends Function_2 {
     19| 	public Function_HMACSHA1(FunctionBase[] funcs) {
     20| 		super(funcs);
   ---
     21| 		if (funcs.length != 2) {
   ---
     26| 	@Override
     27| 	public String Name() {
>>   28| 		return "HmacSHA1";
     29| 	}
     30| 
   ---
     47| 		try {
     48| 			byte[] keyByte = (secret != null ? secret : "").getBytes(StandardCharsets.UTF_8);
>>   49| 			SecretKeySpec keySpec = new SecretKeySpec(keyByte, "HmacSHA1");
     50| 			Mac hmacSha1 = Mac.getInstance("HmacSHA1");
     51| 			hmacSha1.init(keySpec);
   ---
     52| 			byte[] hashMessage = hmacSha1.doFinal(buffer);
   ---
```
## R098 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_MD5.java | 66 lines | kw_lines=4
```
      2| 
      3| import java.nio.charset.StandardCharsets;
>>    4| import java.security.MessageDigest;
      5| import java.util.List;
      6| import java.util.function.BiFunction;
   ---
     24| 	@Override
     25| 	public String Name() {
>>   26| 		return "MD5";
     27| 	}
     28| 
   ---
     39| 	private String GetMd5String(byte[] buffer) {
     40| 		try {
>>   41| 			MessageDigest md5 = MessageDigest.getInstance("MD5");
     42| 			byte[] retVal = md5.digest(buffer);
     43| 			return bytesToHex(retVal);
   ---
     44| 		} catch (Exception e) {
   ---
```
## R099 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm/src/main/java/toolgood/algorithm/internals/functions/csharpSecurity/Function_SHA1.java | 66 lines | kw_lines=6
```
      2| 
      3| import java.nio.charset.StandardCharsets;
>>    4| import java.security.MessageDigest;
      5| import java.util.List;
      6| import java.util.function.BiFunction;
   ---
     14| import toolgood.algorithm.internals.functions.Function_1;
     15| 
>>   16| public final class Function_SHA1 extends Function_1 {
     17| 	public Function_SHA1(FunctionBase[] funcs) {
     18| 		super(funcs);
   ---
     19| 		if (funcs.length != 1) {
   ---
     24| 	@Override
     25| 	public String Name() {
>>   26| 		return "SHA1";
     27| 	}
     28| 
   ---
     39| 	private String GetSha1String(byte[] buffer) {
     40| 		try {
>>   41| 			MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
     42| 			byte[] retVal = sha1.digest(buffer);
     43| 			return bytesToHex(retVal);
   ---
     44| 		} catch (Exception e) {
   ---
```
## R100 | toolgood/ToolGood.Algorithm :: java/toolgood.algorithm/src/main/java/toolgood/algorithm/math/mathLexer.java | 2149 lines | kw_lines=12
```
     37| 		FIXED=121, FLOOR=122, FORECAST=123, FV=124, GAMMADIST=125, GAMMAINV=126, 
     38| 		GAMMALN=127, GCD=128, GEOMEAN=129, GESTEP=130, HARMEAN=131, HAS=132, HASVALUE=133, 
>>   39| 		HEX2BIN=134, HEX2DEC=135, HEX2OCT=136, HMACMD5=137, HMACSHA1=138, HMACSHA256=139, 
     40| 		HMACSHA512=140, HOUR=141, HTMLDECODE=142, HTMLENCODE=143, HYPGEOMDIST=144, 
     41| 		IF=145, IFERROR=146, IFS=147, INDEXOF=148, INT=149, INTERCEPT=150, IPMT=151, 
   ---
     45| 		LASTINDEXOF=169, LCM=170, LEFT=171, LEN=172, LN=173, LOG=174, LOG10=175, 
     46| 		LOGINV=176, LOGNORMDIST=177, LOOKCEILING=178, LOOKFLOOR=179, LOWER=180, 
>>   47| 		MAX=181, MD5=182, MEDIAN=183, MID=184, MIN=185, MINUTE=186, MIRR=187, 
     48| 		MOD=188, MODE=189, MONTH=190, MROUND=191, MULTINOMIAL=192, NEGBINOMDIST=193, 
     49| 		NETWORKDAYS=194, NORMDIST=195, NORMINV=196, NORMSDIST=197, NORMSINV=198, 
   ---
     54| 		REGEX=225, REGEXREPLACE=226, REMOVEEND=227, REMOVESTART=228, REPLACE=229, 
     55| 		REPT=230, RIGHT=231, RMB=232, ROMAN=233, ROUND=234, ROUNDDOWN=235, ROUNDUP=236, 
>>   56| 		SEARCH=237, SEC=238, SECH=239, SECOND=240, SERIESSUM=241, SHA1=242, SHA256=243, 
     57| 		SHA512=244, SIGN=245, SIN=246, SINH=247, SLN=248, SLOPE=249, SMALL=250, 
     58| 		SPLIT=251, SQRT=252, SQRTPI=253, STARTSWITH=254, STDEV=255, STDEVP=256, 
   ---
     93| 			"FLOOR", "FORECAST", "FV", "GAMMADIST", "GAMMAINV", "GAMMALN", "GCD", 
     94| 			"GEOMEAN", "GESTEP", "HARMEAN", "HAS", "HASVALUE", "HEX2BIN", "HEX2DEC", 
>>   95| 			"HEX2OCT", "HMACMD5", "HMACSHA1", "HMACSHA256", "HMACSHA512", "HOUR", 
     96| 			"HTMLDECODE", "HTMLENCODE", "HYPGEOMDIST", "IF", "IFERROR", "IFS", "INDEXOF", 
     97| 			"INT", "INTERCEPT", "IPMT", "IRR", "ISERROR", "ISEVEN", "ISLOGICAL", 
   ---
     99| 			"ISNUMBER", "ISODD", "ISREGEX", "ISTEXT", "JIS", "JOIN", "JSON", "LARGE", 
    100| 			"LASTINDEXOF", "LCM", "LEFT", "LEN", "LN", "LOG", "LOG10", "LOGINV", 
>>  101| 			"LOGNORMDIST", "LOOKCEILING", "LOOKFLOOR", "LOWER", "MAX", "MD5", "MEDIAN", 
    102| 			"MID", "MIN", "MINUTE", "MIRR", "MOD", "MODE", "MONTH", "MROUND", "MULTINOMIAL", 
    103| 			"NEGBINOMDIST", "NETWORKDAYS", "NORMDIST", "NORMINV", "NORMSDIST", "NORMSINV", 
   ---
    107| 			"RANDBETWEEN", "RANK", "RATE", "REGEX", "REGEXREPLACE", "REMOVEEND", 
    108| 			"REMOVESTART", "REPLACE", "REPT", "RIGHT", "RMB", "ROMAN", "ROUND", "ROUNDDOWN", 
>>  109| 			"ROUNDUP", "SEARCH", "SEC", "SECH", "SECOND", "SERIESSUM", "SHA1", "SHA256", 
    110| 			"SHA512", "SIGN", "SIN", "SINH", "SLN", "SLOPE", "SMALL", "SPLIT", "SQRT", 
    111| 			"SQRTPI", "STARTSWITH", "STDEV", "STDEVP", "SUBSTITUTE", "SUBSTRING", 
   ---
    142| 			"'FORECAST'", "'FV'", null, null, null, "'GCD'", "'GEOMEAN'", "'GESTEP'", 
    143| 			"'HARMEAN'", null, null, "'HEX2BIN'", "'HEX2DEC'", "'HEX2OCT'", "'HMACMD5'", 
>>  144| 			"'HMACSHA1'", "'HMACSHA256'", "'HMACSHA512'", "'HOUR'", "'HTMLDECODE'", 
    145| 			"'HTMLENCODE'", null, "'IF'", "'IFERROR'", "'IFS'", "'INDEXOF'", "'INT'", 
    146| 			"'INTERCEPT'", "'IPMT'", "'IRR'", "'ISERROR'", "'ISEVEN'", "'ISLOGICAL'", 
   ---
    148| 			"'ISNUMBER'", "'ISODD'", null, "'ISTEXT'", null, "'JOIN'", "'JSON'", 
    149| 			"'LARGE'", "'LASTINDEXOF'", "'LCM'", "'LEFT'", "'LEN'", "'LN'", "'LOG'", 
>>  150| 			"'LOG10'", null, null, null, "'LOOKFLOOR'", null, "'MAX'", "'MD5'", "'MEDIAN'", 
    151| 			"'MID'", "'MIN'", "'MINUTE'", "'MIRR'", "'MOD'", "'MODE'", "'MONTH'", 
    152| 			"'MROUND'", "'MULTINOMIAL'", null, "'NETWORKDAYS'", null, null, null, 
   ---
    157| 			"'REGEXREPLACE'", "'REMOVEEND'", "'REMOVESTART'", "'REPLACE'", "'REPT'", 
    158| 			"'RIGHT'", "'RMB'", "'ROMAN'", "'ROUND'", "'ROUNDDOWN'", "'ROUNDUP'", 
>>  159| 			"'SEARCH'", "'SEC'", "'SECH'", "'SECOND'", "'SERIESSUM'", "'SHA1'", "'SHA256'", 
    160| 			"'SHA512'", "'SIGN'", "'SIN'", "'SINH'", "'SLN'", "'SLOPE'", "'SMALL'", 
    161| 			"'SPLIT'", "'SQRT'", "'SQRTPI'", "'STARTSWITH'", null, null, "'SUBSTITUTE'", 
   ---
    189| 			"FISHERINV", "FIXED", "FLOOR", "FORECAST", "FV", "GAMMADIST", "GAMMAINV", 
    190| 			"GAMMALN", "GCD", "GEOMEAN", "GESTEP", "HARMEAN", "HAS", "HASVALUE", 
>>  191| 			"HEX2BIN", "HEX2DEC", "HEX2OCT", "HMACMD5", "HMACSHA1", "HMACSHA256", 
    192| 			"HMACSHA512", "HOUR", "HTMLDECODE", "HTMLENCODE", "HYPGEOMDIST", "IF", 
    193| 			"IFERROR", "IFS", "INDEXOF", "INT", "INTERCEPT", "IPMT", "IRR", "ISERROR", 
   ---
    196| 			"JOIN", "JSON", "LARGE", "LASTINDEXOF", "LCM", "LEFT", "LEN", "LN", "LOG", 
    197| 			"LOG10", "LOGINV", "LOGNORMDIST", "LOOKCEILING", "LOOKFLOOR", "LOWER", 
>>  198| 			"MAX", "MD5", "MEDIAN", "MID", "MIN", "MINUTE", "MIRR", "MOD", "MODE", 
    199| 			"MONTH", "MROUND", "MULTINOMIAL", "NEGBINOMDIST", "NETWORKDAYS", "NORMDIST", 
    200| 			"NORMINV", "NORMSDIST", "NORMSINV", "NOT", "NPER", "NPV", "OCT2BIN", 
   ---
    204| 			"RATE", "REGEX", "REGEXREPLACE", "REMOVEEND", "REMOVESTART", "REPLACE", 
    205| 			"REPT", "RIGHT", "RMB", "ROMAN", "ROUND", "ROUNDDOWN", "ROUNDUP", "SEARCH", 
>>  206| 			"SEC", "SECH", "SECOND", "SERIESSUM", "SHA1", "SHA256", "SHA512", "SIGN", 
    207| 			"SIN", "SINH", "SLN", "SLOPE", "SMALL", "SPLIT", "SQRT", "SQRTPI", "STARTSWITH", 
    208| 			"STDEV", "STDEVP", "SUBSTITUTE", "SUBSTRING", "SUM", "SUMIF", "SUMPRODUCT", 
   ---
```
