# 10,000건 PQC 대규모 배치 실험 결과

> 합성 금융·보험 레코드만 사용한 폐쇄망 실측입니다. 외부 네트워크 호출은
> `OfflineGuard`로 차단·계수했고, 실행 코드·프로토콜의 해시와 원시 JSONL은
> `out/bench_10k_raw/`에 보존됩니다.

## 실험 조건

| 항목 | 값 |
|---|---|
| 실행 ID | bench-10k-20261219T015339Z |
| 실행 시각(UTC) | 2026-12-19T01:53:39Z ~ 2026-12-19T01:55:18Z |
| 레코드 | 10,000 (Mode A 7,000 / Mode B 3,000) |
| 평문 범위 | 64B ~ 16,383B |
| 난수 시드 | 20261219 |
| ML-KEM 모드 | ML-KEM-768 + X25519+ML-KEM-768 Hybrid |
| 검증 | SHA-256 10,000/10,000 (100.0%) |
| 외부 네트워크 | 0건 차단 시도 |

이 실행은 1차 시도에서 Windows RSS API 호출이 0을 반환해 메모리 지표를
유효하게 기록하지 못한 뒤, 원시 증거를 보존하고 API 인자 타입을 보정해
재실행한 공식 시도입니다. 1차 증거는
`out/bench_10k_run1_rss_failed/`에 남아 있습니다.

## 성능 실측

| 지표 | 값 |
|---|---:|
| 총 소요 시간 | 98.348894s |
| 처리량 | 101.68 records/sec |
| 레코드 지연 p50 | 1.3433ms |
| 레코드 지연 p95 | 43.5416ms |
| 레코드 지연 p99 | 53.6192ms |
| 최대 RSS | 109.65MB |
| RSS 증가량 | 82.42MB |

지연시간은 각 레코드의 `Migrator` 전환부터 `decrypt_migrated_record` 전수
복호화 및 SHA-256 비교 완료까지를 `perf_counter_ns()`로 측정했습니다.
분위수는 오름차순 nearest-rank(`ceil(n*q)`)이며, 총 소요 시간은 합성
레코드 생성·전환·복호화·검증·원시 증거 기록을 모두 포함합니다.

## 저장공간 실측

| 항목 | Bytes |
|---|---:|
| 레거시 입력 JSONL | 128,207,002 |
| PQC 출력 JSONL | 131,711,237 |
| 증가량 | 3,504,235 (2.73%) |

Mode A는 AES-GCM 본문을 그대로 두고 RSA wrapped DEK를 PQC 봉투로
교체했습니다. Mode B는 RSA 직접암호문을 복호화한 뒤 AES-256-GCM 필드와
PQC wrapped DEK로 재암호화했습니다. Mode B의 190B 초과 값은 legacy
RSA-OAEP chunk 목록으로 표현해 16KiB까지 현실적인 직접암호화 변형을
포함했습니다.

## ML-DSA-65 서명 전환 실측

별도 로컬 서명 실험(`out/signing_benchmark.json`, 32회 반복)은 현재
`cryptography 51.0.1`에 ML-DSA 네이티브 모듈이 없어 `dilithium-py 1.5.1`
폴백을 사용했습니다. ECDSA-P256 기존 서명을 검증한 뒤 ML-DSA-65 서명과
하이브리드 이중서명을 생성·검증했습니다.

| 항목 | 값 |
|---|---:|
| ECDSA-P256 DER 서명 | 70 B |
| ML-DSA-65 서명 | 3,309 B (ECDSA 대비 47.27배) |
| 하이브리드 packed 서명 | 3,381 B (ECDSA 대비 48.30배) |
| ECDSA 검증 p50 | 0.0824 ms |
| ML-DSA-65 검증 p50/p95/p99 | 11.1352 / 14.3623 / 14.5375 ms |
| 하이브리드 검증 p50/p95/p99 | 9.3732 / 13.9481 / 14.3058 ms |

SoftHSM2/python-pkcs11은 이 Windows PC에 설치되어 있지 않아
`PassphraseKeySealer` 폴백과 mock 경로를 검증했습니다.
