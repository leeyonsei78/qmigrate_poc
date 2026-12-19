# 10K PQC 배치 실험 프로토콜 v1.0

## 상태 및 범위

- 상태: `COMPLETED` — 2026-12-19 집 PC Windows 11(CPython 3.13.3, cryptography 51.0.1)에서 공식 10K 실측 실행 완료
  (`experiment_results_10k.md`, `out/bench_10k.json`). 1차 시도(RSS API 0 반환) 원시 증거는
  `out/bench_10k_run1_rss_failed/`에 보존했다.
- 목적: 기존 폐쇄망 4단계 PoC의 합성 금융·보험 자료 10,000건 배치 전환
  처리량·지연·메모리·저장공간과 무결성 보존을 실측한다.
- 외부 네트워크: 금지. `OfflineGuard` 범위 안에서 실행하며 차단 시도 수를
  원시 결과에 기록한다.
- 데이터 권한: 전부 로컬에서 생성한 합성 데이터이며 고객·운영 키를 사용하지
  않는다.

## 연구 질문과 성공 판정

- RQ1: Mode A 7,000건과 Mode B 3,000건이 ML-KEM-768 또는
  X25519+ML-KEM-768으로 일괄 전환되고 다시 복호화되는가?
- RQ2: 변환 후 모든 레코드의 원본 SHA-256이 일치하는가?
- RQ3: 운영 판단에 필요한 총 시간, 처리량, p50/p95/p99, 최대 RSS,
  저장공간 증가량을 관측 가능한 증거로 산출하는가?
- 성공은 AND 조건이다: 레코드 수(10,000), Mode A(7,000), Mode B(3,000),
  SHA-256 일치(10,000/10,000), ML-KEM/Hybrid 양쪽 사용,
  네트워크 호출(허용 0건), 결과 JSON/Markdown 및 원시 JSONL 보존.
  성능값 자체에는 사전 합격 임계값을 두지 않으며 실측값으로 보고한다.

## 표본과 처리

- 분석 단위: 합성 레코드 1건.
- 모집단: 평문 64B~16KiB 균등 정수 범위에서 시드 `20261219`로 생성한
  10,000건. 첫 7,000건은 Mode A, 나머지 3,000건은 Mode B이다.
- Suite 배정: 레코드 인덱스 홀수 ML-KEM-768, 짝수
  X25519+ML-KEM-768; 두 Mode 모두 양쪽 suite를 사용한다.
- Mode A: 레거시 RSA-OAEP wrapped DEK를 PQC 봉투로 재래핑하고 AES-GCM
  본문은 변경하지 않는다.
- Mode B: 레거시 RSA-OAEP 직접 필드를 복호화한 뒤 새 DEK와 AES-256-GCM
  필드로 재암호화한다. RSA 한계(190B)를 넘는 합성 필드는 chunk 목록으로
  표현한다.
- 재시도: `ALL_ATTEMPTS`; 실행 중 오류가 나면 결과를 성공으로 보정하지
  않고 부분 원시 파일과 오류를 보존한다. 공식 10K 실행은 1회이다.

## 지표 정의 잠금

| ID | 지표 | 정의 |
|---|---|---|
| M01 | record_count | 처리한 레코드 수 / 계획 10,000 |
| M02 | sha256_match_rate | `sha256_matches / total`, 원본 생성 직후 SHA-256과 복호화 후 SHA-256 비교 |
| M03 | total_seconds | 레코드 생성·레거시 암호화·PQC 전환·복호화·검증·원시 기록의 시작~종료 wall-clock |
| M04 | records_per_second | `record_count / total_seconds` |
| M05 | latency_p50/p95/p99 | 각 레코드의 전환+복호화+SHA 비교 `perf_counter_ns` 샘플에 nearest-rank `ceil(n*q)` 적용 |
| M06 | max_rss_mb | Windows `GetProcessMemoryInfo.WorkingSetSize`의 실행 중 최대값 |
| M07 | storage_increase_bytes | PQC 출력 JSONL bytes - 레거시 입력 JSONL bytes |
| M08 | network_attempts | OfflineGuard가 차단한 소켓/DNS 시도 수; 허용 호출은 0 |

표시 반올림은 JSON 원시값을 보존하고 Markdown에서만 소수점 형식을 적용한다.
결측·실패 레코드는 분모에서 제외하지 않고 실패로 남긴다. 신뢰구간과
가설검정은 단일 기술 실측의 목적과 맞지 않아 적용하지 않는다.

## 증거와 실행 제한

- 러너: `scripts/bench_10k.py`
- 결과: `out/bench_10k.json`, `experiment_results_10k.md`
- 원시 증거: `out/bench_10k_raw/legacy_input.jsonl`,
  `out/bench_10k_raw/pqc_output.jsonl`
- 환경 증거: `repro_manifest.json`
- 코드·프로토콜은 실행 중 변경하지 않았다. 결과는 `experiment_results_10k.md`·
  `out/bench_10k.json`의 실측값이며, 2026-12-19 Windows 로컬 PC 실행으로 확정했다.
