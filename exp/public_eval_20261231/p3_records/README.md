# E4-P3 — 공개 데이터셋 레코드 마이그레이션 (UCI Online Retail, CC BY 4.0)

> 사전 고정 프로토콜: `documents/qmigrate_public_eval_protocol_20261231.md` (E4-P3 절).
> 실행 스크립트: `run_p3_records.py` · 원자료 메타: `manifest.json` · 실측 원본: `results.json`
> 모든 숫자는 `results.json`에서만 인용했다. 단위·정의가 다른 값은 표에 함께 적었다.

## 질문

실제 공개 레코드(합성 아님)에서도 마이그레이션 불변식(무손실)이 100% 지켜지는가.

## 데이터

| 항목 | 값 |
|---|---|
| 데이터셋 | Online Retail — UCI Machine Learning Repository (id=352) |
| DOI | 10.24432/C5BW33 |
| 저작자·출처 | Chen, D. (2015). Online Retail [Dataset]. UCI Machine Learning Repository. |
| 라이선스 | **CC BY 4.0** (랜딩 페이지 원문: "This dataset is licensed under a Creative Commons Attribution 4.0 International (CC BY 4.0) license.") |
| 랜딩 페이지 | https://archive.ics.uci.edu/dataset/352/online+retail |
| 다운로드 URL | https://archive.ics.uci.edu/static/public/352/online+retail.zip (HTTP 200) |
| 다운로드 시각 | 2026-12-31 07:59:20 KST (2026-12-30T22:59:20Z) |
| zip | 23,715,478 B · SHA-256 `f5385cbb54bbebf7196389109c6b0621faab0c304e3702548165e71c84aede8b` |
| 내부 파일 | `Online Retail.xlsx` 23,715,344 B · SHA-256 `43465a06f2ccf7c8b5bd2892bc7defb52f97487934fe93b16ae4c3936424676d` |
| 구조 | 시트 1개(`Online Retail`), 8열, 데이터 **541,909행** (UCI 문서의 인스턴스 수와 일치), 기간 2010-12-01 08:26 ~ 2011-12-09 12:50 |
| 결측 | `Description` 1,454셀(0.27%), `CustomerID` 135,080셀(24.93%)이 빈칸. UCI 페이지는 "Has Missing Values? No"라고 적혀 있으나 파일에는 빈칸이 있다 → JSON `null`로 그대로 보존 |

원자료(zip/xlsx)는 git 저장소 밖 임시 디렉터리에서만 쓰고 실행 후 삭제했다(커밋 안 함). URL·버전·라이선스·바이트·SHA-256은 `manifest.json`에 남겼다.

## 절차

1. xlsx 541,909행을 읽어 각 행을 원본 열 이름 그대로의 JSON 객체로 직렬화:
   `json.dumps(row, ensure_ascii=False, separators=(",",":"))` UTF-8.
   - `InvoiceDate`(datetime) → ISO-8601 `YYYY-MM-DDTHH:MM:SS` (원본은 분 단위)
   - 빈칸 → `null`, 숫자(int/float)·문자열은 원본 셀 값 그대로. 레코드에 행 번호 등 부가 필드는 넣지 않음.
2. `random.Random(20261231).sample(range(541909), 10000)` → 정렬(데이터셋 행 순서)한 **10,000건** 표본 (원본 행 33 ~ 541,893).
3. 각 레코드 JSON 바이트를 기존 레거시 봉투(**Mode A**: 무작위 32B DEK로 AES-256-GCM 암호화 + DEK를 RSA-2048-OAEP(SHA-256)로 래핑, `poc/scripts/bench_10k.py` Mode A와 동일 형식)로 감쌈. `legacy_key_ref`는 기존 픽스처 `keys/legacy_rsa2048_envelope_private.pem`.
4. 기존 마이그레이터 `poc/src/migrator.py::Migrator.migrate_mode_a`로 PQC 봉투(DEK 재래핑, payload 암호문 바이트 그대로)로 전환. 키는 `LocalKeyManager`로 생성한 ML-KEM-768 / X25519+ML-KEM-768 두 개(레코드 index 홀짝 교대, `bench_10k.py`와 같은 규칙 → 각 5,000건).
5. `decrypt_migrated_record`로 복호화 → 원문 바이트 길이와 SHA-256을 원래 레코드 JSON 바이트와 비교(불변식).
6. 실행 중 `OfflineGuard`로 외부 네트워크 호출 차단.

## 결과 (`results.json`)

### 무결성 (불변식)

| 항목 | 값 |
|---|---:|
| N | 10,000 |
| SHA-256 일치 | **10,000 / 10,000** |
| 불변식 통과율 | **100.0%** (기대 100%) |
| 실패 건수 | 0 |

### 레코드 크기 (JSON UTF-8 바이트)

| 범위 | 평균 | 최소 | p50 | p95 | p99 | 최대 |
|---|---:|---:|---:|---:|---:|---:|
| 10,000건 표본 | **193.30** | 161 | 194 | 202 | 204 | 209 |
| 전 데이터셋 541,909행 | 193.35 | 157 | 194 | 202 | 204 | 211 |

전 데이터셋 직렬화 합계 104,776,909 B.

### 소요 시간 (단일 프로세스, 이 샌드박스)

| 지표 | 값 |
|---|---:|
| 파이프라인 총 소요 (`total_pipeline_seconds`: 레코드 JSON 직렬화 + 레거시 봉투 생성 + JSONL 기록 + 마이그레이션 + 복호화 + SHA-256 + 출력 기록) | **4.883 s** |
| 처리량 | 2,047.8 레코드/초 |
| 레코드당 총 소요 (위 총 소요 / N) | **0.488 ms** |
| 레코드 지연: 마이그레이션+복호화+SHA-256 (`bench_10k.py` 지연 정의) 평균 | **0.429 ms** |
| 같은 지연 p50 / p95 / p99 | 0.446 / 0.503 / 0.576 ms |
| 같은 지연 최소 / 최대 | 0.347 / 27.03 ms (최대값은 첫 레코드 키 초기화 비용) |
| 그중 `migrate_mode_a`만 평균 | 0.301 ms |
| 그중 복호화+SHA-256 평균 | 0.129 ms |
| 레거시 봉투 생성(AES-GCM+RSA-OAEP 래핑) 평균 | 0.023 ms |
| xlsx 적재·전수 프로파일링(파이프라인 타이머 밖) | 17.52 s |

### 저장공간

| 항목 | 바이트 |
|---|---:|
| 레거시 입력 JSONL | 11,416,978 |
| PQC 출력 JSONL | 25,624,056 |
| 증가량 | +14,207,078 |
| 저장 증가 | **+124.44%** |
| 레코드당 평균 (파생: 합계/N) | 1,141.70 B → 2,562.41 B (+1,420.71 B/레코드) |

증가분의 대부분은 레코드 크기가 아니라 **봉투 고정 오버헤드**다: 래핑된 DEK가 RSA-2048 256 B(base64 344자)에서 ML-KEM-768 1,148 B(base64 1,532자)·하이브리드 1,180 B(base64 1,576자)로 커져 레코드당 +1,188~1,232 B, 여기에 마이그레이션 메타데이터가 붙는다. 이 데이터셋 레코드는 평균 193 B로 작아서 이 고정 오버헤드가 상대적으로 크게 보인다. 합성 10k(E4-P4, 평균 수 KB 페이로드)에서는 같은 이유로 증가율이 +2.6~2.8%에 그친다.

### 필드 프로필 (10,000건 표본)

| 필드 | null | null율 | UTF-8 바이트 평균 | 최대 | 고유값 |
|---|---:|---:|---:|---:|---:|
| InvoiceNo | 0 | 0% | 6.02 | 7 | 6,066 |
| StockCode | 0 | 0% | 5.08 | 9 | 2,405 |
| Description | 25 | 0.25% | 26.61 | 35 | 2,424 |
| Quantity | 0 | 0% | 1.32 | 4 | 118 |
| InvoiceDate | 0 | 0% | 19.00 | 19 | 5,905 |
| UnitPrice | 0 | 0% | 3.97 | 7 | 237 |
| CustomerID | 2,517 | 25.17% | 5.00 | 5 | 2,380 |
| Country | 0 | 0% | 13.38 | 20 | 33 |

### 그 밖

- 봉투 스위트: ML-KEM-768 5,000건 / X25519+ML-KEM-768 5,000건
- 외부 네트워크 시도: 0건 (`OfflineGuard`), 허용 0건
- peak RSS: 363.57 MB (rss_start 29.27 MB) — 541,909행 워크북을 통째로 메모리에 올린 **적재 단계** 때문이며 마이그레이션 파이프라인 자체의 메모리는 아니다. 마이그레이션은 스트리밍(레코드 단위)이다.
- 실행 환경: Linux 6.12.123-guest-1.2 x86_64, AMD EPYC 9R45 96-Core(4 vCPU), 메모리 3,929 MB, Python 3.12.16, cryptography 50.0.2, openpyxl 3.1.5. 실행 시각 2026-12-31 08:00:56~08:01:20 KST (2026-12-30T23:00:56Z~23:01:20Z).
- 원시 JSONL(레거시 11,416,978 B, PQC 25,624,056 B)은 임시 폴더에 쓰고 해시를 `results.json`에 남긴 뒤 삭제했다. 레거시/PQC 레코드 예시 4쌍은 `results.json`의 `samples`에 있다.

## 재현

```bash
# 저장소 루트에서 (xlsx는 UCI에서 받은 파일 경로)
python exp/public_eval_20261231/p3_records/run_p3_records.py \
  --xlsx "/path/to/Online Retail.xlsx" \
  --out-dir /tmp/p3_out \
  --results exp/public_eval_20261231/p3_records/results.json
```

## 한계 (미리 적기)

- **1회 실행**이다. 난수(DEK·nonce·RSA-OAEP 패딩) 때문에 레거시/PQC JSONL의 해시는 실행마다 달라지고, 크기·불변식은 같다.
- 프로토콜대로 **Mode A(봉투 재래핑)만** 실행했다. 이 데이터셋 레코드는 평균 193 B로, Mode B(레거시 직접 RSA 필드)에서는 190 B 청크 한도를 넘는 레코드가 생겨 `bench_10k.py`처럼 청크 분할 형식이 필요하다 — 이번 범위 밖이라 하지 않았다.
- 레코드 JSON 직렬화 방식(datetime → ISO-8601, 빈칸 → null)은 데이터를 보기 전에 정한 규칙이 아니라 구현 결정이다. 불변식은 "직렬화된 레코드 바이트"의 무손실을 뜻하며, 원본 셀의 타입까지 암호학적으로 증명하는 것은 아니다(예: UnitPrice int/float 혼재는 원본 셀 타입 그대로 보존).
- 이 샌드박스는 프로세스당 CPU 300 s·파일당 512 MiB 제한이 있어, 10k는 한 프로세스로 충분했지만 E4-P4의 100k는 청크 실행이 필요했다(E4-P4 README 참조). P3는 한 프로세스 실행이다.
- 표본은 `random.Random(20261231)` 무작위 비복원 추출 1개이고, 데이터셋 자체가 2010~2011년 영국 온라인 도매 소매 거래 한 건이다. 다른 도메인(의료·보험 등) 레코드로의 일반화는 별도 확인이 필요하다.
