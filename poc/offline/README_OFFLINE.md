# 폐쇄망(에어갭) 오프라인 배포·실행 안내

Q-Migrate PoC는 **외부 인터넷·클라우드 API 호출 없이** 금융사 폐쇄망(온프레미스)에서 동작하도록 설계·구현했습니다.

## 1. 오프라인 의존성 구성

| 파일 | 내용 |
|---|---|
| `wheelhouse/` | 오프라인 설치용 휠 9개 (cryptography 50.0.2, cffi 2.1.1, pycparser 3.12, kyber-py 1.2.0, pytest 8.4.2 + 테스트 의존성) — Linux x86_64 / CPython 3.12 기준 |
| `requirements-lock.txt` | 런타임 의존성 고정 버전 |
| `requirements-dev-lock.txt` | `pytest` 테스트 전용 고정 버전 |
| `build_wheelhouse.sh` | (인터넷 가능한 스테이징 PC에서) wheelhouse를 생성하는 스크립트 |
| `install_offline.sh` | 폐쇄망 호스트에서 `pip install --no-index --find-links` 로 설치하는 스크립트 |

### 폐쇄망 반입 절차 (권장)

1. 인터넷 연결된 스테이징 PC에서 `bash offline/build_wheelhouse.sh` 실행 → `offline/wheelhouse/` 생성.
   (타깃 서버 OS/Python 버전이 다르면 `TARGET_PLATFORM`/`TARGET_PYTHON`을 맞춰 재빌드)
2. 승인된 반입 매체(CD·USB·데이터 다이오드)로 `poc/` 디렉터리를 폐쇄망으로 반입.
3. 폐쇄망 호스트에서:
   ```bash
   bash offline/install_offline.sh          # 런타임 + pytest
   bash offline/install_offline.sh --runtime # 런타임만
   ```
   `--no-index --find-links wheelhouse` 로만 설치하므로 pip가 외부에 접속하지 않습니다.

## 2. 런타임 에어갭 강제

- `src/offline_guard.py`: 실행 중 `socket.connect`, `socket.create_connection`, `socket.getaddrinfo` 등을 차단하고 시도 횟수를 기록하는 코드가 `run_demo.py`·예제·테스트에 적용됩니다.
- 정상 실행에서 차단된 외부 네트워크 시도는 **0건**이며, 그 수치가 `audit_report.json`의 `airgap.network_attempts_blocked`에 기록됩니다.
- `tools/offline_audit.py`: 소스 정적 감사(AST import 검사 + 호출 패턴 검사). `src/offline_guard.py`만 `socket` import가 허용된 예외(차단기 구현)입니다.

## 3. 데이터·키 보관 (모두 로컬 파일)

| 항목 | 경로 (기본) | 비고 |
|---|---|---|
| 키스토어 | `out/keystore.json` | 마스터 패스프레이즈(scrypt)로 봉인된 Master KEK + AES-256-GCM 봉인 키 재료 |
| 감사 로그 | `out/keystore.audit.jsonl` | 해시 체인(prev_hash→hash) JSONL |
| 앱 DB E2E | `out/app_db_demo/` | SQLite DB·키스토어·감사 로그·요약 |
| 마이그레이션 결과 | `out/migrated_records.json` | 래핑된 DEK만 저장(평문 DEK 없음) |

- 마스터 패스프레이즈는 데모 기본값(`qmigrate-poc-demo-passphrase`)을 쓰지 말고 운영에서는 `QMIGRATE_MASTER_PASSPHRASE` 환경변수나 비밀 관리 절차로 주입하세요.
- HSM/PKCS#11 연동: `src/key_manager.py`의 `Pkcs11HsmSealer` 인터페이스 참조(운영 단계에서 HSM 마스터 키로 봉인/해제).
