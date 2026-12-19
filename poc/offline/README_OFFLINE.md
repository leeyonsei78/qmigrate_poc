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

### Windows win_amd64 wheelhouse (스테이징 PC)

기존 `wheelhouse/`는 Linux manylinux 휠이므로 Windows에서 재사용하지
않습니다. 인터넷이 허용된 **별도 스테이징 PC**에서 대상 CPython과 ABI를
고정해 Windows용 디렉터리를 만든 뒤, 디렉터리 전체와 해시 목록을 반입합니다.

```powershell
cd C:\work\qmigrate_poc\poc
py -3.13 -m venv .wheelhouse-build
.\.wheelhouse-build\Scripts\python.exe -m pip install --upgrade pip
New-Item -ItemType Directory -Force offline\wheelhouse-win_amd64-cp313 | Out-Null
.\.wheelhouse-build\Scripts\python.exe -m pip download `
  --only-binary=:all: `
  --platform win_amd64 --python-version 313 --implementation cp --abi cp313 `
  --dest offline\wheelhouse-win_amd64-cp313 `
  -r offline\requirements-lock.txt -r offline\requirements-dev-lock.txt

# ML-DSA-65 순수 Python 폴백과 SoftHSM2 PKCS#11 바인딩을 사용할 때만 추가
.\.wheelhouse-build\Scripts\python.exe -m pip download `
  --only-binary=:all: --platform win_amd64 --python-version 313 `
  --implementation cp --abi cp313 --dest offline\wheelhouse-win_amd64-cp313 `
  dilithium-py==1.5.1 python-pkcs11
Get-ChildItem offline\wheelhouse-win_amd64-cp313 -File |
  Get-FileHash -Algorithm SHA256 |
  Format-Table -AutoSize
```

폐쇄망 Windows 호스트에서는 다음처럼 **반입한 디렉터리만** 지정합니다.

```powershell
py -3.13 -m pip install --no-index `
  --find-links .\offline\wheelhouse-win_amd64-cp313 `
  -r .\offline\requirements-lock.txt `
  -r .\offline\requirements-dev-lock.txt
```

`dilithium-py`는 `cryptography`가 ML-DSA를 네이티브 제공하지 않을 때의
선택적 로컬 폴백입니다. `python-pkcs11`은 SoftHSM2 또는 기관 HSM의
PKCS#11 DLL이 이미 설치된 경우에만 반입합니다. 둘 다 없으면 서명 기능은
명확히 `backend unavailable`을 반환하고, 키 관리자는 `PassphraseKeySealer`
로 명시적 폴백합니다.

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
