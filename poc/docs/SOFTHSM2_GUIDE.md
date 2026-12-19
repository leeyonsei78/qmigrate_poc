# SoftHSM2 실토큰 연동 가이드 (PKCS#11 / python-pkcs11)

Q-Migrate PoC의 `Pkcs11HsmSealer`(`src/key_manager.py`)를 **실제 SoftHSM2 PKCS#11 토큰**에 연결해
마스터 KEK(Level 0)를 토큰 내부의 **비추출(non-extractable) AES-256 키**로 봉인(seal/unseal)하는 방법을 다룹니다.
토큰·PIN·라이브러리가 없으면 어댑터는 추측하거나 네트워크로 우회하지 않고, 명시적으로
`PassphraseMasterKeySealer`(scrypt) 폴백을 선택합니다.

## 1. 구조 요약

```
[SoftHSM2 토큰]
  └─ AES-256 키 (label: qmigrate-master-kek, EXTRACTABLE=False, SENSITIVE=True)
        ▲ AES-GCM encrypt/decrypt (nonce 12B, AAD "qmigrate-master-key-v1", tag 128bit)
[KeyManager]
  ├─ Master KEK (32B, 랜덤)  ← 프로세스 메모리에서만 사용, lock()/종료 시 zeroize
  ├─ KEK 키pair 버전 (ML-KEM-768 / X25519+ML-KEM-768), sealed_private 를 Master KEK 로 AES-256-GCM 봉인
  └─ 레거시 RSA-2048 개인키 (dual-read 용 decrypt_only 버전으로만 import 가능)
```

* 키스토어 파일(`keystore.json`)에는 `"sealer": "pkcs11-hsm"`, 토큰 라벨·키 라벨, AES-GCM 으로 봉인된
  Master KEK(`sealed_master_key_b64`, `wrap_nonce_b64`)만 저장됩니다.
* 토큰의 AES 키는 `CKA_EXTRACTABLE=False` 이므로 평문 Master KEK 로 꺼낼 수 없습니다.
* `python-pkcs11` 0.10.1 기준 API에 맞게 구현되어 있습니다(`key_length` 는 **비트** 단위 → AES-256 = `256`,
  암호화는 `Key.encrypt/decrypt(..., mechanism_param=GCMParams(nonce, aad, 128))`).

## 2. 요구 사항

| 항목 | 내용 |
|---|---|
| PKCS#11 바인딩 | `pip install python-pkcs11` (0.10.x, wheel 제공) |
| SoftHSM2 (Linux) | Debian/Ubuntu `sudo apt-get install softhsm2`, RHEL/Fedora `sudo dnf install softhsm` |
| SoftHSM2 (Windows) | SoftHSM2 Windows MSI 설치 후 `softhsm2-x64.dll`·`softhsm2-util.exe` 사용 |
| 라이브러리 경로 | 환경변수 `QMIGRATE_PKCS11_MODULE` 또는 `SOFTHSM2_LIB`, 미지정 시 OS 기본 경로 자동 탐색 |

자동 탐색 경로(`Pkcs11HsmSealer.discover_soft_hsm2_module()`):
`/usr/lib/softhsm/libsofthsm2.so`, `/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so`,
`/usr/lib64/softhsm/libsofthsm2.so`, `/usr/local/lib/softhsm/libsofthsm2.so`, `/opt/homebrew/lib/softhsm/libsofthsm2.so`,
`C:\Program Files\SoftHSM2\{lib,bin}\softhsm2-x64.dll` 등.

## 3. 토큰 초기화

### 3.1 Linux / macOS — `poc/scripts/softhsm2_init.sh`

```bash
# 저장소 루트에서
bash poc/scripts/softhsm2_init.sh \
  --label qmigrate-demo --pin 1234 --so-pin 12345678

# 출력된 export 줄을 적용 (또는 eval)
eval "$(bash poc/scripts/softhsm2_init.sh --label qmigrate-demo --pin 1234 --so-pin 12345678 --print-exports)"
```

스크립트 동작: `~/.qmigrate/softhsm2/softhsm2.conf` 와 `tokens/` 디렉터리 생성 →
`softhsm2-util --module <lib> --init-token --free --label <label> --pin <pin> --so-pin <so-pin>` 실행 →
`SOFTHSM2_CONF`, `SOFTHSM2_LIB`, `QMIGRATE_HSM_TOKEN_LABEL`, `QMIGRATE_HSM_PIN` export 안내.
같은 라벨이 이미 있으면 재생성하지 않으며, `--force` 로만 교체합니다.

### 3.2 Windows PowerShell — `poc/scripts/softhsm2_init.ps1`

```powershell
powershell -ExecutionPolicy Bypass -File poc\scripts\softhsm2_init.ps1 `
  -Label qmigrate-demo -Pin 1234 -SoPin 12345678

# 안내되는 환경변수 예
$env:SOFTHSM2_CONF = "$HOME\.qmigrate\softhsm2\softhsm2.conf"
$env:SOFTHSM2_LIB  = "C:\Program Files\SoftHSM2\lib\softhsm2-x64.dll"
$env:QMIGRATE_HSM_TOKEN_LABEL = "qmigrate-demo"
$env:QMIGRATE_HSM_PIN = "1234"
```

### 3.3 수동 초기화 (참고)

```bash
export SOFTHSM2_CONF=$HOME/.qmigrate/softhsm2/softhsm2.conf
mkdir -p $HOME/.qmigrate/softhsm2/tokens
cat > $SOFTHSM2_CONF <<EOF
directories.tokendir = $HOME/.qmigrate/softhsm2/tokens
objectstore.backend = file
log.level = ERROR
slots.removable = false
slots.mechanisms = ALL
library.reset_on_fork = false
EOF
softhsm2-util --module /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so \
  --init-token --free --label qmigrate-demo --pin 1234 --so-pin 12345678
softhsm2-util --module /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so --show-slots
```

## 4. Python 에서 사용

```python
import os
from src.key_manager import LocalKeyManager, Pkcs11HsmSealer, select_master_key_sealer

hsm = Pkcs11HsmSealer(
    module_path=os.environ.get("SOFTHSM2_LIB"),   # 또는 discover_soft_hsm2_module()
    token_label="qmigrate-demo",
    pin=os.environ.get("QMIGRATE_HSM_PIN", "1234"),
    key_label="qmigrate-master-kek",
)
assert hsm.is_available()

# 키스토어 생성: Master KEK 가 토큰의 AES-256 키로 AES-GCM 봉인됨
km = LocalKeyManager.create(
    "out/hsm/keystore.json", passphrase="1234", sealer=hsm
)

# 이후 일반 LocalKeyManager 와 동일하게 사용
km.generate_key("appdb-policy", suite="ML-KEM-768")
km.rotate_key("appdb-policy", suite="ML-KEM-768")

# 재오픈 (PIN 검증은 토큰이 수행)
km.lock()
km2 = LocalKeyManager.open("out/hsm/keystore.json", passphrase="1234", sealer=hsm)

# 자동 선택: 실토큰이 있으면 pkcs11-hsm, 없으면 명시적 passphrase 폴백
sealer, selection = select_master_key_sealer(
    module_path=os.environ.get("SOFTHSM2_LIB"), token_label="qmigrate-demo", pin="1234"
)
print(selection)  # {"selected": "pkcs11-hsm", "fallback": False, ...}
```

핀 처리 규칙: `Pkcs11HsmSealer(..., pin=PIN)` 를 지정하면 그 PIN 으로 토큰 세션을 열고,
지정하지 않으면 `create()/unlock()` 의 `secret` 인자를 PIN 으로 사용합니다.

## 5. 자동 테스트

`tests/test_softhsm2_token.py` 는 임시 디렉터리에 SoftHSM2 토큰을 새로 초기화해
seal/unseal 왕복, 잘못된 PIN·변조 봉인문 차단, HSM 봉인 키스토어의 Dual-Read·재오픈·감사 체인을 검증합니다.

```bash
cd poc
export QMIGRATE_SOFTHSM2_UTIL=$(command -v softhsm2-util)
export QMIGRATE_PKCS11_MODULE=/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so
python3 -m pytest tests/test_softhsm2_token.py -v
```

`softhsm2-util`·PKCS#11 라이브러리·`python-pkcs11` 중 하나라도 없으면 해당 모듈은 **skip** 되고,
일반 환경의 전체 `pytest` 는 그대로 통과합니다.

## 6. 이 저장소 호스트에서의 실제 검증 결과 (2026-12-19)

Linux x86_64 컨테이너(glibc 2.41, CPython 3.12.16)에서 **실제 SoftHSM2 2.6.1 토큰**으로 검증했습니다.

* 컨테이너에는 `sudo`/`apt` 저장소가 없어 시스템 전역 설치가 불가능했습니다.
  대신 Debian trixie 패키지(`libsofthsm2_2.6.1-3.2_amd64.deb`, `softhsm2_2.6.1-3.2_amd64.deb`,
  `softhsm2-common_2.6.1-3.2_amd64.deb`)를 받아 `dpkg-deb -x` 로 로컬 디렉터리에 풀고,
  `QMIGRATE_SOFTHSM2_UTIL`·`QMIGRATE_PKCS11_MODULE` 로 가리켜 실행했습니다(시스템 파일 변경 없음).
* `pip install --user python-pkcs11` → 0.10.1 설치.
* 결과: `tests/test_softhsm2_token.py` **3 passed**
  (seal/unseal 왕복, 잘못된 PIN·변조 차단, HSM 봉인 키스토어 생성 → ML-KEM-768 회전 → Dual-Read → 잠금 → 재오픈 → 감사 체인).
* 이 과정에서 `python-pkcs11` 0.10.1 호환성 문제 2건을 수정했습니다:
  AES 키 생성 `key_length` 를 바이트(32)가 아닌 비트(256)로 지정, `session.encrypt/decrypt` 대신
  `Key.encrypt/decrypt` 사용(구버전 API는 폴백으로 유지).

## 7. 문제 해결

| 증상 | 원인 / 해결 |
|---|---|
| `PKCS#11 HSM adapter unavailable` | `python-pkcs11` 미설치 또는 라이브러리 경로 미설정 → `pip install python-pkcs11`, `QMIGRATE_PKCS11_MODULE` 설정 |
| `PKCS#11 token session failed (PinIncorrect)` | PIN 불일치. 초기화 시 사용한 user PIN 확인 (`softhsm2-util --show-slots`) |
| `no PKCS#11 token found for label=...` | 토큰 미초기화 또는 라벨 불일치. `SOFTHSM2_CONF` 확인 후 초기화 스크립트 실행 |
| `Could not load the SoftHSM configuration` | `SOFTHSM2_CONF` 파일 경로 오류 또는 `directories.tokendir` 디렉터리 부재 |
| 로컬 압축 해제본 `softhsm2-util` 실행 실패 | `LD_LIBRARY_PATH=$(dirname libsofthsm2.so)` 추가 |
| `AES-GCM seal failed` | 토큰이 AES-GCM 메커니즘을 지원하는지 확인 (`slots.mechanisms = ALL`) |

## 8. 운영 주의 사항

* 이 PoC의 기본 PIN(`1234`/`12345678`)은 데모용입니다. 운영에서는 강한 user PIN·SO PIN을 사용하고
  토큰 디렉터리와 키스토어 파일을 분리 백업하세요.
* SoftHSM2는 소프트웨어 토큰입니다. 실제 운영 HSM으로 옮길 때는 동일한 PKCS#11 인터페이스
  (`module_path`만 벤더 라이브러리로 교체)를 사용하면 됩니다. AEAD(AES-GCM) 미지원 HSM은 벤더별
  AES-CBC+CMAC 래핑 어댑터가 별도로 필요합니다.
* 연동 과정에서 외부 네트워크 호출은 없습니다(패키지 설치 시점 제외).
