# Q-Migrate 실전 확장용 OpenCode 작업 프롬프트

집 PC (`C:\work\qmigrate-poc`)에서 OpenCode에 그대로 붙여넣어 실행하세요.

---

```text
당신은 `C:\work\qmigrate-poc` 저장소의 시니어 보안·암호공학 엔지니어입니다.
기존 폐쇄망 4단계 PQC 전환 PoC(`poc/`, pytest 51개 통과 상태)를 깨뜨리지 않고, 사업화·정부지원과제(과기정통부/KISA 양자내성암호 시범전환) 실증 수준으로 아래 4가지 확장을 구현하고 실제 실험까지 완료한 뒤 `main`에 푸시하세요.

[사전 확인]
1. `cd C:\work\qmigrate-poc\poc`에서 `pytest`를 먼저 돌려 기존 51개 테스트가 모두 통과하는지 확인하세요.
2. 모든 코드는 **외부 네트워크 호출 0건(폐쇄망/오프라인 원칙)**을 지켜야 하며, `tools/offline_audit.py` 정적 감사를 통과해야 합니다.

[구현 및 실험 과제]
1. **1만 건(10,000건) 대규모 배치 전환·복호화 성능 벤치마크 (`poc/scripts/bench_10k.py`)**
   - 합성 금융/보험 레코드 10,000건(Mode A DEK 봉투 7,000건 + Mode B 레거시 직접암호화 3,000건, 평문 크기 64B~16KiB 혼합)을 생성해 일괄 PQC(ML-KEM-768 및 Hybrid) 전환 → 전수 복호화 → 원본 SHA-256 10,000/10,000 (100%) 일치 검증을 수행하세요.
   - 총 소요 시간(s), 초당 처리량(records/sec), p50/p95/p99 지연시간(ms), 최대 메모리(RSS MB), 저장공간 증가량을 실측해 `poc/out/bench_10k.json`과 `poc/experiment_results_10k.md`로 저장하세요.

2. **Java / Spring / C# CBOM 스캐너 확장 + ML-DSA-65 전자서명 전환**
   - `poc/src/scanner.py`가 Python/YAML/JSON/PEM뿐 아니라 **Java/Spring**(`Cipher.getInstance("RSA/ECB/...")`, `KeyPairGenerator.getInstance("EC")`, `Signature.getInstance("SHA256withECDSA")`, `MessageDigest.getInstance("SHA-1")`) 및 **C#/.NET**(`RSACryptoServiceProvider`, `ECDsa.Create()`, `AesManaged`) 패턴까지 탐지하도록 확장하세요.
   - `poc/fixtures/legacy_code/`에 현실적인 금융 Java/C# 샘플 파일과 `ground_truth.json` 정답을 추가하고 오탐 0건을 테스트로 검증하세요.
   - `poc/src/signing_migrator.py`를 추가해 기존 **ECDSA P-256 서명**을 **ML-DSA-65**(또는 `cryptography` 지원 네이티브 PQC 서명 / `dilithium-py` 폴백 — 먼저 현재 Python `cryptography` 버전에 ML-DSA 지원이 있는지 확인하고 구현) 및 하이브리드 이중서명으로 전환·검증하고, 서명 크기/검증 지연시간 오버헤드를 측정하세요.

3. **PKCS#11 / SoftHSM2 실키스토어 연동 (`poc/src/key_manager.py`)**
   - 기존 `Pkcs11HsmSealer` 인터페이스에 실제 `python-pkcs11` / SoftHSM2 연동 구현을 추가하세요.
   - Windows PC에 SoftHSM2 DLL이 설치되어 있으면 실제 토큰으로 마스터 KEK 봉인/해제 통합 테스트를 돌리고, 미설치 환경이면 명확한 안내와 함께 소프트웨어 `PassphraseKeySealer`로 안전하게 폴백·단위 테스트(mock 포함)가 통과하도록 구현하세요.

4. **Windows 오프라인 Wheelhouse 안내 및 전체 검증**
   - `poc/offline/README_OFFLINE.md`에 Windows(win_amd64) 환경용 오프라인 wheelhouse 빌드 명령을 보강하세요.
   - `pytest` 전체(기존 51개 + 신규 테스트) 통과, `python run_demo.py` 통과, `python tools/offline_audit.py` 통과, `python scripts/bench_10k.py` 실측 완료 후 결과를 `README.md`와 `poc/experiment_results_10k.md`에 요약하고 `main`에 커밋·푸시하세요.
```
