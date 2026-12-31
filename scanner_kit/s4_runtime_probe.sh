#!/usr/bin/env bash
# ============================================================================
# Q-Migrate 현장 반입용 S4 런타임 협상 점검 스크립트 (읽기 전용 · 협상 메타데이터만 수집)
# ============================================================================
# 과기정통부·KISA 민간 가이드 부록 B(전송 구간 암호 점검) 취지에 맞춘 수동 점검 명령 모음.
#   - 하는 일: 대상 호스트와의 TLS/SSH '협상 결과'(프로토콜 버전, 암호군, 키교환 그룹,
#     서버 임시키 종류, 서명 알고리즘, 호스트키 종류)를 읽기만 한다.
#   - 하지 않는 일: 로그인·인증 시도, 데이터 요청/다운로드, 취약점 공격, 설정 변경, 패키지 설치.
#   - 외부로 보내는 것: 없음(대상 호스트와의 협상 연결만). 결과는 화면 또는 -o 폴더에만 저장.
#   - 승인: 승인받은 점검 대상 호스트에만 실행한다. SSH 사용자명은 존재하지 않는 더미
#     (기본 qmigrate-probe)를 써서 계정 존재 여부 탐색도 하지 않는다.
#
# 사용법
#   ./s4_runtime_probe.sh <host> [tls_port] [ssh_port]
#   ./s4_runtime_probe.sh -o ./probe_out <host> [tls_port] [ssh_port]
#     기본값: tls_port=443, ssh_port=22, SNI=<host>
#   환경변수: TLS_SNI (SNI를 host와 다르게 줄 때), CONNECT_TIMEOUT(초, 기본 8), SSH_PROBE_USER(기본 qmigrate-probe)
#
# 필요 도구(설치돼 있지 않으면 해당 구간을 건너뛴다고 알린다 — 설치 시도는 하지 않는다)
#   openssl (1.1.1+, 하이브리드 그룹 시험은 3.2+/3.5+), ssh·ssh-keyscan·ssh-keygen (OpenSSH 8.5+)
# ============================================================================
set -u

OUT_DIR=""
if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
  sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'
  exit 0
fi
while getopts ":o:" opt; do
  case "$opt" in
    o) OUT_DIR="$OPTARG" ;;
    \?) echo "알 수 없는 옵션: -$OPTARG" >&2; exit 2 ;;
    :) echo "-$OPTARG 에 폴더 경로가 필요하다" >&2; exit 2 ;;
  esac
done
shift $((OPTIND - 1))

if [ $# -lt 1 ]; then
  echo "사용법: $0 [-o outdir] <host> [tls_port=443] [ssh_port=22]" >&2
  exit 2
fi

HOST="$1"
TLS_PORT="${2:-443}"
SSH_PORT="${3:-22}"
SNI="${TLS_SNI:-$HOST}"
SSH_PROBE_USER="${SSH_PROBE_USER:-qmigrate-probe}"
CONNECT_TIMEOUT="${CONNECT_TIMEOUT:-8}"

have() { command -v "$1" >/dev/null 2>&1; }
RUN_TO=""
if have timeout; then RUN_TO="timeout $((CONNECT_TIMEOUT + 2))"; fi

if [ -n "$OUT_DIR" ]; then
  mkdir -p "$OUT_DIR" || { echo "출력 폴더를 만들 수 없다: $OUT_DIR" >&2; exit 2; }
  exec > >(tee "$OUT_DIR/s4_probe_${HOST//[^A-Za-z0-9._-]/_}.txt") 2>&1
fi

line() { printf '%s\n' "----------------------------------------------------------------------"; }
say()  { printf '%s\n' "$*"; }
info() { printf '[INFO] %s\n' "$*"; }
finding() { printf '[FINDING] %s\n' "$*"; }
warn() { printf '[WARN] %s\n' "$*"; }

say "=========================================================================="
say "Q-Migrate S4 런타임 협상 점검 (읽기 전용 · 인증·공격 없음)"
say "시간: $(date -u '+%Y-%m-%dT%H:%M:%SZ')  대상: ${HOST}  TLS:${TLS_PORT}(SNI ${SNI})  SSH:${SSH_PORT}"
say "=========================================================================="

# ---------------------------------------------------------------------------
# 0) 로컬 도구 버전(협상에 쓰는 클라이언트가 무엇을 지원하는지가 결과를 좌우한다)
# ---------------------------------------------------------------------------
line
say "0) 로컬 점검 도구"
if have openssl; then
  say "openssl: $(openssl version 2>/dev/null)"
else
  warn "openssl이 없다 — TLS 구간을 건너뛴다(설치 시도 없음)."
fi
if have ssh; then
  say "ssh    : $(ssh -V 2>&1 | head -1)"
  local_pqc_kex="$(ssh -Q kex 2>/dev/null | grep -E 'mlkem|sntrup' | tr '\n' ' ' || true)"
  if [ -n "$local_pqc_kex" ]; then
    info "로컬 ssh 하이브리드 PQC KEX 지원: $local_pqc_kex"
  else
    info "로컬 ssh는 하이브리드 PQC KEX(mlkem*/sntrup*)를 지원하지 않는다 — 서버가 지원해도 이 클라이언트로는 협상 확인 불가."
  fi
  local_mldsa="$(ssh -Q key 2>/dev/null | grep -iE 'mldsa|ml-dsa|sphincs' | tr '\n' ' ' || true)"
  [ -n "$local_mldsa" ] && info "로컬 ssh PQC 호스트키 지원: $local_mldsa"
else
  warn "ssh 클라이언트가 없다 — SSH 구간을 건너뛴다(설치 시도 없음)."
fi

# ---------------------------------------------------------------------------
# 1) TLS 협상 (프로토콜별로 하나씩 시도 — 읽기만 함)
# ---------------------------------------------------------------------------
if have openssl; then
  line
  say "1) TLS 프로토콜별 협상 시도 (openssl s_client, 데이터 없음)"
  tls_probe() {
    local flag="$1" label="$2" extra="${3:-}" out why
    out="$($RUN_TO openssl s_client -connect "${HOST}:${TLS_PORT}" -servername "${SNI}" -brief "$flag" $extra </dev/null 2>&1 || true)"
    if printf '%s\n' "$out" | grep -q 'CONNECTION ESTABLISHED'; then
      say "[${label}] 협상됨"
      printf '%s\n' "$out" | grep -E '^(Protocol version|Ciphersuite|Signature type|Hash used|Negotiated TLS1\.3 group|Peer Temp Key|Peer certificate|Verification error)' | sed 's/^/    /' | head -10
    else
      why="$(printf '%s\n' "$out" | grep -m1 -E 'alert|error|refused|timed out|timeout|Name or service|unable to connect|no protocols|no ciphers' | sed -E 's/^[[:space:]]*[0-9A-Fa-f]+:error:/error:/; s/^[[:space:]]*//' | cut -c1-140)"
      say "[${label}] 거부/실패 — ${why:-응답 없음}"
    fi
    return 0
  }
  tls_probe "-tls1_3" "TLS 1.3"
  tls_probe "-tls1_2" "TLS 1.2"
  tls_probe "-tls1_1" "TLS 1.1" "-cipher DEFAULT:@SECLEVEL=0"
  tls_probe "-tls1"   "TLS 1.0" "-cipher DEFAULT:@SECLEVEL=0"
  tls_probe "-ssl3"   "SSL 3.0" "-cipher DEFAULT:@SECLEVEL=0"

  # -------------------------------------------------------------------------
  # 2) TLS 1.3 하이브리드 PQC 키교환 그룹 협상 시도
  # -------------------------------------------------------------------------
  line
  say "2) TLS 1.3 하이브리드 PQC 그룹(X25519MLKEM768 등) 협상 시도"
  groups_supported="$(openssl list -tls1_3 -tls-groups 2>/dev/null || openssl list -tls-groups 2>/dev/null || true)"
  if [ -z "$groups_supported" ]; then
    info "로컬 openssl이 TLS 그룹 목록 조회(-tls-groups)를 지원하지 않는다 — 하이브리드 그룹 지원 버전(3.2+/3.5+)인지 먼저 확인."
  fi
  for grp in X25519MLKEM768 SecP256r1MLKEM768 MLKEM768 X25519Kyber768Draft00; do
    if printf '%s' "$groups_supported" | grep -q "$grp"; then
      info "로컬 openssl이 그룹 ${grp}을(를) 지원한다 — ${HOST}:${TLS_PORT}에 -tls1_3 -groups ${grp}로 시도."
      out="$($RUN_TO openssl s_client -connect "${HOST}:${TLS_PORT}" -servername "${SNI}" -tls1_3 -groups "$grp" -brief </dev/null 2>&1 || true)"
      if printf '%s\n' "$out" | grep -q 'CONNECTION ESTABLISHED'; then
        gl="$(printf '%s\n' "$out" | grep -m1 -E '^Negotiated TLS1\.3 group' | sed 's/^[[:space:]]*//')"
        if printf '%s' "${gl:-$out}" | grep -q "$grp"; then
          info "[PQC-HYBRID] ${grp} 협상 확인 — ${gl:-$grp}"
          printf '%s\n' "$out" | grep -E '^(Protocol version|Ciphersuite|Signature type)' | sed 's/^/    /'
        else
          finding "서버가 ${grp} 대신 다른 그룹을 골랐다(${gl:-미상}) — 하이브리드가 실제로 쓰이지 않음."
        fi
      else
        say "[${grp}] 서버가 이 그룹을 거부/미지원(협상 실패) — 하이브리드 PQC 미사용."
      fi
    else
      info "로컬 openssl이 그룹 ${grp}을(를) 모른다(OpenSSL 3.5+에서 X25519MLKEM768 정식 지원). 이 클라이언트로는 협상 확인 불가 — 서버 Groups 설정과 클라이언트 업그레이드 후 재점검."
    fi
  done

  # -------------------------------------------------------------------------
  # 3) 인증서 요약(서명 알고리즘·공개키·유효기간) — 읽기만 함
  # -------------------------------------------------------------------------
  line
  say "3) 서버 인증서 요약 (체인 첫 인증서)"
  cert_out="$($RUN_TO openssl s_client -connect "${HOST}:${TLS_PORT}" -servername "${SNI}" -showcerts </dev/null 2>/dev/null || true)"
  if printf '%s\n' "$cert_out" | grep -q 'BEGIN CERTIFICATE'; then
    printf '%s\n' "$cert_out" | awk '/BEGIN CERTIFICATE/{n++} n==1{print} /END CERTIFICATE/{if(n==1) exit}' \
      | openssl x509 -noout -subject -issuer -serial -dates -fingerprint -sha256 2>/dev/null | sed 's/^/    /' || true
    printf '%s\n' "$cert_out" | awk '/BEGIN CERTIFICATE/{n++} n==1{print} /END CERTIFICATE/{if(n==1) exit}' \
      | openssl x509 -noout -text 2>/dev/null | grep -E 'Signature Algorithm|Public Key Algorithm|Public-Key|Not Before|Not After' | sed 's/^[[:space:]]*/    /' | head -8 || true
    # 간단 판정 힌트
    cert_text="$(printf '%s\n' "$cert_out" | awk '/BEGIN CERTIFICATE/{n++} n==1{print} /END CERTIFICATE/{if(n==1) exit}' | openssl x509 -noout -text 2>/dev/null || true)"
    if printf '%s\n' "$cert_text" | grep -qiE 'sha1WithRSA|ecdsa-with-SHA1|md5WithRSA'; then
      finding "서버 인증서 서명 해시가 SHA-1/MD5다 — 고전적으로도 폐기 대상."
    fi
    if printf '%s\n' "$cert_text" | grep -qiE 'Public-Key: \((2048|1024|512) bit\)'; then
      finding "서버 인증서 공개키가 RSA-2048 이하 — 샤르 취약(HNDL). ML-DSA 인증서 전환 준비 대상."
    fi
    if printf '%s\n' "$cert_text" | grep -qiE 'Public-Key: \([0-9]+ bit\)' && printf '%s\n' "$cert_text" | grep -qiE 'prime256v1|secp256r1|id-ecPublicKey|ED25519'; then
      finding "서버 인증서가 EC(ECDSA/Ed25519) 키 — 샤르 취약."
    fi
    if printf '%s\n' "$cert_text" | grep -qiE 'ML-DSA|SLH-DSA'; then
      info "서버 인증서가 PQC 서명(ML-DSA/SLH-DSA)이다 — 보강 상태."
    fi
    not_after="$(printf '%s\n' "$cert_out" | awk '/BEGIN CERTIFICATE/{n++} n==1{print} /END CERTIFICATE/{if(n==1) exit}' | openssl x509 -noout -enddate 2>/dev/null | cut -d= -f2)"
    [ -n "$not_after" ] && say "    만료일(notAfter): ${not_after}"
  else
    warn "인증서를 받지 못했다(연결 실패 또는 TLS 아님)."
  fi

  # -------------------------------------------------------------------------
  # 4) 구 암호군 수용 여부 빠른 탐침(TLS 1.2 한정, 읽기만 함)
  # -------------------------------------------------------------------------
  line
  say "4) TLS 1.2 구 암호군 수용 여부 빠른 탐침 (클라이언트 보안수준 때문에 막힐 수 있음 — 참고용)"
  probe_cipher() {
    local cs="$1" extra="${2:-}" kind="${3:-modern}" out c
    out="$($RUN_TO openssl s_client -connect "${HOST}:${TLS_PORT}" -servername "${SNI}" -tls1_2 -brief -cipher "$cs" $extra </dev/null 2>&1 || true)"
    if printf '%s\n' "$out" | grep -q 'CONNECTION ESTABLISHED'; then
      c="$(printf '%s\n' "$out" | grep -m1 -E '^Ciphersuite' | sed 's/^[[:space:]]*//')"
      if [ "$kind" = "weak" ]; then
        finding "서버가 구 암호군 ${cs} 를 수용: ${c:-수용됨}"
      else
        info "서버가 ${cs} 수용(현행 AEAD — 정보): ${c:-수용됨}"
      fi
    else
      say "    [거부] ${cs}"
    fi
  }
  probe_cipher "AES128-SHA" "@SECLEVEL=0" weak
  probe_cipher "ECDHE-RSA-AES128-SHA" "@SECLEVEL=0" weak
  probe_cipher "ECDHE-RSA-AES128-GCM-SHA256" "" modern
fi

# ---------------------------------------------------------------------------
# 5) SSH 협상 (더미 사용자명, 인증 시도 없음)
# ---------------------------------------------------------------------------
if have ssh; then
  line
  say "5) SSH 협상 시도 (사용자명 더미 '${SSH_PROBE_USER}', 인증 없음, known_hosts에 쓰지 않음)"
  ssh_out="$($RUN_TO ssh -vvv -n -T \
      -o BatchMode=yes -o PreferredAuthentications=none -o PubkeyAuthentication=no -o PasswordAuthentication=no \
      -o KbdInteractiveAuthentication=no -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
      -o GlobalKnownHostsFile=/dev/null -o ConnectTimeout="$CONNECT_TIMEOUT" -p "$SSH_PORT" \
      "${SSH_PROBE_USER}@${HOST}" true 2>&1 || true)"
  printf '%s\n' "$ssh_out" | grep -E 'remote software version|kex: algorithm|kex: host key algorithm|kex: server->client cipher|kex: client->server cipher|kex: server->client MAC|kex: client->server MAC|Server host key:|server-sig-algs|Connection refused|timed out|Could not resolve|No route' \
    | sed 's/^[[:space:]]*/    /' | head -30
  kex_alg="$(printf '%s\n' "$ssh_out" | grep -m1 -E 'kex: algorithm' | sed 's/^.*kex: algorithm: *//')"
  hostkey_alg="$(printf '%s\n' "$ssh_out" | grep -m1 -E 'kex: host key algorithm' | sed 's/^.*kex: host key algorithm: *//')"
  if [ -n "$kex_alg" ]; then
    if printf '%s' "$kex_alg" | grep -qiE 'mlkem|sntrup|kyber'; then
      info "SSH 하이브리드 PQC KEX 협상됨: ${kex_alg}"
    else
      finding "SSH KEX가 고전 알고리즘이다(${kex_alg}) — 샤르 취약(HNDL). 서버 KexAlgorithms에 mlkem768x25519-sha256(OpenSSH 9.9+) / sntrup761x25519-sha512@openssh.com 우선 배치 필요."
    fi
  else
    warn "SSH 협상 결과를 얻지 못했다(연결 거부·방화벽·비SSH 포트 가능)."
  fi
  if [ -n "$hostkey_alg" ]; then
    if printf '%s' "$hostkey_alg" | grep -qiE 'mldsa|ml-dsa|sphincs|slh'; then
      info "SSH PQC 호스트키 협상됨: ${hostkey_alg}"
    else
      finding "SSH 호스트키가 고전 알고리즘이다(${hostkey_alg}) — 서명이 샤르 취약(RSA 호스트키는 HNDL 위험). PQC 호스트키(ML-DSA) 전환 준비."
    fi
    if printf '%s' "$hostkey_alg" | grep -qiE '^ssh-rsa$|^ssh-dss$'; then
      finding "SSH 호스트키 알고리즘이 ${hostkey_alg} — SHA-1/DSA, 고전적으로도 폐기 대상."
    fi
  fi
  if have ssh-keyscan && have ssh-keygen; then
    line
    say "6) SSH 호스트키 목록(ssh-keyscan + ssh-keygen -lf, 읽기만 함)"
    keyscan="$($RUN_TO ssh-keyscan -T "$CONNECT_TIMEOUT" -p "$SSH_PORT" "$HOST" 2>/dev/null || true)"
    if [ -n "$keyscan" ]; then
      printf '%s\n' "$keyscan" | ssh-keygen -lf - 2>/dev/null | sed 's/^/    /' || warn "호스트키 지문을 계산하지 못했다."
    else
      warn "ssh-keyscan 결과가 없다(차단되었거나 포트가 다름)."
    fi
  fi
fi

# ---------------------------------------------------------------------------
# 마지막 요약·한계
# ---------------------------------------------------------------------------
line
say "요약: 위 [FINDING] 은 규칙 기반 힌트다. 아래와 함께 사람이 최종 판정한다."
say "  - S1/S2 정적 결과(scan_crypto_cli.py) · S3 DB 메타데이터(s3_db_meta_scan.sql)"
say "  - 하이브리드 PQC 여부는 '이 클라이언트'가 그룹을 지원해야 확인된다(openssl 3.5+ / OpenSSH 9.9+)."
say "  - 이 스크립트는 인증·로그인·데이터 요청을 하지 않았고, 결과 어디에도 비밀값·평문을 담지 않는다."
say "=========================================================================="
exit 0
