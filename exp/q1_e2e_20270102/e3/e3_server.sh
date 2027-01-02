#!/bin/sh
# Q1-E3 TLS 1.3 server entrypoint (OpenSSL 3.5 s_server, one container per role).
# usage: e3_server.sh <hybrid|nopqc|classic-proxy|rogue|revoked> [PKI_DIR=/pki]
set -eu

ROLE="${1:?role required}"
PKI="${2:-/pki}"
PORT="${E3_PORT:-8443}"
CIPHERS="${E3_CIPHERSUITES:-TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256}"

# Server policy for the hybrid-AND reference endpoint: TLS 1.3 only and the ONLY
# allowed key-exchange group is the hybrid group X25519MLKEM768. Classical-only
# or non-hybrid PQC offers therefore fail the handshake on the server side.
HYBRID_GROUPS="X25519MLKEM768"

case "$ROLE" in
  hybrid)
    exec openssl s_server -accept "$PORT" \
      -cert "$PKI/hybrid_leaf.pem" -key "$PKI/hybrid_leaf.key" \
      -cert_chain "$PKI/ca_mldsa.pem" \
      -tls1_3 -groups "$HYBRID_GROUPS" -ciphersuites "$CIPHERS" -www
    ;;
  nopqc)
    # hybrid group negotiated, but the certificate chain is classical-only (no PQC signature)
    exec openssl s_server -accept "$PORT" \
      -cert "$PKI/nopqc_leaf.pem" -key "$PKI/nopqc_leaf.key" \
      -cert_chain "$PKI/ca_classic.pem" \
      -tls1_3 -groups "$HYBRID_GROUPS" -ciphersuites "$CIPHERS" -www
    ;;
  classic-proxy)
    # misconfigured intermediary / firewall that terminates TLS classically (X25519 only)
    exec openssl s_server -accept "$PORT" \
      -cert "$PKI/proxy_leaf.pem" -key "$PKI/proxy_leaf.key" \
      -cert_chain "$PKI/ca_classic.pem" \
      -tls1_3 -groups X25519 -ciphersuites "$CIPHERS" -www
    ;;
  rogue)
    # untrusted certificate path (self-signed certificate, no CA chain)
    exec openssl s_server -accept "$PORT" \
      -cert "$PKI/rogue_leaf.pem" -key "$PKI/rogue_leaf.key" \
      -tls1_3 -groups "$HYBRID_GROUPS" -ciphersuites "$CIPHERS" -www
    ;;
  revoked)
    # hybrid trust path, but the leaf certificate is revoked in crl.pem
    exec openssl s_server -accept "$PORT" \
      -cert "$PKI/revoked_leaf.pem" -key "$PKI/revoked_leaf.key" \
      -cert_chain "$PKI/ca_mldsa.pem" \
      -tls1_3 -groups "$HYBRID_GROUPS" -ciphersuites "$CIPHERS" -www
    ;;
  *)
    echo "unknown role: $ROLE" >&2
    exit 2
    ;;
esac
