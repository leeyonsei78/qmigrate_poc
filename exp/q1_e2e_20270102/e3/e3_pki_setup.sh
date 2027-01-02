#!/bin/sh
# Q1-E3 PKI setup — hybrid-AND trust path + downgrade-variant endpoints.
#
# Hybrid endpoint trust path (hybrid-AND):
#   leaf key / CertificateVerify = ECDSA P-256 (classical, ecdsa_secp256r1_sha256)
#   leaf certificate signature   = ML-DSA-65 (PQC) issued by an ML-DSA-65 root CA
#   → verification requires BOTH the classical CertificateVerify AND the PQC
#     certificate signature (AND, not OR).
#
# Other endpoints (downgrade/misconfiguration variants):
#   nopqc_leaf      ECDSA leaf signed by a classical ECDSA CA (no PQC signature in chain)
#   proxy_leaf      ECDSA leaf signed by the classical CA (classic-only intermediary)
#   rogue_leaf      self-signed ECDSA leaf (untrusted path)
#   revoked_leaf    ECDSA leaf signed by the ML-DSA CA, revoked in crl.pem
#   crl.pem         CRL signed by the ML-DSA-65 CA
#
# Requires OpenSSL 3.5+ (ML-DSA-65 + X25519MLKEM768). Deterministic naming;
# key material is generated fresh on each run (test-only, never committed).
set -eu

PKI="${1:-/pki}"
mkdir -p "$PKI" "$PKI/cadb/newcerts"
cd "$PKI"

# ---- 1) ML-DSA-65 root CA (PQC anchor) -----------------------------------
openssl genpkey -algorithm ML-DSA-65 -out ca_mldsa.key 2>/dev/null
openssl req -x509 -new -key ca_mldsa.key -out ca_mldsa.pem -days 365 \
  -subj "/CN=E3 ML-DSA-65 Root CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"

# ---- 2) classical ECDSA P-256 CA (for nopqc / classic proxy endpoints) ---
openssl ecparam -name prime256v1 -genkey -noout -out ca_classic.key
openssl req -x509 -new -key ca_classic.key -out ca_classic.pem -days 365 \
  -subj "/CN=E3 Classical ECDSA-P256 CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"

# ---- 3) leaf helper ------------------------------------------------------
# usage: leaf <name> <CN> <SAN> <issuer: mldsa|classic|self>
leaf() {
  name="$1"; cn="$2"; san="$3"; issuer="$4"
  openssl ecparam -name prime256v1 -genkey -noout -out "${name}.key"
  openssl req -new -key "${name}.key" -out "${name}.csr" -subj "/CN=${cn}" -addext "subjectAltName=${san}"
  printf 'subjectAltName=%s\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n' "$san" > "${name}.ext"
  if [ "$issuer" = "mldsa" ]; then
    openssl x509 -req -in "${name}.csr" -CA ca_mldsa.pem -CAkey ca_mldsa.key -CAcreateserial \
      -out "${name}.pem" -days 365 -extfile "${name}.ext" 2>/dev/null
  elif [ "$issuer" = "classic" ]; then
    openssl x509 -req -in "${name}.csr" -CA ca_classic.pem -CAkey ca_classic.key -CAcreateserial \
      -out "${name}.pem" -days 365 -extfile "${name}.ext" 2>/dev/null
  else
    openssl x509 -req -in "${name}.csr" -signkey "${name}.key" \
      -out "${name}.pem" -days 365 -extfile "${name}.ext" 2>/dev/null
  fi
}

HYBRID_SAN="DNS:tls-hybrid,DNS:tls-hybrid-mtu1500,DNS:tls-hybrid-mtu1280,DNS:tls-hybrid-mtu9000,DNS:localhost,IP:127.0.0.1"
leaf hybrid_leaf tls-hybrid "$HYBRID_SAN" mldsa
leaf nopqc_leaf tls-nopqc "DNS:tls-nopqc,DNS:localhost,IP:127.0.0.1" classic
leaf proxy_leaf tls-classic-proxy "DNS:tls-classic-proxy,DNS:localhost,IP:127.0.0.1" classic
leaf rogue_leaf tls-rogue "DNS:tls-rogue,DNS:localhost,IP:127.0.0.1" self
leaf revoked_leaf tls-revoked "DNS:tls-revoked,DNS:localhost,IP:127.0.0.1" mldsa

# ---- 4) revoke revoked_leaf and issue CRL (signed by the ML-DSA-65 CA) ---
: > cadb/index.txt
: > cadb/index.txt.attr
printf '01\n' > cadb/serial
printf '01\n' > cadb/crlnumber
cat > ca.cnf <<'EOF'
[ ca ]
default_ca = CA_default
[ CA_default ]
dir = .
database = $dir/cadb/index.txt
serial = $dir/cadb/serial
crlnumber = $dir/cadb/crlnumber
new_certs_dir = $dir/cadb/newcerts
certificate = $dir/ca_mldsa.pem
private_key = $dir/ca_mldsa.key
default_md = default
default_days = 365
default_crl_days = 30
policy = policy_any
unique_subject = no
[ policy_any ]
commonName = supplied
EOF
openssl ca -config ca.cnf -revoke revoked_leaf.pem 2>/dev/null
openssl ca -config ca.cnf -gencrl -out crl.pem 2>/dev/null

# ---- 5) trust bundles ----------------------------------------------------
cat ca_mldsa.pem ca_classic.pem > ca_both.pem

# ---- 6) manifest (hash of test-only PKI artefacts; sealed with E3 outputs)
for f in ca_mldsa.pem ca_classic.pem hybrid_leaf.pem nopqc_leaf.pem proxy_leaf.pem rogue_leaf.pem revoked_leaf.pem crl.pem ca_both.pem; do
  printf '%s  %s\n' "$(sha256sum "$f" | cut -d' ' -f1)" "$f"
done > pki_manifest.txt
cat pki_manifest.txt
