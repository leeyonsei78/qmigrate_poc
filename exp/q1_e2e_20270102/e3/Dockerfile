# Q1-E3 lightweight TLS 1.3 hybrid-AND testbed image.
# Alpine 3.22 ships OpenSSL 3.5.x (package openssl 3.5.10-r0 at build time), which
# provides the TLS 1.3 hybrid group X25519MLKEM768 and ML-DSA-65 certificates.
# The running image digest (alpine base + built image id) is recorded in
# out/repro_manifest_e3_<tag>.json by run_e3_docker.py.
FROM alpine:3.22

RUN apk add --no-cache openssl python3 iproute2

WORKDIR /work
