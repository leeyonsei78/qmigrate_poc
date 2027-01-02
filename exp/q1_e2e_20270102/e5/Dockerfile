# Q1-E5 real SoftHSM2 + python-pkcs11 execution image.
FROM q1-e3-tls:local

RUN apk add --no-cache softhsm py3-pip \
    && pip install --break-system-packages --no-cache-dir --disable-pip-version-check python-pkcs11==0.9.2

WORKDIR /work
