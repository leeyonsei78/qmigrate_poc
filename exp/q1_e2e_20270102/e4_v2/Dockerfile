FROM q1-e3-tls:local

RUN apk add --no-cache postgresql16-client softhsm py3-pip \
    && pip install --break-system-packages --no-cache-dir --disable-pip-version-check \
       cryptography==46.0.3 python-pkcs11==0.9.2

WORKDIR /work
ENV PYTHONDONTWRITEBYTECODE=1
