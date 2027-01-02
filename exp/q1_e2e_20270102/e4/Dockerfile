# Q1-E4 Docker integration image.
# The base image is the already sealed E3 OpenSSL 3.5 image.  PostgreSQL's
# client is added so the dual-read service talks to the real PostgreSQL 16
# container rather than a test double.
FROM q1-e3-tls:local

RUN apk add --no-cache postgresql16-client

WORKDIR /work
