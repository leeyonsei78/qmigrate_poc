FROM q1-e3-tls:local

RUN apk add --no-cache postgresql16-client

WORKDIR /work
