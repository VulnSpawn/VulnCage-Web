# Image the tested script runs in (exploit.py or exploit.sh), as an unprivileged user: a shell, curl, a
# gRPC client (grpcurl, checked against the release's published sha256), and python with a fixed set of
# common client libraries (HTTP, JWT, HTML, crypto). The sandbox has no route out, so a script cannot
# install more; anything else it needs is vendored into reference/bundle/ (mounted read-only at /work/bundle).
FROM python:3.12-slim@sha256:a6e34c598f2467ed0e9a8d349809fcd8b5c603269512df273a0bb1784edc11b1
ARG GRPCURL=https://github.com/fullstorydev/grpcurl/releases/download/v1.9.1/grpcurl_1.9.1_linux_x86_64.tar.gz
ARG GRPCURL_SHA256=588c9c429476d9ed66cd3b2ae32283a6da36e0cfbb7e446f5d6a1b68dc770214
RUN apt-get update \
 && apt-get install -y --no-install-recommends curl ca-certificates git unzip jq file nodejs php-cli \
 && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir requests==2.32.3 httpx==0.28.1 websockets==13.1 pyjwt==2.10.1 beautifulsoup4==4.12.3 lxml==5.3.0 pycryptodome==3.21.0 websocket-client==1.8.0 cbor2==5.6.5 cryptography==43.0.3 bcrypt==4.2.1 argon2-cffi==23.1.0 \
 && curl -fsSL -o /tmp/grpcurl.tgz "$GRPCURL" \
 && echo "$GRPCURL_SHA256  /tmp/grpcurl.tgz" | sha256sum -c - \
 && tar -xzf /tmp/grpcurl.tgz -C /usr/local/bin grpcurl \
 && rm /tmp/grpcurl.tgz \
 && useradd -u 10002 -m tester
USER tester
WORKDIR /work
