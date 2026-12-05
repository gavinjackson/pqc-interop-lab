FROM ubuntu:22.04

# Legacy control client: OpenSSL 3.0 (no ML-KEM) and OpenSSH 8.9
# (no mlkem768x25519-sha256). Used to prove fallback and rejection behaviour.
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
       openssl curl openssh-client ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /work
