FROM ubuntu:26.04

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
       openssl openssh-client ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY gen-pki.sh /gen-pki.sh
ENTRYPOINT ["/gen-pki.sh"]
