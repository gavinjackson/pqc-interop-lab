# WireGuard server. VARIANT=pq (default) wraps WireGuard in Rosenpass 0.2.3
# (PQ pre-shared keys); VARIANT=stock is plain WireGuard with no PQ mechanism.
# Rosenpass has no Ubuntu package: the pinned v0.2.3 tarball is fetched at
# build time and verified against its published SHA-256.
#
# Build context is the docker/ directory so the baked lab keysets under
# vpn-keys/ can be copied in.
FROM ubuntu:26.04

ARG ROSENPASS_VERSION=0.2.3
ARG ROSENPASS_SHA256=53158a8c339e3be1a9520b91c33a9e83eab05ea49af346cdb7e6eec522f2318b

RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      wireguard-tools \
      iproute2 \
    && rm -rf /var/lib/apt/lists/*

ADD "https://github.com/rosenpass/rosenpass/releases/download/v${ROSENPASS_VERSION}/rosenpass-x86_64-linux-${ROSENPASS_VERSION}.tar" /tmp/rosenpass.tar
RUN echo "${ROSENPASS_SHA256}  /tmp/rosenpass.tar" | sha256sum -c - \
    && tar -xf /tmp/rosenpass.tar -C /usr/local \
    && rm /tmp/rosenpass.tar

COPY vpn-keys/server /keys/server
COPY vpn-server-wireguard/entrypoint.sh /usr/local/bin/entrypoint.sh

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
