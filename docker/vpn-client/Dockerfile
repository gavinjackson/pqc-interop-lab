# Phase 3 VPN client: strongSwan (swanctl), OpenVPN, WireGuard + Rosenpass.
# The matrix runner docker-execs the probe-* scripts in this container; their
# stdout is the evidence the parsers in src/pqc_check/probes.py consume.
# Build context is the docker/ directory so the baked lab keysets under
# vpn-keys/ can be copied in.
FROM ubuntu:26.04

ARG ROSENPASS_VERSION=0.2.3
ARG ROSENPASS_SHA256=53158a8c339e3be1a9520b91c33a9e83eab05ea49af346cdb7e6eec522f2318b

RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      strongswan-charon \
      strongswan-swanctl \
      libstrongswan-standard-plugins \
      libstrongswan-extra-plugins \
      libcharon-extra-plugins \
      openvpn \
      wireguard-tools \
      openssl \
      iproute2 \
      iputils-ping \
      iptables \
    && rm -rf /var/lib/apt/lists/*

ADD "https://github.com/rosenpass/rosenpass/releases/download/v${ROSENPASS_VERSION}/rosenpass-x86_64-linux-${ROSENPASS_VERSION}.tar" /tmp/rosenpass.tar
RUN echo "${ROSENPASS_SHA256}  /tmp/rosenpass.tar" | sha256sum -c - \
    && tar -xf /tmp/rosenpass.tar -C /usr/local \
    && rm /tmp/rosenpass.tar

COPY vpn-keys/client /keys/client
COPY vpn-client/swanctl-client.conf.tmpl /etc/swanctl/client.conf.tmpl
COPY vpn-client/openvpn-client.conf.tmpl /etc/openvpn/client.conf.tmpl
COPY vpn-server-openvpn/ossl-classical.cnf /etc/openvpn/ossl-classical.cnf
COPY vpn-client/probe-swanctl.sh vpn-client/probe-openvpn.sh \
     vpn-client/probe-rosenpass.sh vpn-client/probe-wg-stock.sh \
     /usr/local/bin/

CMD ["sleep", "infinity"]
