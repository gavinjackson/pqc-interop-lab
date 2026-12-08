# OpenVPN 2.7 server (p2p, TLS 1.3 minimum). OpenVPN 2.7.0 has no
# --tls-groups option; the VARIANT env selects an OPENSSL_CONF that pins
# Groups = X25519MLKEM768 (hybrid) or X25519 (classical).
FROM ubuntu:26.04

RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      openvpn \
      openssl \
    && rm -rf /var/lib/apt/lists/*

COPY server.conf ossl-hybrid.cnf ossl-classical.cnf /etc/openvpn/
COPY entrypoint.sh /usr/local/bin/entrypoint.sh

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
