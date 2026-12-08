# strongSwan IKEv2 gateway (responder). The compose VARIANT environment
# variable picks the proposal set: hybrid (aes256-sha256-x25519-ke1_mlkem768,
# RFC 9370 IKE_INTERMEDIATE with ML-KEM-768) or classical (aes256-sha256-x25519).
FROM ubuntu:26.04

RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      strongswan-charon \
      strongswan-swanctl \
      libstrongswan-standard-plugins \
      libstrongswan-extra-plugins \
      libcharon-extra-plugins \
      openssl \
      iproute2 \
    && rm -rf /var/lib/apt/lists/*
# libstrongswan-openssl.so (from libstrongswan-standard-plugins) is what
# supplies KE1_ML_KEM_768 via OpenSSL 3.5; verified installed in the image.

COPY swanctl-hybrid.conf swanctl-classical.conf /etc/swanctl/
COPY entrypoint.sh /usr/local/bin/entrypoint.sh

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
