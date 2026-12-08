#!/usr/bin/env bash
# OpenVPN server entrypoint. VARIANT=hybrid (Groups=X25519MLKEM768) or
# classical (Groups=X25519), applied through OPENSSL_CONF because OpenVPN
# 2.7.0 has no group/KEM option of its own.
set -euo pipefail

VARIANT="${VARIANT:-hybrid}"
if [[ "$VARIANT" != "hybrid" && "$VARIANT" != "classical" ]]; then
    echo "entrypoint: VARIANT must be hybrid or classical, got '$VARIANT'" >&2
    exit 1
fi

export OPENSSL_CONF="/etc/openvpn/ossl-${VARIANT}.cnf"
exec openvpn --config /etc/openvpn/server.conf
