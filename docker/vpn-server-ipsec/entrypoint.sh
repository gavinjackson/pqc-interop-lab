#!/usr/bin/env bash
# strongSwan gateway entrypoint. VARIANT=hybrid (default) or classical.
set -euo pipefail

VARIANT="${VARIANT:-hybrid}"
if [[ "$VARIANT" != "hybrid" && "$VARIANT" != "classical" ]]; then
    echo "entrypoint: VARIANT must be hybrid or classical, got '$VARIANT'" >&2
    exit 1
fi

mkdir -p /etc/swanctl/conf.d /etc/swanctl/x509 /etc/swanctl/x509ca /etc/swanctl/private
ln -sf /pki/vpn-server.crt /etc/swanctl/x509/gw.crt
ln -sf /pki/vpn-server.key /etc/swanctl/private/gw.key
ln -sf /pki/ca-rsa.crt /etc/swanctl/x509ca/ca.crt
cp "/etc/swanctl/swanctl-${VARIANT}.conf" /etc/swanctl/conf.d/net.conf

/usr/lib/ipsec/charon &
CHARON_PID=$!

# charon takes a moment before the vici socket accepts connections.
loaded=0
for _ in $(seq 1 50); do
    if swanctl --load-all >/dev/null 2>&1; then
        loaded=1
        break
    fi
    sleep 0.2
done
if [[ "$loaded" != "1" ]]; then
    echo "entrypoint: charon vici socket never became ready" >&2
    exit 1
fi
swanctl --load-all

wait "$CHARON_PID"
