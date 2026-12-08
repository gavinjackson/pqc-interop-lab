#!/usr/bin/env bash
# WireGuard server entrypoint. VARIANT=pq (default, rosenpass-wrapped) or
# stock (plain WireGuard, no PQ mechanism). Keys are baked into the image at
# build time (lab throwaway keys, see docker/vpn-keys/README).
set -euo pipefail

VARIANT="${VARIANT:-pq}"
if [[ "$VARIANT" != "pq" && "$VARIANT" != "stock" ]]; then
    echo "entrypoint: VARIANT must be pq or stock, got '$VARIANT'" >&2
    exit 1
fi

if [[ "$VARIANT" == "stock" ]]; then
    ip link add dev wg0 type wireguard
    wg set wg0 private-key /keys/server/sk/wgsk listen-port 10000 \
        peer "$(cat /keys/server/peers/client/wgpk)" allowed-ips 10.10.0.0/24
    ip addr add 10.10.0.1/24 dev wg0
    ip link set wg0 up
    exec sleep infinity
fi

# pq: rosenpass owns wg0 (it creates the device and installs the PQ
# preshared key on each exchange). rp listens on 9999; WireGuard ends up on
# 10000 (rp convention: wg port = rp port + 1). The peer endpoint is the vpn
# client container.
rp exchange /keys/server/sk dev wg0 listen 0.0.0.0:9999 \
    peer /keys/server/peers/client endpoint client-vpn:9999 \
    allowed-ips 10.10.0.0/24 &
RP_PID=$!

for _ in $(seq 1 50); do
    ip link show wg0 >/dev/null 2>&1 && break
    sleep 0.2
done
ip addr add 10.10.0.1/24 dev wg0
ip link set wg0 up

wait "$RP_PID"
