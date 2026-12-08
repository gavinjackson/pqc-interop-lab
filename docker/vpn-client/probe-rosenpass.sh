#!/usr/bin/env bash
# Phase 3 probe: WireGuard with Rosenpass PQ pre-shared keys.
# Usage: probe-rosenpass.sh <server> [scenario]
# Scenarios: default (genuine exchange), psk_not_installed (corrupt peer
# pqpk, so no PSK is ever installed), no_handshake (outbound udp/10000 is
# DROPped while rosenpass keeps exchanging, so the PSK is installed but the
# WireGuard handshake never completes).
# Prints `wg show wg0 dump`, a tunnel ping, and `wg show wg0`. Exit code is
# meaningless by design: the evaluator parses the printed text only.
set -u

SERVER="${1:?usage: probe-rosenpass.sh <server> [scenario]}"
SCENARIO="${2:-default}"
PEER_DIR=/keys/client/peers/server

kill_rosenpass() {
    kill "${RP_PID:-}" 2>/dev/null || true
    pkill -x rosenpass 2>/dev/null || true
    pkill -f 'rp exchange' 2>/dev/null || true
}
cleanup() {
    iptables -D OUTPUT -p udp --dport 10000 -j DROP 2>/dev/null || true
    kill_rosenpass
    ip link del wg0 2>/dev/null || true
}
trap cleanup EXIT
kill_rosenpass                     # clear leftovers from a previous probe
ip link del wg0 2>/dev/null || true
sleep 0.5

if [[ "$SCENARIO" == "psk_not_installed" ]]; then
    mkdir -p /tmp/badpeer
    cp "$PEER_DIR"/wgpk /tmp/badpeer/
    sed '1s/^./X/' "$PEER_DIR"/pqpk > /tmp/badpeer/pqpk
    PEER_DIR=/tmp/badpeer
fi

rp exchange /keys/client/sk dev wg0 listen 0.0.0.0:9999 \
    peer "$PEER_DIR" endpoint "${SERVER}:9999" allowed-ips 10.10.0.0/24 \
    2>/tmp/rp.log &
RP_PID=$!

for _ in $(seq 1 50); do
    ip link show wg0 >/dev/null 2>&1 && break
    sleep 0.2
done
ip addr show wg0 2>/dev/null | grep -q 'inet ' || ip addr add 10.10.0.2/24 dev wg0 2>/dev/null || true
ip link set wg0 up 2>/dev/null || true

if [[ "$SCENARIO" == "no_handshake" ]]; then
    # Block WireGuard data traffic (udp/10000) while rosenpass (udp/9999) keeps
    # running: the PQ PSK gets installed but no WG handshake can complete.
    iptables -A OUTPUT -p udp --dport 10000 -j DROP
fi

# Wait for the peer entry carrying a non-(none) PSK. In the negative scenarios
# this spins the full 15s and the dump below shows the failed state.
for _ in $(seq 1 75); do
    psk="$(wg show wg0 dump 2>/dev/null | tail -n +2 | cut -f2)"
    [[ -n "$psk" && "$psk" != "(none)" ]] && break
    sleep 0.2
done

wg show wg0 dump 2>&1
ping -c 2 -W 2 10.10.0.1 2>&1 || true
wg show wg0 2>&1
cat /tmp/rp.log >&2 2>/dev/null || true

exit 0
