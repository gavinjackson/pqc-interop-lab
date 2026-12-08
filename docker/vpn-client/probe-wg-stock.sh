#!/usr/bin/env bash
# Phase 3 probe: stock WireGuard (no PQ mechanism). The tunnel itself works;
# the dump shows preshared-key (none), which the parser reports as
# "unsupported" because the policy's PQ psk requirement cannot be expressed.
# Usage: probe-wg-stock.sh <server>
# Prints `wg show wg0 dump` and a tunnel ping. Exit code is meaningless by
# design: the evaluator parses the printed text only.
set -u

SERVER="${1:?usage: probe-wg-stock.sh <server>}"

ip link del wg0 2>/dev/null || true
ip link add dev wg0 type wireguard
wg set wg0 private-key /keys/client/sk/wgsk listen-port 10000 \
    peer "$(cat /keys/client/peers/server/wgpk)" \
    endpoint "${SERVER}:10000" allowed-ips 10.10.0.0/24
ip addr add 10.10.0.2/24 dev wg0
ip link set wg0 up

ping -c 2 -W 2 10.10.0.1 2>&1 || true   # establishes the handshake
wg show wg0 dump 2>&1

ip link del wg0 2>/dev/null || true
exit 0
