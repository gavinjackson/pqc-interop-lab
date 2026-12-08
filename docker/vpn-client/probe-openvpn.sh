#!/usr/bin/env bash
# Phase 3 probe: OpenVPN client against a lab server.
# Usage: probe-openvpn.sh <server> [groups]
# When groups is given (e.g. X25519) it is written as the OpenSSL
# system-default Groups list via OPENSSL_CONF (OpenVPN 2.7.0 has no group
# option of its own).
# Prints the tunnel ping result and the OpenVPN log. Exit code is meaningless
# by design: the evaluator parses the printed text only.
set -u

SERVER="${1:?usage: probe-openvpn.sh <server> [groups]}"
TLS_GROUPS="${2:-}"

pkill -x openvpn 2>/dev/null || true
sleep 0.5

sed "s/__SERVER__/${SERVER}/g" /etc/openvpn/client.conf.tmpl > /tmp/client.conf
if [[ -n "$TLS_GROUPS" ]]; then
    printf 'openssl_conf = openssl_init\n\n[openssl_init]\nssl_conf = ssl_sect\n\n[ssl_sect]\nsystem_default = system_default_sect\n\n[system_default_sect]\nGroups = %s\n' "$TLS_GROUPS" > /tmp/ossl-groups.cnf
    export OPENSSL_CONF=/tmp/ossl-groups.cnf
fi

: > /tmp/openvpn.log
timeout 30 openvpn --config /tmp/client.conf > /tmp/openvpn.log 2>&1 &
OVPN_PID=$!

for _ in $(seq 1 60); do
    if grep -qE "Initialization Sequence Completed|TLS Error: TLS handshake failed" /tmp/openvpn.log; then
        break
    fi
    sleep 0.5
done

ping -c 2 -W 2 10.9.0.1 2>&1 || true
cat /tmp/openvpn.log

kill "$OVPN_PID" 2>/dev/null || true
wait "$OVPN_PID" 2>/dev/null || true
exit 0
