#!/usr/bin/env bash
# Phase 3 probe: IKEv2 via strongSwan swanctl.
# Usage: probe-swanctl.sh <server> <ike-proposal>
# Prints `swanctl --initiate` and `swanctl --list-sas` output. Exit code is
# meaningless by design: the evaluator parses the printed text only.
set -u

SERVER="${1:?usage: probe-swanctl.sh <server> <ike-proposal>}"
PROPOSAL="${2:?usage: probe-swanctl.sh <server> <ike-proposal>}"

pkill -x charon 2>/dev/null || true
sleep 0.5

mkdir -p /etc/swanctl/conf.d /etc/swanctl/x509 /etc/swanctl/x509ca /etc/swanctl/private
sed -e "s/__SERVER__/${SERVER}/g" -e "s/__PROPOSAL__/${PROPOSAL}/g" \
    /etc/swanctl/client.conf.tmpl > /etc/swanctl/conf.d/net.conf
ln -sf /pki/vpn-client.crt /etc/swanctl/x509/cl.crt
ln -sf /pki/vpn-client.key /etc/swanctl/private/cl.key
ln -sf /pki/ca-rsa.crt /etc/swanctl/x509ca/ca.crt

/usr/lib/ipsec/charon >/tmp/charon.log 2>&1 &
CHARON_PID=$!

ready=0
for _ in $(seq 1 50); do
    if swanctl --load-all >/tmp/swanctl-load.log 2>&1; then
        ready=1
        break
    fi
    sleep 0.2
done
if [[ "$ready" != "1" ]]; then
    echo "charon vici socket never became ready"
    cat /tmp/swanctl-load.log
    kill "$CHARON_PID" 2>/dev/null || true
    exit 0
fi

swanctl --terminate --ike net >/dev/null 2>&1 || true
timeout 20 swanctl --initiate --child net 2>&1
swanctl --list-sas 2>&1

kill "$CHARON_PID" 2>/dev/null || true
exit 0
