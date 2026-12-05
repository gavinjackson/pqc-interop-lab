#!/usr/bin/env bash
set -euo pipefail

for _ in $(seq 1 60); do
    [[ -f /pki/ssh_host_ed25519_key && -f /pki/authorized_keys ]] && break
    sleep 1
done
[[ -f /pki/ssh_host_ed25519_key ]] || { echo "sshd: PKI not ready" >&2; exit 1; }

# Lab user with the generated keypair; no password, key-only auth.
useradd -m -s /bin/bash lab 2>/dev/null || true

for profile in default hybrid classical; do
    /usr/sbin/sshd -t -f "/etc/ssh/sshd_${profile}.conf"
done

# KexAlgorithms is not permitted inside Match blocks, so each profile runs as
# its own sshd instance. The first two daemonise and log to container stderr;
# the third stays in the foreground via exec.
/usr/sbin/sshd -f /etc/ssh/sshd_default.conf -E /proc/1/fd/2
/usr/sbin/sshd -f /etc/ssh/sshd_classical.conf -E /proc/1/fd/2
echo "sshd reference server starting (ports: 2222 default, 2223 hybrid-required, 2224 classical-only)"
exec /usr/sbin/sshd -D -e -f /etc/ssh/sshd_hybrid.conf
