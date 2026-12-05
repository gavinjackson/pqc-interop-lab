#!/usr/bin/env bash
# Generates the lab's private test CA, server certificate, SSH host keys and
# the lab user key into the shared /pki volume. Idempotent: regenerates only
# when the marker is absent, so `make up` does not invalidate running services.
set -euo pipefail

if [[ -f /pki/.complete ]]; then
    echo "pki-init: existing PKI found, leaving untouched"
    exit 0
fi

mkdir -p /pki
cd /pki

# Private test CA (RSA-3072, classical signature: authentication is out of
# scope for PQC key-establishment testing and stays classical by design).
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out ca.key 2>/dev/null
openssl req -x509 -new -key ca.key -sha256 -days 3650 \
    -subj "/CN=pqc-interop-lab test CA/O=pqc-interop-lab/C=AU" -out ca.crt

# Server certificate valid for the compose service names.
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out server.key 2>/dev/null
openssl req -new -key server.key -subj "/CN=nginx.lab/O=pqc-interop-lab/C=AU" -out server.csr
cat > server.ext <<'EOF'
subjectAltName=DNS:nginx,DNS:apache,DNS:sshd,DNS:nginx.lab,DNS:apache.lab,DNS:localhost,IP:127.0.0.1
extendedKeyUsage=serverAuth
EOF
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
    -days 825 -sha256 -extfile server.ext -out server.crt 2>/dev/null
rm -f server.csr server.ext ca.srl

# SSH host keys (Ed25519 primary, RSA secondary: classical host authentication).
ssh-keygen -t ed25519 -N "" -f /pki/ssh_host_ed25519_key -q
ssh-keygen -t rsa -b 3072 -N "" -f /pki/ssh_host_rsa_key -q

# Lab user key pair; the public half becomes authorized_keys inside sshd.
ssh-keygen -t ed25519 -N "" -f /pki/lab_ed25519 -q
cp /pki/lab_ed25519.pub /pki/authorized_keys

# Protect private material; the volume is shared read-only with services.
chmod 600 ca.key server.key lab_ed25519 ssh_host_ed25519_key ssh_host_rsa_key
chmod 644 ca.crt server.crt lab_ed25519.pub authorized_keys

touch /pki/.complete
echo "pki-init: generated CA, server certificate, SSH host keys and user key"
