#!/usr/bin/env bash
# Generates the lab's private test PKI into the shared /pki volume:
#   - one classical RSA-3072 root and an RSA server certificate
#   - one self-signed ML-DSA root per level (44/65/87) with a matching
#     single-algorithm server chain (no composites anywhere)
#   - one mixed-chain server certificate (ML-DSA-65 key, RSA-3072 issuer)
#   - SSH host keys and the lab user key
# Idempotent in two generations: a volume created before ML-DSA support is
# topped up in place, so `make up` never invalidates running services.
set -euo pipefail

mkdir -p /pki
cd /pki

if [[ ! -f /pki/.complete ]]; then
    # ---- Classical generation -------------------------------------------
    # Private RSA test CA. Also signs the mixed-chain ML-DSA-65 server
    # certificate below (ML-DSA key, RSA issuer: mixing keys across a chain
    # is in scope; composite certificates are not).
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out ca.key 2>/dev/null
    openssl req -x509 -new -key ca.key -sha256 -days 3650 \
        -subj "/CN=pqc-interop-lab test CA/O=pqc-interop-lab/C=AU" -out ca-rsa.crt

    # RSA server certificate valid for the compose service names.
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out server.key 2>/dev/null
    openssl req -new -key server.key -subj "/CN=nginx.lab/O=pqc-interop-lab/C=AU" -out server.csr
    cat > server.ext <<'EOF'
subjectAltName=DNS:nginx,DNS:apache,DNS:sshd,DNS:nginx.lab,DNS:apache.lab,DNS:localhost,IP:127.0.0.1
extendedKeyUsage=serverAuth
EOF
    openssl x509 -req -in server.csr -CA ca-rsa.crt -CAkey ca.key -CAcreateserial \
        -days 825 -sha256 -extfile server.ext -out server.crt 2>/dev/null
    rm -f server.csr server.ext ca-rsa.srl

    # SSH host keys (Ed25519 primary, RSA secondary: classical host authentication).
    ssh-keygen -t ed25519 -N "" -f /pki/ssh_host_ed25519_key -q
    ssh-keygen -t rsa -b 3072 -N "" -f /pki/ssh_host_rsa_key -q

    # Lab user key pair; the public half becomes authorized_keys inside sshd.
    ssh-keygen -t ed25519 -N "" -f /pki/lab_ed25519 -q
    cp /pki/lab_ed25519.pub /pki/authorized_keys

    touch /pki/.complete
    echo "pki-init: generated classical CA, server certificate, SSH host keys and user key"
fi

if [[ ! -f /pki/.mldsa-complete ]]; then
    # ---- ML-DSA generation (authentication axis) -------------------------
    # Pre-ML-DSA volumes hold the RSA root as ca.crt; preserve it under its
    # canonical name before ca.crt becomes the multi-root trust bundle.
    if [[ ! -f /pki/ca-rsa.crt ]]; then
        cp /pki/ca.crt /pki/ca-rsa.crt
    fi

    # One self-signed ML-DSA root per level. ML-DSA signs with its own
    # internal hash, so no -sha256 digest is passed for ML-DSA issuers.
    for level in 44 65 87; do
        openssl genpkey -algorithm "ML-DSA-$level" -out "ca-mldsa$level.key"
        openssl req -x509 -new -key "ca-mldsa$level.key" -days 3650 \
            -subj "/CN=pqc-interop-lab ML-DSA-$level test CA/O=pqc-interop-lab/C=AU" \
            -out "ca-mldsa$level.crt"
    done

    cat > server-mldsa.ext <<'EOF'
subjectAltName=DNS:nginx,DNS:apache,DNS:nginx.lab,DNS:apache.lab,DNS:localhost,IP:127.0.0.1
extendedKeyUsage=serverAuth
EOF

    # Pure chains: ML-DSA leaf signed by the same-level ML-DSA root.
    for level in 44 65 87; do
        openssl genpkey -algorithm "ML-DSA-$level" -out "server-mldsa$level.key"
        openssl req -new -key "server-mldsa$level.key" \
            -subj "/CN=nginx.lab/O=pqc-interop-lab/C=AU" -out "server-mldsa$level.csr"
        openssl x509 -req -in "server-mldsa$level.csr" \
            -CA "ca-mldsa$level.crt" -CAkey "ca-mldsa$level.key" -CAcreateserial \
            -days 825 -extfile server-mldsa.ext -out "server-mldsa$level.crt" 2>/dev/null
    done

    # Mixed chain: ML-DSA-65 server key, signed by the classical RSA root.
    openssl genpkey -algorithm ML-DSA-65 -out server-mixed65.key
    openssl req -new -key server-mixed65.key \
        -subj "/CN=nginx.lab/O=pqc-interop-lab/C=AU" -out server-mixed65.csr
    openssl x509 -req -in server-mixed65.csr -CA ca-rsa.crt -CAkey ca.key -CAcreateserial \
        -days 825 -sha256 -extfile server-mldsa.ext -out server-mixed65.crt 2>/dev/null

    rm -f server-mldsa44.csr server-mldsa65.csr server-mldsa87.csr \
        server-mixed65.csr server-mldsa.ext ca-mldsa44.srl ca-mldsa65.srl \
        ca-mldsa87.srl ca-rsa.srl

    # Trust bundle: every probe verifies against the single /pki/ca.crt, so
    # it carries all four lab roots (RSA + ML-DSA-44/65/87).
    cat ca-rsa.crt ca-mldsa44.crt ca-mldsa65.crt ca-mldsa87.crt > ca.crt

    chmod 600 ca-mldsa44.key ca-mldsa65.key ca-mldsa87.key \
        server-mldsa44.key server-mldsa65.key server-mldsa87.key \
        server-mixed65.key
    touch /pki/.mldsa-complete
    echo "pki-init: generated ML-DSA-44/65/87 roots, pure chains and mixed-chain certificate"
fi

if [[ ! -f /pki/.vpn-complete ]]; then
    # ---- VPN generation (Phase 3: strongSwan IPsec + OpenVPN) ------------
    # VPN server certificate. gw.lab is the IKE identity used by the
    # strongSwan gateways; the compose service names are SANs so the same
    # certificate serves OpenVPN.
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out vpn-server.key 2>/dev/null
    openssl req -new -key vpn-server.key -subj "/CN=gw.lab/O=pqc-interop-lab/C=AU" -out vpn-server.csr
    cat > vpn-server.ext <<'EOF'
subjectAltName=DNS:gw.lab,DNS:ipsec,DNS:ipsec-legacy,DNS:openvpn,DNS:openvpn-classical
extendedKeyUsage=serverAuth
keyUsage=digitalSignature,keyEncipherment
EOF
    openssl x509 -req -in vpn-server.csr -CA ca-rsa.crt -CAkey ca.key -CAcreateserial \
        -days 825 -sha256 -extfile vpn-server.ext -out vpn-server.crt 2>/dev/null

    # VPN client certificate (strongSwan initiator and OpenVPN client).
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out vpn-client.key 2>/dev/null
    openssl req -new -key vpn-client.key -subj "/CN=cl.lab/O=pqc-interop-lab/C=AU" -out vpn-client.csr
    cat > vpn-client.ext <<'EOF'
subjectAltName=DNS:cl.lab,DNS:client-vpn
extendedKeyUsage=serverAuth,clientAuth
keyUsage=digitalSignature,keyEncipherment
EOF
    openssl x509 -req -in vpn-client.csr -CA ca-rsa.crt -CAkey ca.key -CAcreateserial \
        -days 825 -sha256 -extfile vpn-client.ext -out vpn-client.crt 2>/dev/null

    rm -f vpn-server.csr vpn-server.ext vpn-client.csr vpn-client.ext ca-rsa.srl
    chmod 600 vpn-server.key vpn-client.key
    touch /pki/.vpn-complete
    echo "pki-init: generated VPN server and client certificates"
fi

# Protect private material; the volume is shared read-only with services.
chmod 600 ca.key server.key lab_ed25519 ssh_host_ed25519_key ssh_host_rsa_key
chmod 644 ca.crt server.crt lab_ed25519.pub authorized_keys
