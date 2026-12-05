#!/usr/bin/env bash
set -euo pipefail

for _ in $(seq 1 60); do
    [[ -f /pki/server.crt && -f /pki/server.key ]] && break
    sleep 1
done
[[ -f /pki/server.crt ]] || { echo "apache: PKI not ready" >&2; exit 1; }

rm -f /etc/apache2/sites-enabled/000-default.conf /etc/apache2/sites-enabled/default-ssl.conf
mkdir -p /var/www/html
echo "apache reference endpoint" > /var/www/html/index.html

apachectl configtest
echo "apache reference server starting (ports: 10443 default, 10444 hybrid-required, 10445 pure-mlkem1024, 10446 classical-only)"
exec apachectl -D FOREGROUND
