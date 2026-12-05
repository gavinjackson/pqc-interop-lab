FROM ubuntu:26.04

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
       apache2 openssl curl ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && a2enmod ssl

COPY ports.conf /etc/apache2/ports.conf
COPY pqc.conf /etc/apache2/sites-enabled/pqc.conf
COPY entrypoint.sh /entrypoint.sh

EXPOSE 10443 10444 10445 10446
ENTRYPOINT ["/entrypoint.sh"]
