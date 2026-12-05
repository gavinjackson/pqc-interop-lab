FROM ubuntu:26.04

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
       openssh-server openssh-client \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /run/sshd

COPY sshd_common.conf sshd_default.conf sshd_hybrid.conf sshd_classical.conf /etc/ssh/
COPY entrypoint.sh /entrypoint.sh

EXPOSE 2222 2223 2224
ENTRYPOINT ["/entrypoint.sh"]
