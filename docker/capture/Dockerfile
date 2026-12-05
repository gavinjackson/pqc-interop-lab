# Packet capture sidecar. tcpdump only; the runner starts one container per
# matrix case with --network container:lab-client-<client> so capture is
# scoped to that client's traffic. cap_add NET_RAW/NET_ADMIN is granted to
# this container only, at `docker run` time - no lab service carries them.
FROM ubuntu:26.04

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
       tcpdump \
    && rm -rf /var/lib/apt/lists/*

ENTRYPOINT ["tcpdump"]
