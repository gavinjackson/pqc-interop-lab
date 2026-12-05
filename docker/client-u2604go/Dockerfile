# Go client family (client u2604go). The lab network is internal (no egress),
# so the toolchain is installed and the probe is compiled in a build stage on
# the default network; only the static binary ships in the final image.
#
# Toolchain pinned to the exact apt candidate recorded in
# evidence/spike/go/toolchain.txt (apt-cache policy inside ubuntu:26.04,
# 2026-12-05): golang-1.26-go 1.26.8-1~ubuntu0.26.04.2
FROM ubuntu:26.04 AS builder

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
       golang-1.26-go=1.26.8-1~ubuntu0.26.04.2 ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY pqc-probe.go /src/pqc-probe.go
RUN CGO_ENABLED=0 /usr/lib/go-1.26/bin/go build -o /out/pqc-probe /src/pqc-probe.go

FROM ubuntu:26.04

COPY --from=builder /out/pqc-probe /usr/local/bin/pqc-probe

WORKDIR /work
