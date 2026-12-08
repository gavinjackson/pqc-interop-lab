# pqc-interop-lab

A reproducible, evidence-first Post-Quantum Cryptography (PQC)
interoperability lab. It stands up versioned reference services (nginx,
Apache, OpenSSH) in Docker with a profile matrix of TLS/SSH policies, drives
real versioned clients at them, and reports PASS / FAIL / UNSUPPORTED /
INCONCLUSIVE strictly from observed negotiation evidence. It never infers a
result it did not observe: missing evidence is INCONCLUSIVE, and a client
that cannot express the test is UNSUPPORTED.

## Goals

- Judge PQC transport-policy conformance from observed negotiation
  evidence only: packet captures, client transcripts and server logs.
  Connection success alone is never treated as negotiation evidence.
- Make every verdict reproducible: versioned policies, pinned client
  images, per-case packet captures, and a manifest recording the git
  commit, matrix/policy hashes and genuine tool versions.
- Treat negative and legacy controls as first-class: a classical client
  against a hybrid-required service must be rejected, and a client with
  no PQ support must be reported as UNSUPPORTED, never as PASS.
- Cover the protocols Ubuntu 26.04 users actually touch: TLS (nginx and
  Apache), SSH, and VPN (IPsec, OpenVPN, WireGuard with Rosenpass).

The lab accompanies a blog series on post-quantum cryptography in Ubuntu
26.04; every number cited there comes from a recorded run of this
repository.

## Quickstart

```
make doctor    # environment checks
make up        # build images, generate the test PKI, start the lab
make test      # unit tests (parsers, policies, evaluator, reporting)
make matrix    # run the interop matrix against the running lab
make report    # validate + render the latest run, check repeatability
make down      # stop containers (keep the PKI volume)
make destroy   # confirmation-gated teardown of containers, network, PKI
```

Every command exits non-zero on failure. `make destroy` prompts for the
exact confirmation phrase `destroy pqc-interop-lab`.

The short path is `make up && make matrix`: a full 51-case run takes
about five minutes and writes a self-contained bundle to
`reports/<run-id>/` (see "Reports" below). Open
`reports/<run-id>/report.html` for the human-readable version.

## What the lab contains

- **Reference servers** (one Docker Compose stack, internal network only):
  - nginx 9443 default / 9444 hybrid-required / 9445 pure-MLKEM1024 /
    9446 classical-only / 9447 TLS1.2-only / 9448-9450 pure ML-DSA-44/65/87 /
    9451 ML-DSA-65 mixed-chain (9448-9451 are TLS 1.3 only)
  - Apache 10443 default / 10444 hybrid-required / 10445 pure-MLKEM1024 /
    10446 classical-only / 10447 ML-DSA-65 pure / 10448 ML-DSA-65
    mixed-chain (TLS 1.3 only)
  - OpenSSH 2222 default / 2223 hybrid-required / 2224 classical-only
  - IPsec: strongSwan 6.0.4, one hybrid (`x25519-ke1_mlkem768`) and one
    classical-only server
  - OpenVPN 2.7.0: one hybrid and one classical-only server (group
    restriction via a full `openssl_conf` chain)
  - WireGuard with Rosenpass 0.2.3 (post-quantum pre-shared key) and a
    stock WireGuard server as the no-PQ control
- **Versioned clients**: `ubuntu:26.04` (OpenSSL 3.5, OpenSSH with
  `mlkem768x25519-sha256`, ML-DSA-44/65/87 signature algorithms) and
  `ubuntu:22.04` (OpenSSL 3.0, OpenSSH 8.9, no ML-KEM, no ML-DSA) as the
  legacy control, plus `ubuntu:26.04` with the Go toolchain
  (`golang-1.26-go` pinned to `1.26.8-1~ubuntu0.26.04.2`, the exact apt
  candidate recorded in `evidence/spike/go/toolchain.txt`) driving a
  static `pqc-probe` binary (`docker/client-u2604go/pqc-probe.go`,
  `CGO_ENABLED=0`, compiled at image build because the lab network has
  no egress). The Go client negotiates X25519MLKEM768 by default in
  Go 1.26.8. Limitation: `crypto/tls` does not expose the
  handshake-level CertificateVerify signature scheme, so Go cases never
  report `authentication`; policies applied to Go success cases must
  therefore not constrain authentication (enforced by
  `tests/test_matrix.py`). Go 1.26.8 defines no pure ML-KEM curve
  (`tls.MLKEM1024` is undefined), so the pure-MLKEM1024 listener is a
  genuine rejection case for the Go client.
- **Test PKI**: generated once into a Docker volume by `pki-init`
  (idempotent; tops up pre-ML-DSA volumes in place). A private RSA-3072
  CA issues the classical server certificate (SANs for all services) and
  one mixed-chain certificate (ML-DSA-65 key, RSA-3072 issuer: mixing
  keys across a chain is in scope, composite certificates are not).
  Per-level self-signed ML-DSA roots (44/65/87) anchor the pure
  single-algorithm chains. The bundle served to clients as `ca.crt`
  contains all four roots. SSH host keys stay Ed25519/RSA.
- **Policies** (`policies/*.json`): versioned, semver `policy_version`,
  `schema_version: "1.0"`.
- **Matrix** (`matrix/matrix.json`): versioned case list; the port map is
  the profile matrix. Cases may opt into TLS 1.3 session-resumption
  testing with `options.resume` (a two-step probe: the first connection
  saves the post-handshake session ticket with `s_client -sess_out`,
  the second replays it with `-sess_in`; judged from the `New,`/
  `Reused,` session lines) and `options.require_resumption` (a fresh
  session when resumption is required is FAIL, missing resumption
  evidence is INCONCLUSIVE). Hybrid retention is verified, not assumed:
  the resumed session must negotiate the policy key exchange, and the
  spike evidence shows the resumed ClientHello carrying
  `pre_shared_key` with `psk_dhe_ke` while still offering the hybrid
  key_share.
- **Conformance runner** (`src/pqc_check/`): executes the 51-case matrix
  with a scoped per-case packet capture (TCP for TLS/SSH cases, UDP for
  VPN cases) and judges each verdict from parsed evidence only.
- **Reports** (`reports/<run-id>/`): `results.json` (report schema
  `1.2`, `service` covers `tls`, `ssh` and `vpn`) validated against
  `schemas/result-summary.schema.json`, plus
  `console.txt`, `junit.xml`, `report.html`, a `manifest.json` (git
  commit, matrix/policy SHA-256, genuine tool versions, per-case pcap
  SHA-256s), and `raw/` - the unmodified client transcripts, server log
  lines and per-case packet captures behind every verdict. Each case
  records its pcap path, SHA-256 and TLS record byte counts (explicit
  nulls when capture is disabled with `--no-capture`) and a `resumed`
  field (true/false/null); byte counts are evidence only and excluded
  from the repeatability digest.

## Statuses

| Status | Meaning |
|---|---|
| PASS | Observed evidence matches the expected outcome and the policy |
| FAIL | Observed evidence contradicts the expected outcome or the policy |
| UNSUPPORTED | The client cannot express the requested test |
| INCONCLUSIVE | Evidence missing, ambiguous, or client/server disagree |

Negative and legacy control cases are first-class: a classical client
against a hybrid-required port must be *rejected*, and an Ubuntu 22.04
client must fall back classically where policy permits.

## Scope

The lab is a local Docker Compose experiment only: an internal Compose
network, no trust shortcuts, no external targets.

## Layout

```
docker/      reference services + versioned clients
matrix/      the interop matrix document
policies/    versioned policy documents
schemas/     JSON Schema for results.json
src/         pqc_check: policy, evaluator, probes, matrix, runner, report, cli
tests/       unit tests + real captured fixtures
evidence/    spike captures and the TDD red/green chain
reports/     run bundles (gitignored except .gitkeep)
docs/        PROJECT_BRIEF.md (authoritative)
```
