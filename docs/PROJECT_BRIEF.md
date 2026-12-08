# PQC Interoperability Lab — durable project brief

> **Resume instruction for Poe or Bob:** read this entire file before resuming. It is the source of truth for scope, safety, deliverables, and verification. Update the **Current state** section in the repository copy as verified milestones land. Do not infer success from a plan, a tool call, or another agent's self-report; preserve raw evidence and independently read back external state.

## Current state

- Approved project name: **`pqc-interop-lab`**.
- Required GitHub visibility: **private**. Do not make it public without Gavin's explicit approval. **Superseded 2026-12-08**: Gavin approved making the repository public (go-ahead relayed via Poe t11) so part 2 of the blog series can link to it.
- Bob (`t9`) is the builder. Poe (`t11`) is the editor and independent verifier.
- GitHub repository `gavinjackson/pqc-interop-lab` exists and is **private** (verified by Poe via API read-back).
- Deployment scope is a **local Docker Compose lab** only. Gavin ruled on 2026-12-05 that the lab stays a Docker-only experiment; the earlier hypervisor deployment surface (docs, teardown validator) has been removed from the repository.
- Phase 1 delivered and independently verified at commit `054400a`: 60/60 unit tests, 21/21 matrix PASS, repeatability digest REPRODUCIBLE.
- Bob's configured `gavinjackson` API token was found invalid (HTTP 401) on 2026-12-05; GitHub SSH authentication works for clone/push and every commit through Phase 2 has been pushed over SSH. Poe verified repository existence and privacy via API read-back. Do not expose tokens or device-flow access tokens.
- Phase 2 delivered and independently verified at commit `9d02ddc` (Poe, fresh clone, 2026-12-05): items 1-5 plus the resumption stretch. 135/135 unit tests; 41/41 matrix PASS with zero INCONCLUSIVE and per-case pcap SHA-256s verified; two independent full runs produced identical semantic digests (`5146a1330760cb2d96fc`).
- Existing unpublished article: `/home/gavinj/gavinj.net/posts/2026-12-04-post-quantum-cryptography-ubuntu-2604.md`.
- Existing article baseline commit: `48063d19926b4f731d440639f75503d195b7c38e`.
- The article remains `published: false`. Bob must not edit it. Poe updates it only after the harness and literal article commands are independently verified.
- Phase 3 delivered and independently verified at commit `9051486` (Poe, fresh clone, 2026-12-08): a `vpn` service family with six servers (strongSwan 6.0.4 IPsec hybrid/classical, OpenVPN 2.7.0 hybrid/classical, WireGuard + Rosenpass 0.2.3, stock WireGuard) and one `client-vpn` container; runner dispatch via baked probe scripts; UDP per-case capture; report schema stays `1.2` with the `service` enum widened to `["tls","ssh","vpn"]`. 178/178 unit tests; live run `run-20261208T080548Z`: 51 cases, 50 PASS, 1 UNSUPPORTED (`vpn-wireguard-stock-unsupported`, by design), 0 FAIL, 0 INCONCLUSIVE; Poe's independent run `run-20261208T081853Z` reproduced the numbers exactly.
- 2026-12-08: repository made **public** with Gavin's approval; part 2 of the blog series links to it.

## User outcome

Gavin wants a reproducible local Docker Compose interoperability lab whose **client-side conformance runner is the primary deliverable**. The lab supplies known-good reference servers; the same runner should also support explicitly selected staging or other authorised targets.

At completion, a reader must have clear commands to:

1. check prerequisites;
2. create/start the isolated environment;
3. run unit and integration tests;
4. execute the client/server matrix;
5. open or inspect a report containing genuine results;
6. stop and, when desired, destroy the lab.

The article must show the actual tested commands and associated output. Every displayed example must be reproducible against a recorded repository commit and environment. No plausible-looking hand-written output.

## Scope and terminology

- Test **transport-policy conformance**, not whole-product or regulatory “PQC compliance”.
- Observe negotiated algorithms; connection success alone is not negotiation evidence.
- Keep key establishment separate from certificate signatures, SSH host/user authentication, software signing, and firmware signing.
- Treat hybrid PQ/classical key exchange as transitional. Do not claim that it makes the whole system quantum-safe.
- Do not claim that a cryptographically relevant quantum computer currently exists.
- NSA immediate-action requirements apply to US National Security Systems; do not turn them into universal Linux-server mandates.
- Ubuntu 26.04 reference algorithms already verified in the earlier isolated article work:
  - SSH KEX: `mlkem768x25519-sha256`.
  - TLS hybrid group: `X25519MLKEM768`.
  - Explicit TLS pure-PQ group: `MLKEM1024`.
  - Ed25519 SSH host keys and RSA test certificates remain classical authentication.
- Playwright Chromium, Firefox, and WebKit are automation builds, not proof of branded Chrome, stock Firefox, Safari, or iOS behaviour. Playwright does not support branded Firefox.

## Safety and authorisation boundaries

- Run the lab only as the local Docker Compose stack on the operator workstation. Do not expose intentionally old/vulnerable clients or test services to untrusted networks; the Compose network is internal and publishes nothing to the host.
- Do not change host configuration, firewall rules, DNS, or networks beyond the lab's own Compose project without explicit approval.
- Do not scan or test third-party endpoints. External-target mode must require an explicit target supplied by the operator and document that the operator is responsible for authorisation.
- Do not commit credentials, tokens, private keys, host secrets, or sensitive network details. Use environment files/templates and secret stores appropriately.
- Keep destructive operations separate from routine `up`/`test`; destruction must target only the lab's own Compose project and requires the exact confirmation phrase, typed interactively.
- Preserve unrelated work in every Git repository. Commit only project/article files within scope.

## Required architecture

```text
Operator workstation
  └── pqc-check / lab CLI
      └── Docker Compose (internal lab network only)
          ├── nginx + OpenSSL reference endpoints
          ├── Apache httpd + mod_ssl reference endpoints
          ├── OpenSSH reference endpoints
          ├── private test CA + internal names
          ├── versioned client containers
          └── conformance runner + raw/machine/human-readable reports
```

The runner and policies must not be hard-coded to the lab. A target supplied for staging or another authorised system should use the same client adapters, policy evaluation, result schema, and reports.

## Server profiles

Implement explicit, independently addressable profiles where supported and verified:

| Service | Profiles |
|---|---|
| nginx | distribution default, hybrid-preferred, hybrid-required, pure `MLKEM1024`, classical-only control |
| Apache | equivalent TLS profiles through `mod_ssl`/OpenSSL where telemetry and configuration are proven |
| OpenSSH | distribution default, hybrid-required, classical-only control; pure-PQ only if a real supported configuration is demonstrated |

A classical-only control is mandatory for enforcement tests: success against a default server proves support, not removal of fallback.

nginx documentation establishes `$ssl_curve` as the negotiated handshake group with OpenSSL 3.0+. `$ssl_curves` is the client-supported list and is not interchangeable. Apache configuration through `SSLOpenSSLConfCmd` is documented, but negotiated-group telemetry remains a feasibility item until tested.

## Client matrix

Start with a data-driven, extensible matrix:

- current Ubuntu 26.04 OpenSSL, curl, and OpenSSH;
- Playwright Chromium;
- branded Chrome stable if a supportable installation/telemetry path is available;
- Playwright Firefox and WebKit, labelled accurately;
- older Ubuntu 22.04/24.04 and Debian oldstable clients as practical;
- Dropbear and/or BusyBox clients for lightweight/embedded-relevant coverage.

Do not silently substitute one browser/client for another. Record exact versions and image digests. Pin dependencies where practical and record any unavoidable floating channel such as Chrome stable.

Stock Firefox via Selenium/geckodriver, real Safari/iOS, QEMU firmware, physical embedded devices, ML-DSA deployment, and network-impairment tests are later phases unless Bob implements them without weakening the MVP.

## Policy model

Version policies independently of the runner. Initial concepts:

- `hybrid-preferred`: hybrid expected when both sides support it; classical fallback reported distinctly.
- `hybrid-required`: normal hybrid connection succeeds and forced-classical control is rejected.
- `pure-pq-required`: pure ML-KEM succeeds and hybrid/classical controls behave as the policy specifies.
- `legacy-permitted`: classical fallback is intentionally allowed but never reported as PQ.
- Authentication requirements are independent fields for certificate-signature and SSH host-key algorithms.

Each result must include at least:

- schema and policy versions;
- unique test/correlation ID;
- target and service/profile;
- client name, exact version, and image digest where applicable;
- expected and observed connection outcome;
- protocol version, cipher, negotiated key exchange, and authentication algorithm where observable;
- evidence source(s), raw log paths, timestamps, and final status;
- failure reason or explicit unknown fields rather than inferred values.

Statuses:

- `PASS`: observed behaviour matches policy.
- `FAIL`: observed behaviour contradicts policy.
- `UNSUPPORTED`: client cannot express/perform the requested test.
- `INCONCLUSIVE`: evidence is insufficient to establish the negotiated result.

Expected rejection is a passing negative test, not a harness error. Unexpected rejection is a failure. An incapable client is not a passing client.

## Browser evidence and determinism

- Browser JavaScript alone is not assumed to expose TLS key exchange.
- Use server-side negotiation telemetry and/or Chromium DevTools Protocol evidence. Verify fields against real sessions before relying on them.
- Use fresh browser contexts/sessions and unique request IDs. Correlate each attempt with server logs.
- If Apache or a browser cannot supply reliable group evidence, report `INCONCLUSIVE` for that field or use a separately labelled probe; never infer from page load success.
- Browser sandboxing is a future spike. If it proves unreliable in a plain container, isolate the browser runner in a dedicated container profile rather than weakening lab isolation.

## Reports and UX

Provide a simple, consistent command surface (Bob may choose implementation language, but README and article must use the real commands). Preferred shape:

```sh
make doctor       # prerequisites and configuration; no mutation
make up           # idempotent create/start/bootstrap
make test         # unit tests plus verifiable integration checks
make matrix       # client/server conformance matrix
make report       # validate and summarise the latest artifacts
make down         # stop without deleting evidence/resources
make destroy      # explicit lab-only cleanup
```

A single documented end-to-end command may wrap `up`, `test`, `matrix`, and `report`, but individual stages must remain available.

Each run should produce a versioned directory such as `reports/<run-id>/` containing:

- `summary.json` using a documented schema;
- JUnit XML for CI;
- a human-readable HTML and/or Markdown report;
- raw client stdout/stderr and relevant server logs;
- an environment manifest with Git commit, config hashes, versions, image digests, and target/profile identifiers.

Reports must be validated by automated tests. Do not count a skipped, unsupported, or inconclusive result as a pass. The final console summary must agree with the actual machine-readable counts.

## Testing requirements

Use test-driven development for runner/parser/policy/report logic: preserve a failing test before each fix and run the relevant suite after every change.

Required verifiable cases include:

1. Policy parsing and version validation.
2. Correct classification of pass, fail, unsupported, inconclusive, and expected rejection.
3. No algorithm inference from connection success alone.
4. Positive hybrid SSH negotiation with actual KEX and host-key evidence.
5. Forced-classical SSH rejection against hybrid-required SSH.
6. Positive hybrid TLS negotiation against nginx.
7. Pure `MLKEM1024` TLS positive test and classical/TLS 1.2 negative controls where configured.
8. Equivalent Apache cases where supported; otherwise explicit, documented limitations.
9. At least one real automated browser run with independent negotiated-group evidence.
10. At least one older/legacy client fallback or rejection result.
11. Report schema validation, count reconciliation, and artifact completeness.
12. Repeatability: two unchanged runs produce equivalent semantic results even if timestamps/run IDs differ.
13. External-target parser/runner test using only a local fixture or explicitly authorised target.
14. Teardown tests proving the destroy command refuses without the exact confirmation phrase.

Unit tests run without Docker or any lab services. Integration tests must clearly state their prerequisites and must not be replaced by mocks in the final evidence.

## Documentation requirements

The private repository should include, at minimum:

- `README.md`: purpose, limitations, prerequisites, quickstart, exact spin-up/test/report/stop/destroy commands, expected real output, troubleshooting, and cleanup.
- `docs/PROJECT_BRIEF.md`: this brief, with current state kept accurate.
- `docs/ARCHITECTURE.md`: trust boundaries, network, components, evidence flow, and external-target mode.
- `docs/POLICIES.md`: versioned policy semantics and examples.
- `docs/RESULTS.md` or schema reference: fields, statuses, report artifacts, and count rules.
- `docs/TESTING.md`: unit versus integration coverage, exact commands, genuine output, and how to reproduce.
- Example configuration files with secrets excluded.
- Automated CI for unit/static/report-schema tests where feasible; integration tests that require the running Docker lab must not be falsely represented as CI-green.

All documentation output must come from real runs at the recorded commit. If a command is edited, rerun the literal block and refresh its output.

## Delivery sequence

### Phase 0 — access and feasibility (completed)

1. GitHub access confirmed; the private `pqc-interop-lab` repository created with this brief at `docs/PROJECT_BRIEF.md`.
2. Spiked the Docker Compose services, nginx group telemetry, and Apache configuration/telemetry; raw results saved and the plan adjusted honestly.

### Phase 1 — MVP (completed, independently verified at `054400a`)

Build idempotent Compose bring-up, reference services, versioned clients, policy runner, positive/negative tests, and JSON/JUnit/human-readable reports. Prove the exact quickstart from a clean checkout.

### Phase 2 — scoped 2026-12-05 (completed, independently verified at `9d02ddc`)

In order: (1) alert-code negative assertions (a rejection must name the expected alert) - **completed 2026-12-05**: rejection cases assert the observed TLS alert (`handshake_failure` / `protocol_version` / `tcp_close` vocabulary), extracted only from genuine transcripts in `evidence/spike/`; alert mismatch is FAIL, missing alert evidence is INCONCLUSIVE (TDD evidence 019/020); (2) per-case pcap capture with a handshake byte-count table (capture container only gets `NET_RAW`/`NET_ADMIN`; pcap SHA-256 in the manifest) - **completed 2026-12-05**: a `lab-capture-*` sidecar joins each client container's network namespace per case (`--cap-add NET_RAW/NET_ADMIN`, `--rm`, SIGTERM-flushed tcpdump), the pure-Python pcap parser reassembles both directions and walks TLS record headers (ChangeCipherSpec counts as handshake bytes), `results.json` 1.1 carries `pcap_path`/`pcap_sha256`/`traffic_bytes` as explicit nulls when absent, capture evidence is excluded from the repeatability digest, and a capture failure never changes a verdict (TDD evidence 021-024); (3) PQC authentication axis on stock OpenSSL 3.5: pure ML-DSA-44/65/87 chains plus mixed cases, composite/hybrid certificates excluded - **completed 2026-12-05**: `pki-init` now mints per-level self-signed ML-DSA roots (44/65/87) with single-algorithm chains and one mixed chain (ML-DSA-65 key, RSA-3072 issuer), topping up pre-existing volumes in place; nginx 9448-9451 and Apache 10447/10448 serve the ML-DSA profiles (TLS 1.3 only, key establishment left at the X25519MLKEM768 default so the axes stay separable); `parse_s_client` reads authentication from `Peer signature type` (the handshake signature) with the certificate's `Signature Algorithm` only as fallback; nine matrix cases (3 pure levels, mixed chain, u2204 legacy rejections, a classical-only `-sigalgs` negative, 2 Apache) assert `authentication.any_of` via new `mldsa{44,65,87}-required-tls` policies; full run 30/30 PASS with per-case pcaps; s2c encrypted-record bytes make the ML-DSA certificate cost visible on the wire (~7.5K/9.9K/13.2K for 44/65/87 vs ~2.3K classical) (TDD evidence 025-027); (4) Go client family with the toolchain version genuinely verified and pinned - **completed 2026-12-05**: new client `u2604go` is `ubuntu:26.04` with `golang-1.26-go` pinned to `1.26.8-1~ubuntu0.26.04.2` (the exact apt candidate recorded in `evidence/spike/go/toolchain.txt`); the lab network has no egress, so `pqc-probe` (`docker/client-u2604go/pqc-probe.go`) is compiled `CGO_ENABLED=0` at image build and ships as a static binary; version pinning is observed at runtime via `pqc-probe -version` (`go1.26.8`) into the manifest. Seven matrix cases: default-hybrid success on nginx and Apache, hybrid-required success, classical-only success with `-curves X25519`, and three genuine rejections (pure-MLKEM1024 listener, ML-DSA-65 listener, classical-only control against a hybrid-required listener), all PASS on expected `handshake_failure` with alert-40 wire evidence; full run 37/37 PASS, two runs with identical semantic digests, 37/37 pcap SHA-256s verified per run (TDD evidence 028-030). Limitations: `crypto/tls` does not expose the handshake-level CertificateVerify signature scheme, so Go cases never report `authentication` and policies applied to Go success cases must not constrain it (enforced by `tests/test_matrix.py`); Go 1.26.8 defines no pure ML-KEM curve (`tls.MLKEM1024` is undefined, `evidence/spike/go/toolchain.txt`), so the pure-MLKEM1024 listener is modelled as a rejection for Go; (5) exactly one GREASE/unknown-group case, only if stock `openssl s_client` can express it - **evaluated 2026-12-05: precondition not met, case not added**. Genuine spikes against stock OpenSSL 3.5.5 in `client-u2604` (`evidence/spike/grease/`): `-groups`/`0x0A0A`, decimal `2570`, and `-curves 0x1A1A` all fail at config-parse time (`Call to SSL_CONF_cmd(-groups, 0x0A0A) failed`) before any ClientHello is sent; only names from the built-in `openssl list -tls-groups` namespace are accepted. The `OPENSSL_CONF` route does not reach `s_client` at all (a `Groups = secp256r1` control left the default X25519MLKEM768+X25519 key shares on the wire under `-trace`, so the config is not applied), and the default ClientHello contains no GREASE values (key_share groups 4588 and 29 only). curl 8.18.0 `--curves` fails identically (`curl: (59) failed setting curves list`). There is no stock-OpenSSL path that puts a GREASE or unknown-group codepoint on the wire, so no matrix case was added; adding one would have required inventing evidence the client cannot produce. Stretch, only if core lands with zero INCONCLUSIVE: TLS 1.3 session resumption across hybrid key exchange - **completed 2026-12-05**: resumption is opt-in per case via `options.resume` (a two-step probe: the first `s_client` connection saves the post-handshake session ticket with `-sess_out`, the second replays it with `-sess_in`; stdin is held open on the first connection because the ticket only arrives after the handshake completes, and `-reconnect` was spiked and produced no reuse - six consecutive `New` sessions) and `options.require_resumption` gates the verdict on genuine reuse. `parse_s_client` reads the `New,`/`Reused,` session lines (the last connection decides; `None` when no resumption was attempted); the evaluator returns INCONCLUSIVE when resumption evidence is absent and FAIL when resumption is required but the server issues a new session. Four matrix cases (37 -> 41): nginx default-hybrid 9443, nginx hybrid-required 9444, nginx classical-only 9446, Apache default-hybrid 10443, all PASS with `resumed=true` and the policy key exchange verifiably retained on the resumed session (X25519MLKEM768 on the three hybrid listeners, X25519 on the classical control). Wire evidence in `evidence/spike/resumption/resumed-only-9443.pcap` (transcript `evidence/spike/resumption-pcap.txt`): the resumed ClientHello carries `pre_shared_key` (extension 41, 287 bytes) with `psk_key_exchange_modes = psk_dhe_ke` and still leads key_share with group 4588 (X25519MLKEM768, len 1216); the full-handshake control pcap from the same run has no extension 41; server-to-client totals collapse 3735 -> 1811 bytes with the certificate flight gone while client-to-server grows 1780 -> 1996 with the presented ticket. `results.json` schema bumped 1.1 -> 1.2 with a per-case `resumed` field (true/false/null). Negative control: an Apache-minted ticket replayed to nginx is not reused (`New` on both connections, fixture `tests/fixtures/s_client_resumption_not_reused.txt`). Full run 41/41 PASS with per-case pcaps and zero INCONCLUSIVE (TDD evidence 031-033). Limitation: the multi-connection case pcap totals both connections (the record walker analyses one direction cleanly per connection, so the resumed connection was additionally isolated in its own spike pcap for the byte-level evidence).

### Phase 3 — optional expansion

MTU/fragment-drop conditioning proxy, Java and Node clients, HAProxy as a third server stack, quarantined non-blocking external reference endpoints, QUIC/IKEv2/pq-WireGuard, composite certificates once shipped by the distribution. These are not required to declare the MVP complete.

### Article update — Poe only

After independent verification:

- revise the Ubuntu article around “What happens when I enforce this?”;
- link the private repository appropriately for the current private-draft context;
- pin commands/results to the tested commit;
- include the exact environment spin-up, test, matrix, and report commands;
- include genuine abbreviated output and a real result matrix with exact versions;
- explain positive and negative controls, legacy fallback, evidence limitations, and transport-conformance scope;
- retain accurate guidance/citations and existing disclosures;
- execute every literal article command block;
- render through the site's real PHP/Parsedown path and inspect HTML;
- keep `published: false`; commit only the requested article changes. Pushing requires separate confirmation unless Gavin explicitly requests it.

## Definition of done

- [ ] Private GitHub repository existence and visibility independently verified with `gh` or API read-back.
- [ ] Lab isolation independently inspected (internal Compose network, nothing published to the host); no unrelated resources changed.
- [ ] Project brief and full documentation committed.
- [ ] Clean-checkout prerequisites/up/test/matrix/report/down workflow executed successfully.
- [ ] Unit and real integration results preserved with counts and raw logs.
- [ ] Positive and negative SSH/TLS cases verified; no support-versus-enforcement conflation.
- [ ] At least one browser and one legacy/lightweight client case backed by genuine evidence.
- [ ] Reports validated, counts reconciled, and limitations explicit.
- [ ] Two unchanged runs compared for semantic repeatability.
- [ ] Poe independently reruns the exact commands intended for the article.
- [ ] Article updated with genuine output, citations/source registry updated if needed, and real-site rendering verified.
- [ ] Final response gives repository URL/commit, tested server/client versions, report location, actual test counts, article path, and any remaining limitations.

## Useful official references

- nginx SSL module and `$ssl_curve`: https://nginx.org/en/docs/http/ngx_http_ssl_module.html
- Apache `mod_ssl`: https://httpd.apache.org/docs/2.4/mod/mod_ssl.html
- Playwright browsers and branded-browser limitations: https://playwright.dev/docs/browsers
- Chrome DevTools Protocol Network domain: https://chromedevtools.github.io/devtools-protocol/tot/Network/
- Ubuntu 26.04 release notes: https://documentation.ubuntu.com/release-notes/26.04/summary-for-lts-users
- OpenSSH post-quantum notes: https://www.openssh.com/pq.html
