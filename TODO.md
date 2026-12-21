# SSLE Project 2 - TODO

**Topic:** Attack Tolerance Mechanisms
**Deadline:** December 31, 2026 (late-hour bank remaining from the 168 hours shared with Project 1)
**Grading:** Report 50% | Demo video + repository 50% | Bonus: integration with Project 1 (up to +3)

**Chosen faults:**
1. **Distributed consensus - Byzantine Fault Tolerance (BFT)**: replicated storage that keeps a correct state even when one replica is malicious.
2. **Diversification - Moving Target Defense (MTD)**: the internet-facing ingestion gateway periodically changes its endpoint, so attacker reconnaissance goes stale.


## 0. Housekeeping

- [x] Confirm the two chosen faults (BFT + MTD) with the supervisor (vitorcunha@ua.pt).
- [x] Fix `readme.md`:
  - [x] Point the `report/` links to the new Project 2 report.
- [x] Rename leftover "Project 1" strings in scripts and banners (e.g. `run.sh`, `deploy.sh`, report build scripts).
- [x] Regenerate the certificates with `scripts/generate_certs.sh` and check that `./build_binaries.sh`, `./test_runner.sh` and `./run.sh` still work from the new root.


## 1. Design

- [x] Write the threat model for each fault: attacker capabilities, what is assumed trusted, and the fault threshold (`f`).
- [x] BFT design decisions:
  - [x] Choose the protocol. Simplified PBFT (pre-prepare / prepare / commit) is recommended. It needs `n = 3f + 1` replicas, so 4 replicas tolerate `f = 1`.
  - [x] Decide what the replicated state is: telemetry writes (`POST /store`) and reads for analytics.
  - [x] Decide how replicas authenticate each other: per-replica keys or mTLS, reusing `internal/function/crypto.go` and `scripts/generate_certs.sh`.
  - [x] Decide how clients accept a result: ingestion waits for `f + 1` matching replies, and analytics reads with a quorum.
  - [x] Handle leader (primary) failure: either a view change or a simplified primary rotation. Document whatever is left out.
  - [x] Decide what happens to the shared SQLite file: each replica gets its own database instead of the shared `DB_PATH`.
- [x] MTD design decisions:
  - [x] Choose what moves: port, IP/container, or both (port + container IP via Incus is recommended).
  - [x] Choose the rotation triggers:
    - [x] Proactive: a fixed or randomized interval.
    - [x] Reactive: a Prometheus or Wazuh alert. This is the Project 1 integration.
  - [x] Choose how legitimate clients follow the target: they rediscover the endpoint through the registry (FQSN), with re-resolution on failure.
  - [x] Define a grace period so in-flight requests on the old endpoint can finish (overlap window, then drain).
  - [x] Decide whether diversification also covers the build: randomized binary builds or alternating base images. This is optional and could be future work.


## 2. Implementation - BFT replicated storage

- [x] Add a BFT mode to `cmd/storage` (replica logic in `internal/bft`), with:
  - [x] Its own local SQLite database per replica.
  - [x] Replica-to-replica messaging (pre-prepare / prepare / commit) with signed messages.
  - [x] Sequence numbers, request digests and a message log.
  - [x] Primary detection and view change (or a simplified version).
  - [x] Health and consensus metrics: current view, last committed sequence, and rejected messages.
- [x] Add a BFT client library in `internal/` used by ingestion (writes) and analytics (reads), which accepts a result after `f + 1` matching replies.
- [x] Register replicas in the registry with FQSN names (e.g. `...ssle-storage-r1.storage-replica`), so a misbehaving replica can be located quickly. This is a requirement carried over from Project 1.
- [x] Add a `byzantine` mode to `cmd/attacker` or the replica itself, covering:
  - [x] Tampering with stored values or replies.
  - [x] Equivocation: a malicious primary sends different orderings to different replicas.
  - [x] Silence or crash: the replica stops responding.
  - [x] Forged consensus messages.
- [x] Update `deploy.sh` and `cleanup.sh` to launch and remove 4 storage replica containers.
- [x] Update `run.sh` and `test_runner.sh` to start 4 local storage replicas on separate ports.
- [x] Unit and integration tests in `internal/` and `tests/`: commit with 1 faulty replica, failure to commit with `f + 1` faulty replicas, and rejection of forged signatures.


## 3. Implementation - MTD on the ingestion gateway

- [x] Add an MTD controller (e.g. `cmd/mtd_controller`) that:
  - [x] Starts a new ingestion instance on a new port, container or IP.
  - [x] Registers the new endpoint in the registry and deregisters the old one after the grace period.
  - [x] Supports both proactive (timer) and reactive (alert webhook) triggers.
  - [x] Logs every rotation (old endpoint, new endpoint, trigger, timestamp) for Wazuh and Prometheus.
- [x] Update `cmd/temperature` (and any other client) to resolve ingestion through the registry and retry or re-resolve when the endpoint disappears.
- [x] Protect the registry against rogue updates. Only the MTD controller may move ingestion endpoints (authenticated register/deregister), so the registry cannot be used to redirect traffic. This links to Project 1's rogue-deregistration attack.
- [x] Integrate with Project 1:
  - [x] Add an Alertmanager or webhook receiver so that Prometheus alerts (e.g. a DDoS rate alert) trigger a rotation.
  - [x] Add a Wazuh active-response script (e.g. on rules 100105-100108) that triggers a rotation.
- [x] Add reconnaissance and attack modes to `cmd/attacker`: scan once, then keep attacking the stale endpoint, to show the attack loses its target.
- [x] Update `deploy.sh` and `cleanup.sh` for the controller and the rotating ingestion containers.
- [x] Tests: rotation keeps legitimate traffic flowing (no or minimal lost readings), the old endpoint is closed, and unauthenticated registry updates are rejected.


## 4. Monitoring and integration (bonus)

- [x] Add the new metrics to `monitoring/prometheus.yml` (replica health, view changes, rotations, rotation latency).
- [x] Add alert rules in `monitoring/prometheus_alerts.yml`, e.g. replica divergence, view change storm, and an endpoint not rotated within its expected interval.
- [x] Add Wazuh decoders and rules for BFT events (forged message, faulty replica) and MTD events (rotation, scan of an old endpoint).
  - The scan of an old endpoint is not detectable yet (a retired endpoint is a closed port); moved to section 10.
- [x] Extend `scripts/fcaps_event_correlator.py` to correlate the new events.
- [x] Make sure Project 1 defenses (rate limiting, HMAC, Shellshock filter, firewall-drop) still work on rotated ingestion instances and alongside the replicated storage.
  - firewall-drop needs the Incus deployment (Wazuh agents and iptables); only its configuration is checked offline.


## 5. Evaluation (effectiveness and scalability)

- [x] BFT effectiveness: demonstrate correct results with 1 Byzantine replica, and show the failure or safety limit with 2.
  - `scripts/run_bft_benchmark.sh`: every 1-fault scenario (tamper, silent primary, equivocating primary, forger) gives 300/300 correct writes. With 2 tamper replicas the client accepts 59 wrong results, then the replica set stalls after 100 writes. With 1 tamper and 1 silent it stalls after 100 writes, at the end of the log window. With 2 silent replicas nothing commits.
- [x] BFT scalability: measure throughput and latency for `n = 4, 7, 10` (`f = 1, 2, 3`). Discuss the O(n^2) message cost and add a benchmark script under `scripts/`.
  - Measured messages per write: 24.2 / 84.8 / 181.5 at 1 client (model 2n(n-1) = 24 / 84 / 180). Retransmissions are now throttled (`BFT_RETRANSMIT_MS`); before the throttle it was 3 to 5 times the model.
  - Databases are on tmpfs, plus one disk-backed point at n = 4. On the shared disk, throughput fell from about 110 to 27 writes/s.
- [x] MTD effectiveness: measure the attack success rate with and without MTD, and how stale reconnaissance becomes over time.
  - `scripts/run_mtd_benchmark.sh`: reach rate 100% when static. At T = 10 s: 14% (scan once), 26% (re-scan every 60 s), 58% (re-scan every 15 s) in the re-run with decoys (section 10). Staleness curves are derived from the rotation logs.
- [x] MTD cost: measure legitimate requests lost or delayed during a rotation, rotation time, and the cost of different rotation frequencies.
  - 0 sensor readings lost at any T; p95 latency flat at about 19 ms around rotations; rotation time about 110 ms.
- [x] MTD scalability: measure registry load as the number of rotating services and clients grows (reuse `run_scalability_benchmark.sh`).
  - C = 10 to 5000 sensors, S = 1 to 50 services. Load follows C / TTL + 2S / T, and lookup p99 stays under 4 ms. Section 3 (the hard-coded table) was replaced by single vs BFT measurements; the single node fails most concurrent writes with SQLITE_BUSY.
- [x] Export the results to CSV and figures for the report.
  - `scripts/run_evaluation.sh` (about 37 min) writes `results/csv/` and `results/figures/` (12 figures, PDF and PNG) through `scripts/plot_results.py`. `test_runner.sh` step 10.2 runs it with `--quick`.

## 6. Report (LaTeX, 50%)

- [ ] Create `report/` from the Project 1 template (`docs/proj1_report/`) and update the title and build scripts.
- [ ] Write each section (the State of the Art section was removed from the requirements):
  - [ ] Introduction.
  - [ ] Service Architecture Used: what functional purpose it fulfils. Reuse and update Project 1 Section 3 with the replicas, the MTD controller and FQSN naming.
  - [ ] Risk Management and Mitigation for the two faults: attack surfaces, plus attack-defense trees for BFT and MTD (new figures, see `docs/attack_defense_tree.md` for the Project 1 style).
  - [ ] Approach to each fault. For each, cover: the threat, why it is relevant, how it is exploited, the mechanism, why it works, and validation.
  - [ ] Evaluation of the solution's effectiveness and scalability (results from section 5).
  - [ ] Conclusions: findings, limitations and why the solution is not perfect (this earns points), and future work.
    - Example limitations: BFT assumes at most `f` faulty replicas and costs O(n^2) messages; MTD can be beaten by a fast attacker who re-scans, and rotation has an availability cost.
  - [ ] An explicit section or subsection on the integration with Project 1, for the bonus.
- [ ] Update `references.bib` (PBFT by Castro and Liskov, MTD surveys, etc.).
- [ ] Proofread and compile the final `main.pdf`.


## 7. Demo video (50% together with the repository)

- [x] Write a demo runbook for Project 2 (update `DEMO_RUNBOOK.md`).
  - Rewritten for Project 2: how to run and read `run.sh`, scene by scene evidence, known quirks, the Incus dashboards, troubleshooting.
- [x] Add a demo script that runs each scenario end to end.
  - `run.sh` (local): Part 0 the system, Part A BFT (forged messages, backup crash, primary crash then equivocating primary, tampering replica, f + 1 limit), Part B MTD (registry hardening, rotation under traffic, decoys, reconnaissance, stale attack, reactive triggers, diversification, audit trail), Part C Project 1 defenses on the moving gateway, Part D monitoring (Prometheus, Wazuh alerts of the run via `check_monitoring.py --alerts-only`, FCAPS, decoy lifetime). Every command is shown as run, its output is unmodified, and the summary is computed from the checks. Requests go through `scripts/demo_client.py`.
- [ ] Add `run_on_deploy.sh`: the same scenarios as `run.sh`, run against the Incus deployment from `deploy.sh` (real Wazuh alerts and active responses including firewall-drop, Prometheus and Alertmanager triggering rotations, Ubuntu/Debian pool members), with the same output conventions.
  - Written (2026-12-21), with offline checks in `test_runner.sh` step 9.6; not yet run against a live deployment, so it stays open until a first run passes. Attacks come from throw-away `ssle-atk-*` containers; the Prometheus path is shown through the deployed Alertmanager (`amtool`), because Wazuh blocks a real flood before `IngestionRequestFlood` can fire (`DEMO_RUNBOOK.md` section 4).
- [ ] For each fault, the video must explain: the threat, why it is relevant, how it can be exploited, what the mechanism is, why it works, and a practical validation.
- [ ] Record and edit the video. Show the Prometheus and Wazuh dashboards reacting (integration bonus).


## 8. Final delivery

- [ ] Update `readme.md`: architecture diagram, how to run, and the new components.
- [ ] Update `docs/` with the Project 2 design docs (BFT, MTD, evaluation).
- [ ] Remove stale Project 1-only artifacts that are no longer referenced.
- [ ] Do a final run on a clean VM: `deploy.sh`, then the demo script, then `cleanup.sh`, and make sure all tests pass.
- [ ] Submit the report, repository and video by December 31.


## 9. Bonus: build diversification

Implemented ahead of the report and the demo, so both can include it (design: `docs/design_mtd.md` section 13).

- [x] Alternate base images across the ingestion pool (e.g. Ubuntu 22.04 and Debian 12), so an exploit tuned to one userland does not work on every rotation.
  - `deploy.sh` alternates `MTD_POOL_IMAGES` (default `images:ubuntu/22.04,images:debian/12`) over the pool members and passes the members' real userland labels (from `/etc/os-release`) to the controller. With labels, every rotation moves the gateway to a member with another image. `MTD_DIVERSIFY=false` turns diversification off.
- [x] Randomized ingestion binary builds per pool member (e.g. varied build flags or linker padding), so the binaries differ between rotations.
  - `scripts/build_ingestion_variants.sh` builds one variant per member, with a random function layout (`-randlayout`), random read-only padding, random strip and inlining flags, and garble with a random seed when garble is installed. The variant ID shows in `/health`, in `/status` and in the `MTD_ROTATION` events (`new_image=`, `new_variant=`, extracted by the Wazuh decoder).
  - garble needs a version that matches the Go toolchain (v0.15.0 for Go 1.25) and a toolchain outside the module cache (`GOTOOLCHAIN=local`). Without it, the scripts warn and build Go-native variants.
- [ ] Measure the extra build and deploy cost, and add the results to the report.
  - Local part done: `scripts/run_diversity_benchmark.sh`, part of `run_evaluation.sh`. Same-address ROP gadget survival is 100% between identical builds and at most 0.04% between diversified ones, while 70 to 88% of the gadget bytes still exist elsewhere. A warm Go-native variant builds in 0.9 s and a garble variant in about 60 s. Median start-up is 9 to 11 ms against 6.4 ms, and rotation time does not change (107 ms).
  - Still to do: run `scripts/run_diversity_incus_benchmark.sh` on the VM (launch, push and start-up time per image, disk use, userland versions), then add the results to the report (phase 6).


## 10. Future work (only if time allows): detecting scans of retired endpoints

Not part of the core plan (left out of phase 4, see `docs/design_mtd.md` section 10). A retired endpoint is a closed port, so an attacker who keeps scanning or attacking it leaves no log; today only alerts that still name a retired endpoint are visible (Wazuh rule 100306).

- [x] Keep a short-lived decoy listener on each retired member and port that answers 410 Gone and logs every hit with the source IP.
- [x] Add a Wazuh rule for hits on retired endpoints (alert only, never a rotation trigger, to avoid rotation storms).
- [x] Correlate the hits with the attacker's earlier reconnaissance in `scripts/fcaps_event_correlator.py`, and measure how long stale reconnaissance keeps being used.

Implemented as `docs/design_mtd.md` section 14: `cmd/mtd_decoy`, Wazuh rules 100310-100313, incident `MTD_STALE_RECONNAISSANCE`, `results/csv/mtd_decoy.csv` and figure `mtd_decoy`. Still to do on the Incus VM: a deployed run that checks the decoy units and the agent's collection of `/var/log/ssle/mtd_decoy.log` (with `verify_rules.sh`).
