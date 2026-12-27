# SSLE Project 2

This is the system developed for the second project of the SSLE course (Security in Large Scale Systems, aka *Segurança de Sistemas de Larga Escala*, University of Aveiro).

![](/009.gif)


## Table of Contents

- [Repository Structure](#repository-structure)
- [Deployment](#deployment)


## Repository Structure

- **[readme.md](readme.md)**: this document.

- **[DEMO_RUNBOOK.md](DEMO_RUNBOOK.md)**: Project 2 demo runbook: how to run and read `run.sh`, what each scene proves, known quirks, and how to run the same scenarios on the Incus deployment (`run_on_deploy.sh`).

- **[deploy.sh](deploy.sh)**: master Incus orchestrator deploying all 7 microservices, Prometheus monitoring, and Wazuh SIEM into Linux containers.

- **[cleanup.sh](cleanup.sh)**: master Incus teardown script that cleanly stops and removes all containers and shared host volumes.

- **[run.sh](run.sh)**: the demo: starts the full system on localhost and runs every scenario end to end (BFT faults, MTD rotation, attacks and decoys, Project 1 defenses on the moving gateway, Prometheus, Wazuh alerts of the run, FCAPS). Each command is shown as run with its unmodified output, and the summary is computed from the checks.
- **[run_on_deploy.sh](run_on_deploy.sh)**: the same scenarios against the Incus deployment of `deploy.sh`, with the real Wazuh alerts and active responses (firewall-drop, mtd-rotate), Prometheus alerts, Alertmanager rotating the gateway, and the Ubuntu/Debian pool. Attacks come from throw-away `ssle-atk-*` containers; output conventions as in `run.sh`.

- **[test_runner.sh](test_runner.sh)**: automated isolated CI regression test runner. Runs all 9 validation stages across dedicated high-range ports, including the BFT storage fault tolerance stage (4 local replicas).

- **[build_binaries.sh](build_binaries.sh)**: build script compiling all static Go binaries into the `./bin/` directory, plus one diversified ingestion variant per local pool member (`./bin/ingestion_variants/`).

- **cmd**: Go source code for all system microservices, exporters, and attacker simulation tools.
  - **[cmd/registry](cmd/registry)**: Service Registry with Hierarchical FQSN, locality-aware discovery, and rapid incident localization. With `BFT_CONFIG` or `MTD_PUBLIC_KEY` set it is hardened: Ed25519-signed writes for ingestion and storage replicas, and HMAC-signed discovery of the ingestion gateway.
  - **[cmd/ingestion](cmd/ingestion)**: IoT data ingestion gateway with rate limiting, input bounds checking, Shellshock header filtering, and HMAC-SHA256 signature verification. With `MTD_MANAGED=true` it leaves registration to the MTD controller.
  - **[cmd/mtd_controller](cmd/mtd_controller)**: Moving Target Defense controller. Moves the ingestion gateway to a new pool member and port on a randomized timer or on Alertmanager and Wazuh triggers, and moves its registry entry with signed writes. With build diversification, every member runs its own ingestion binary variant and each rotation also changes the base image (Ubuntu 22.04 and Debian 12 alternate). After a rotation it keeps a decoy on the retired endpoint for a while (`MTD_DECOY_SECS`).
  - **[cmd/mtd_decoy](cmd/mtd_decoy)**: decoy that the MTD controller starts on a retired gateway endpoint. It runs none of the ingestion code, answers every request with 410 Gone and logs every request and port scan with its source IP (`MTD_DECOY_HIT`) for Wazuh, until it expires.
  - **[cmd/storage](cmd/storage)**: SQLite persistent storage service for telemetry data. With `BFT_CONFIG` set it runs as one replica of the Byzantine fault tolerant storage, with its own database.
  - **[cmd/analytics](cmd/analytics)**: analytics worker calculating aggregate temperature statistics.
  - **[cmd/temperature](cmd/temperature)**: simulated IoT edge temperature sensor emitting HMAC-signed readings. Finds the moving gateway through signed registry lookups and re-resolves it when it disappears.
  - **[cmd/attacker](cmd/attacker)**: multi-mode adversary simulator (DDoS flood, Shellshock CVE-2014-6271, rogue deregistration, data tampering, forged BFT consensus messages, MTD reconnaissance, stale-endpoint attack, rogue registry updates).
  - **[cmd/bft_keygen](cmd/bft_keygen)**: generates the static BFT membership (`bft_config.json`) and the Ed25519 keys of the storage replicas and clients.
  - **[cmd/bft_bench](cmd/bft_bench)**: BFT storage benchmark client (closed-loop write load with throughput, latency and messages per write; effectiveness runs that classify every write and read as correct, wrong or failed; single-node storage baseline).
  - **[cmd/diversity_bench](cmd/diversity_bench)**: build diversification benchmark (ROP gadget survival between ingestion builds, start-up time of each build).
  - **[cmd/mtd_bench](cmd/mtd_bench)**: MTD benchmark client (legitimate sensors with the real MTD client behavior, recording every reading; registry load generator for rotating services and resolving sensors).
  - **[cmd/health_exporter](cmd/health_exporter)**: Prometheus exporter exposing service health states with physical and logical location labels.
  - **[cmd/diagnostics_exporter](cmd/diagnostics_exporter)**: Prometheus exporter tracking requests per second and CPU usage.
  - **[cmd/pushgateway_publisher](cmd/pushgateway_publisher)**: Prometheus Pushgateway publisher answering the Guide 3 challenge.

- **internal**: internal Go modules shared across services.
  - **[internal/models](internal/models)**: data models for telemetry payloads, service metadata, and hierarchical location (FQSN).
  - **[internal/function](internal/function)**: locality-aware service discovery algorithms and routing logic.
  - **[internal/registry](internal/registry)**: registry handlers and the Project 2 hardening (signed writes, replica key binding, concealed discovery).
  - **[internal/mtd](internal/mtd)**: MTD controller (rotation procedure, proactive and reactive triggers, HTTP API, Prometheus metrics) and its local and Incus backends.
  - **[internal/diversity](internal/diversity)**: ROP gadget survival between two builds of the same program (same bytes at the same address, and anywhere), for the build diversification of the moving gateway.
  - **[internal/bft](internal/bft)**: simplified PBFT replica (signed consensus messages, view change, checkpoints, state transfer, Byzantine test modes) and the client library used by ingestion (writes) and analytics (snapshot reads).

- **results**: output of `scripts/run_evaluation.sh`: `csv/` (summary CSV files, `csv/raw/` per-operation files and controller logs) and `figures/` (PDF for the report, PNG previews).
- **monitoring**: observability and SIEM configuration files.
  - **[monitoring/prometheus.yml](monitoring/prometheus.yml)**: Prometheus scrape configuration and service endpoints, including the BFT storage replicas, the MTD controller and the moving ingestion gateway.
  - **[monitoring/prometheus_alerts.yml](monitoring/prometheus_alerts.yml)**: Prometheus alerting rules for latency thresholds, crashes, and resource limits, the MTD reactive trigger, and the BFT storage and MTD health alerts (replica divergence, quorum loss, view change storm, endpoint not rotated in time).
  - **[monitoring/prometheus_alerts_test.yml](monitoring/prometheus_alerts_test.yml)**: `promtool test rules` unit tests of the BFT storage and MTD health alerts.
  - **[monitoring/alertmanager.yml](monitoring/alertmanager.yml)**: Alertmanager routing; only ingestion alerts reach the MTD controller webhook.
  - **[monitoring/deploy_monitoring.sh](monitoring/deploy_monitoring.sh)**: standalone Prometheus container deployment script.
  - **[monitoring/wazuh](monitoring/wazuh)**: Wazuh SIEM configuration, including custom detection rules (`local_rules.xml`), decoders, and AlienVault IP reputation lists. Project 2 adds alert-only rules for rogue registry updates (100109-100111), BFT storage events (1002xx) and MTD controller and decoy events (1003xx; hits on retired endpoints: 100310-100311), the rule samples (`rule_samples.txt`) and their deploy-time check with `wazuh-logtest` (`verify_rules.sh`).

- **scripts**: automated attack, benchmark, and fault management scripts.
  - **[scripts/demonstrate_three_threats.sh](scripts/demonstrate_three_threats.sh)**: unified script demonstrating all three syllabus threats (Shellshock, DDoS, and MitM).
  - **[scripts/fcaps_event_correlator.py](scripts/fcaps_event_correlator.py)**: autonomous 5-stage FCAPS event correlation engine for incident detection and root-cause analysis. It also correlates the BFT storage (faulty replicas, forged messages, view changes, quorum loss) and MTD (reactive rotations, stale targets, rotation failures, rogue registry updates) incidents, and links the hits on retired endpoints to the source's earlier reconnaissance (stale reconnaissance: how long after a retirement it is still used).
  - **[scripts/check_monitoring.py](scripts/check_monitoring.py)**: offline validation of the Prometheus, Alertmanager and Wazuh configuration (structure, routing, decoder and rule emulation on samples and on the logs of a test run). With `--alerts-only` it prints the alerts the rules raise on given logs (used by `run.sh`).
  - **[scripts/demo_client.py](scripts/demo_client.py)**: minimal client used by the demo: signed registry lookups and signed, tampered, replayed or unsigned readings, printing the server's answer as `HTTP <code> <body>`.
  - **[scripts/run_ddos_benchmark.sh](scripts/run_ddos_benchmark.sh)**: automated DDoS benchmark script measuring p50/p95 latencies and throughput under attack.
  - **[scripts/run_scalability_benchmark.sh](scripts/run_scalability_benchmark.sh)**: registry scale-up, WAN bandwidth model, measured single-node vs BFT storage throughput, and the registry load of the moving gateway.
  - **[scripts/run_evaluation.sh](scripts/run_evaluation.sh)**: the complete Project 2 evaluation (about 45 minutes, `--quick` for a smoke test): runs the BFT, MTD, scalability and build diversification benchmarks and the figures.
  - **[scripts/run_bft_benchmark.sh](scripts/run_bft_benchmark.sh)**: BFT effectiveness (1 and 2 Byzantine replicas) and scalability (`n = 4, 7, 10`).
  - **[scripts/run_mtd_benchmark.sh](scripts/run_mtd_benchmark.sh)**: MTD effectiveness (attack reach rate with and without MTD), cost (legitimate readings lost or delayed, rotation time) and decoy hits (how long each attacker keeps using a retired endpoint) for several rotation intervals.
  - **[scripts/build_ingestion_variants.sh](scripts/build_ingestion_variants.sh)**: builds one ingestion binary variant per MTD pool member (random function layout, padding and flags, garble when installed) and a manifest of the variants.
  - **[scripts/run_diversity_benchmark.sh](scripts/run_diversity_benchmark.sh)**: build diversification cost and effectiveness (build time, size, gadget survival, start-up and rotation time).
  - **[scripts/run_diversity_incus_benchmark.sh](scripts/run_diversity_incus_benchmark.sh)**: base image cost of the pool on the Incus VM (launch, push and start-up time per image, disk use, userland versions).
  - **[scripts/plot_results.py](scripts/plot_results.py)**: derives the staleness and rotation impact CSVs and draws every figure (PDF and PNG).
  - **[scripts/eval_lib.sh](scripts/eval_lib.sh)**: shared helpers and isolated ports of the evaluation scripts.
  - **[scripts/set_target_limits.sh](scripts/set_target_limits.sh)**: helper to set Incus CPU and memory cgroups resource limits.
  - **[scripts/deploy_ddos_clients.sh](scripts/deploy_ddos_clients.sh)**: script to deploy botnet client containers.
  - **[scripts/deploy_mitm_topology.sh](scripts/deploy_mitm_topology.sh)**: script to set up dual-subnet route interception topology for MitM testing.
  - **[scripts/generate_certs.sh](scripts/generate_certs.sh)**: certificate generation script for TLS and mTLS verification.

- **docs**: technical documentation, threat modeling, and lab guide reports.
  - **[docs/design_bft.md](docs/design_bft.md)**: Project 2 design of the Byzantine fault tolerant storage (threat model, simplified PBFT protocol, view change, snapshot reads, checkpoints and state transfer).
  - **[docs/design_mtd.md](docs/design_mtd.md)**: Project 2 design of the Moving Target Defense on the ingestion gateway (threat model, container pool rotation, triggers, registry hardening, client re-resolution, build diversification).
  - **[docs/three_threats_evaluation.md](docs/three_threats_evaluation.md)**: comprehensive evaluation of the three chosen threats according to syllabus criteria.
  - **[docs/attack_defense_tree.md](docs/attack_defense_tree.md)**: formal Attack-Defense Trees for the three syllabus threats.
  - **[docs/fcaps_fault_management.md](docs/fcaps_fault_management.md)**: 5-stage FCAPS fault management specifications and correlation matrices.
  - **[docs/scalability_evaluation.md](docs/scalability_evaluation.md)**: quantitative scalability models, Big-O analysis, and bandwidth savings proofs.
  - **[docs/guide3_monitoring_and_defense.md](docs/guide3_monitoring_and_defense.md)**: Guide 3 Prometheus monitoring and defense countermeasures.
  - **[docs/guide4_siem_wazuh.md](docs/guide4_siem_wazuh.md)**: Guide 4 Wazuh SIEM integration, log forwarding, and active response.
  - **[docs/guide5_ddos_and_hardening.md](docs/guide5_ddos_and_hardening.md)**: Guide 5 DDoS simulation and target hardening.
  - **[docs/guide5_mitm_and_cryptography.md](docs/guide5_mitm_and_cryptography.md)**: Guide 5 Route Hijacking and cryptographic integrity.

- **[report](report)**: Project 2 report in LaTeX format. Compile it with `report/compile.sh`; the evaluation figures are read from `results/figures`.
  - **[report/main.pdf](report/main.pdf)**: compiled Project 2 report.
  - **[report/main.tex](report/main.tex)**: root LaTeX source document.
  - **[report/sections](report/sections)**: individual LaTeX sections (Introduction, Architecture, Risk Management, Two Faults, Integration with Project 1, Evaluation, Conclusion).

- **[docs/proj1_report](docs/proj1_report)**: Project 1 academic report in LaTeX format, kept for reference.
  - **[docs/proj1_report/main.pdf](docs/proj1_report/main.pdf)**: compiled Project 1 evaluation report.
  - **[docs/proj1_report/main.tex](docs/proj1_report/main.tex)**: root LaTeX source document.
  - **[docs/proj1_report/sections](docs/proj1_report/sections)**: individual LaTeX sections (Introduction, State of the Art, Architecture, Risk Management, Threats, FCAPS, Evaluation, Conclusion).


## Deployment

Deployment is done with the `deploy.sh` script (and the infrastructure can be teared down with `cleanup.sh`). However, it is better to test this in a VM, since `incus` may not be installed in the current environment and it usually (eventually) leads to problems with `docker`.

As such, send the code to the VM with:
```bash
rsync -avz --delete ./ kali-vm:~/Desktop/ssle/
```

Then `ssh` into the VM, go to the correct directory and then deploy the infrastructure.
