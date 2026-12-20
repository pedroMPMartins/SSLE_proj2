# SSLE Project 2: Demo Runbook (`DEMO_RUNBOOK.md`)

**Course:** Security in Large Scale Systems (SSLE), University of Aveiro
**Scope:** Project 2, Attack Tolerance Mechanisms: demo video and repository
**Author:** Pedro Martins (NMec: 119916)
**Faults:** (1) Byzantine Fault Tolerance on the storage, (2) Moving Target Defense on the ingestion gateway

---

## 0. Summary

The whole demo is one script, `./run.sh`. It starts the system as local processes on
`127.0.0.1`, runs every scenario end to end, checks each result, and prints a summary computed
from those checks. It needs no input while it runs, so it can be recorded as it is.

| Part | What it shows | Scenes |
| :--- | :--- | :--- |
| 0 | The system: processes, service discovery, the concealed gateway, signed telemetry into the BFT storage | 0.1 - 0.3 |
| A | BFT storage (n = 4, f = 1): forged messages, a crashed backup, a crashed primary followed by an equivocating primary, a tampering replica, the f + 1 limit | A.1 - A.6 |
| B | MTD gateway: registry hardening, rotation under live traffic, decoys, reconnaissance, a stale attack, reactive triggers, build diversification, the audit trail | B.1 - B.8 |
| C | The Project 1 defenses on the moving gateway: MitM (tampering, replay, unsigned), Shellshock, data poisoning, DoS | C.1 - C.5 |
| D | Monitoring: Prometheus metrics, the Wazuh alerts raised by this run's logs, FCAPS correlation, the decoy lifetime | D.1 - D.4 |

A full run takes about 3 minutes with the default settings (measured: 177 s), and up to about 5 minutes when the last scene has to wait longer for a decoy to expire (see section 5).

---

## 1. Running the demo

```bash
./run.sh            # full demo; at the end it asks whether to keep the system running
./run.sh --auto     # no question at the end (recording, CI)
./run.sh --keep-alive   # keep every service running afterwards for manual inspection
./run.sh --help
```

| Variable | Default | Effect |
| :--- | :--- | :--- |
| `DEMO_PAUSE_SECS` | `2` | Pause after each scene's explanation, so it can be read in the video. `0` removes the pauses. |
| `MTD_DECOY_SECS` | `120` | Lifetime of the decoy on a retired endpoint. Scene D.4 waits for the first one to expire. |
| `MTD_INTERVAL_SECS`, `MTD_JITTER_SECS` | `60`, `20` | Proactive rotation period. Proactive rotations happen in the background during the demo. |
| `MTD_DIVERSIFY` | `true` | `false` runs the same ingestion binary on every pool member (scene B.7 is then skipped). |

Requirements: `go`, `curl`, `jq`, `python3`, and the usual `ps`, `pgrep`, `column`. Missing
binaries are built with `./build_binaries.sh`, and the ingestion variants with
`scripts/build_ingestion_variants.sh`. The script uses ports 5000, 5003, 5011-5014, 5050, 7070,
8000, 8001, and moves the gateway within 20000-60000. Whatever holds the fixed ports is killed
first.

The script's timings are shorter than the deployment's, so the video stays short: MTD overlap
6 s (deployment 10 s), drain 3 s (5 s), reactive cooldown 5 s (15 s), decoy lifetime 120 s
(300 s), sensor endpoint cache 4 s (8 s), a sensor reading every second (5 s), a BFT checkpoint
every 5 requests (50), and a view-change timeout of 1 s (2 s).

### 1.1 Reading the output

The script prints four kinds of lines, and the legend at the start of the run says so:

| Line | Meaning |
| :--- | :--- |
| `# text` (yellow) | An explanation printed by the script. It is not the output of any process. |
| `$ command` (bold) | The exact command the script runs next. The string shown is the string evaluated, so it can be copied and run by hand (after `export HMAC_SECRET_KEY=... MTD_TOKEN=...`; the values are printed with `--keep-alive`). |
| `\| output` | The output of that command, unmodified. Long outputs are cut, and a `#` line names the file with the full output (`/tmp/ssle_live_demo/outputs/NNN.txt`). |
| `CHECK PASS` / `CHECK FAIL` | The script's verdict on the output just shown. The final summary only counts these. |

Nothing in the evidence is echoed. Every status code, JSON body, log line, metric and table
comes from a process of the system or from the attacker tool. Values that change from run to
run (PIDs, the gateway's random ports, signatures, timestamps, the build variant IDs) show this.

The demo client `scripts/demo_client.py` is the only helper in the commands. It sends one
request the way a sensor or an attacker would and prints `HTTP <code> <body>` exactly as the
server answered. It does the signed registry lookup (`lookup`) and the signed ingest (`ingest`).
Options alter the request: `--tamper-temp` (MitM), `--ts-offset` (replay), `--unsigned`,
`--user-agent` (Shellshock), `--pad-bytes`.

Replicas are restarted with `/tmp/ssle_live_demo/start_replica.sh rN`, a script written by
`run.sh` that sets the replica's environment and runs `bin/storage`.
`env BFT_BYZANTINE_MODE=<mode>` before it turns that replica Byzantine on purpose. The replica
writes its mode in its own start-up line, and the demo shows that line.

### 1.2 Recording tips

- Use a terminal at least 120 columns wide. JSON lines and log lines wrap on narrower ones.
- Run `./run.sh --auto` so that the run ends without a question.
- `DEMO_PAUSE_SECS=3` gives more reading time if the video is not paused while editing.
- Everything stays in `/tmp/ssle_live_demo` afterwards: service logs, `bft_events.log`,
  `mtd_events.log`, `mtd_decoy.log`, the access logs, and `outputs/` with every command's full
  output.

---

## 2. What each scene shows

The script prints the threat and the defense before each scene. This section adds what to point
at in the video and what the evidence proves. The report covers the background (relevance,
exploitation, why it works).

### Part 0: the system

| Scene | What happens | Evidence on screen |
| :--- | :--- | :--- |
| 0.1 Start-up | All services start. | `ps` lists 11 real processes: registry, 4 storage replicas, the MTD controller and its child `ingestion-pN` (the gateway, a different binary per pool member), analytics, the sensor, and 2 exporters. |
| 0.2 Discovery | The unsigned catalog, then unsigned and signed lookups of the gateway. | The catalog has the 4 replicas with their FQSN (`...r1.storage-replica`) but no ingestion entry. Unsigned `GET /services/ingestion` gets `HTTP 403`; the signed lookup returns the current URL. |
| 0.3 Telemetry | The sensor's counters, one signed reading, the analytics average. | `HTTP 200` with `agreeing_replicas` (at least f + 1 = 2 replicas returned the same result). Analytics answers from a snapshot that 2f + 1 replicas agree on. |

### Part A: BFT replicated storage (fault 1)

On screen: the threat (a storage node crashes, lies, or is impersonated), why it matters (a
single node is a single point of failure for every reading), the mechanism (PBFT ordering with
Ed25519-signed messages, f + 1 matching replies, checkpoints and state transfer), and why it works
(two quorums of 2f + 1 always share at least one honest replica).

| Scene | What happens | Evidence on screen |
| :--- | :--- | :--- |
| A.1 Normal operation | Status of the 4 replicas. | Same `view`, `last_executed` and `state_digest` on all 4. |
| A.2 Forged messages | `attacker -mode bft-forge` sends forged consensus messages and client writes to all replicas. | `Successful (2xx): 0`, `Forbidden/Blocked: 40`. `bft_rejected_messages_total` by reason (`bad_signature`, `unknown_sender`, `invalid_client_request`). |
| A.3 Backup crash | One backup is killed (`kill -9`), 3 readings are written, and the backup restarts with its old database. | The 3 writes return `HTTP 200` with 2 agreeing replicas. After the restart all 4 states match again, and `bft_state_transfers_total` > 0 on the restarted replica. |
| A.4 Primary crash, then equivocating primary | The replica next in line is restarted with `BFT_BYZANTINE_MODE=equivocate` (its start-up line says so). Once it has caught up, the primary is killed. | A write succeeds after the view changes. The equivocator's own log shows `[BYZANTINE] ... equivocating at view=... (real=..., conflicting=...)`. The `view_change` events suspect first the crashed primary, then the equivocator. An honest replica is primary in the new view. Both replicas are restored and all 4 converge. |
| A.5 Tampering replica | A backup is restarted with `BFT_BYZANTINE_MODE=tamper`. Once it has caught up, readings are written until one of its replies has been caught disagreeing (3 to 6 writes), then it is restored to honest code. | Each write returns the true temperature, with the tamperer in `divergent_replicas` or absent, never in `agreeing_replicas`. The status table shows the 3 honest replicas with one state digest and the tamperer with another (its stored values were altered). `divergent_reply` events name it, and analytics agrees without it. After the restore, a `state_repair` event shows the replica found its own state wrong at a checkpoint and repaired it. |
| A.6 Beyond the threshold | 2 replicas are killed (f + 1). | The write fails (no `HTTP 200`, the gateway answers 503/504), and analytics refuses to answer. Nothing wrong is accepted; the system stops instead (safety over liveness). After the restart writes commit again, all 4 converge, and a replica is located by its ID through the registry. |

### Part B: Moving Target Defense (fault 2)

On screen: the threat (an attacker maps the internet-facing gateway once and then attacks that
address), why it matters (a static endpoint keeps reconnaissance valid forever), the mechanism
(random member and port, proactive and reactive rotations, signed registry entries, sensors that
re-resolve, decoys, diversified builds), and why it works (the attacker's knowledge expires at
every rotation, while legitimate clients learn the new address through a channel the attacker
cannot use).

| Scene | What happens | Evidence on screen |
| :--- | :--- | :--- |
| B.1 Registry hardening | `attacker -mode rogue-register`: unsigned and forged registrations, case bypass, replica hijack, deregistration with the Project 1 admin token. | Every `ROGUE ...=403`. The signed lookup still returns exactly one entry, the controller's. `REGISTRY_EVENT type=rogue_register` lines in the registry log. |
| B.2 Rotation under traffic | 2 manual rotations while the sensor sends one reading per second. | Each rotation prints old and new URL, member, variant and `duration_ms` (about 100 ms). The old endpoint answers `HTTP 200` during the overlap. The sensor's `readings_lost` does not change and its `ingest_url` follows the gateway. `pgrep` shows one ingestion instance plus the decoys. |
| B.3 Decoys | A request to a retired endpoint; the decoy log; the controller's decoy list. | `HTTP/1.1 410 Gone` with `{"error":"gone",...}`, then an `MTD_DECOY_HIT` line with `src=`, `endpoint=`, `retired_secs=`. `/status` lists the decoys, and the active port is never one of them. |
| B.4 Reconnaissance | `attacker -mode mtd-recon`: ask the registry, then scan 40001 ports. | `RECON_REGISTRY_STATUS=403`, then `RECON_FOUND url=...` (the active gateway) and `RECON_SCAN_SECONDS`. |
| B.5 Stale attack | `attacker -mode mtd-stale` scans once and floods what it found. The gateway rotates 5 s later. | The attacker's own timeline: `answered` until the rotation (mostly `rejected`, because the rate limiter answers 429), then the `decoy` column takes over and `STALE_RESULT=target_lost`. The decoy log has the attack with `device=attacker-bot-01` and the seconds since retirement. |
| B.6 Reactive triggers | Controller API without a token; an Alertmanager alert on the active endpoint; the same alert again; Wazuh alerts. | `HTTP 401`, then `rotating`. The gateway moves, and the repeated alert is `ignored` (it names a retired endpoint: the attacker is on a stale address). Wazuh rule 100105 is `ignored` (not a trigger), rule 100100 on the active member is `rotating`, and a second one within the cooldown is `suppressed`. |
| B.7 Diversification | The variant manifest; 2 rotations with the new instance's `/health`; the gadget analysis. | 3 members, 3 SHA-256 hashes. Each new instance reports the `build_variant` the controller announced. Gadget survival: `same_address` 1 between identical builds and 0 between variants, while `anywhere` stays at 0.76-0.82 (the code is the same; only its layout moved). |
| B.8 Audit trail | Trigger counts and the last `MTD_ROTATION` lines of the event log. | `initial`, `manual`, `prometheus`, `wazuh`, and usually `proactive` (timer) rotations, each with old and new endpoint and FQSN. |

### Part C: Project 1 defenses on the moving gateway

| Scene | What happens | Evidence on screen |
| :--- | :--- | :--- |
| C.1 | `/health` of the current instance. | Every defense flag is `true` on an instance the controller started minutes after the first one. |
| C.2 MitM | Body changed after signing; signed 60 s ago; no signature. | Three `HTTP 401` answers, each naming its cause (`signature mismatch`, `timestamp drift exceeded`, `missing X-Signature-Timestamp`). |
| C.3 Shellshock | `User-Agent: () { :; }; /bin/cat /etc/passwd`. | `HTTP 403`, and the access log line Wazuh rule 100100 reads. |
| C.4 Data poisoning | Signed reading from `malicious-bot-99`; signed reading of 999.9. | `HTTP 403` (blocklist), `HTTP 422` (bounds). |
| C.5 DoS | `attacker -mode flood` for 3 s; a 2 MB body. | About 98% `Throttled (429)`; `HTTP 400` with `Payload exceeds maximum allowed size`. |

### Part D: monitoring, SIEM and FCAPS

| Scene | What happens | Evidence on screen |
| :--- | :--- | :--- |
| D.1 Prometheus | Metrics of the controller, a replica and the health exporter. | `mtd_rotations_total` per trigger, `mtd_decoys_active`, `bft_view`, `bft_view_changes_total`, `service_health{...}` with location labels. |
| D.2 Wazuh | `check_monitoring.py --alerts-only` replays this run's logs through the project's decoders and rules. | One row per rule: level, number of alerts, active response, and the last alert with its fields. Examples: 100201 (forged message), 100204/100205 (divergent replica), 100206 (state repair), 100207/100208 (view changes), 100209 (quorum loss), 100302 (reactive rotation), 100310/100311 (decoy hits, alert only), 100100/100104/100106 (Project 1, with `firewall-drop,mtd-rotate`). |
| D.3 FCAPS | `fcaps_event_correlator.py` over metrics, access logs, BFT and MTD events and decoy hits. | The 5 stages. Stage 3 lists the incidents (`BFT_BYZANTINE_REPLICA`, `BFT_PRIMARY_FAILURE`, `BFT_QUORUM_LOSS`, `BFT_FORGED_CONSENSUS_MESSAGES`, `ROGUE_REGISTRY_WRITE`, `MTD_STALE_RECONNAISSANCE`, `MTD_REACTIVE_ROTATION`, ...). Stage 4 lists actions marked AUTOMATIC, RECOMMENDED or COMPLETED. Stage 5 shows 4/4 replicas consistent and a healthy gateway. |
| D.4 Decoy lifetime | Waits for the first decoy to expire. | `HTTP 000` (connection refused) on the first retired endpoint, and its `MTD_DECOY_STOPPED ... reason=expired` line. |

The summary at the end counts the checks per part. The exit code is 0 only when every check
passed.

---

## 3. Known quirks (visible in the video)

- **One source address for everyone.** All local clients share `127.0.0.1`: the sensor, the
  demo client and the attacker. The gateway's per-IP rate limit (5 requests/s) therefore also
  throttles the sensor during the stale attack (B.5) and the flood (C.5). This is why most of
  the stale attacker's `answered` requests are `rejected` (429) before the rotation. On the
  deployment every container has its own address.
- **Proactive rotations run in the background.** The timer (60 +/- 20 s) keeps rotating during
  the demo. B.8 usually shows one or two `proactive` rotations, and the endpoint printed in one
  scene may already have moved by the next. Scenes look up the current endpoint when they need it.
- **Writes during a view change.** In A.4 and A.6, the first writes after a failure can time
  out (`HTTP 504`) until the view change or the restart completes. The script retries silently
  before the write it shows.
- **Location labels of the Project 1 exporter.** The health exporter keeps the static Project 1
  labels for some services (for example `logical_env="incus:ssle-analytics"`), while the
  replicas and the gateway register their real local environment (`local:storage-r1`,
  `local:ingestion-p2`).
- **Wazuh is emulated locally.** Scene D.2 uses the project's own emulator of the decoders and
  rules. `firewall-drop` and the real Wazuh manager only exist on the Incus deployment (section
  4). The list of rules the active responses fire on is read from `monitoring/wazuh/ossec.conf`.
- **Base images.** Local processes have no base image, so the alternation of Ubuntu and Debian
  pool members (build diversification) only exists on the deployment. Locally only the binary
  variants differ.

---

## 4. The Incus deployment (Prometheus and Wazuh reacting)

`run.sh` is local only. To show the real Prometheus and Wazuh react:

```bash
./build_binaries.sh
./deploy.sh                    # registry, 4 replicas, 3 pool members, controller, Prometheus, Wazuh
                               # ends with the addresses of the dashboards and logs
```

What to open:

| What | Where |
| :--- | :--- |
| Prometheus alerts and graphs | `http://<prometheus-container IP>:9090/alerts`, e.g. graph `mtd_rotations_total` and `bft_view` |
| Prometheus targets (replicas, controller, the current gateway through `/sd`) | `http://<prometheus-container IP>:9090/classic/targets` |
| Wazuh alerts | `incus exec wazuh-container -- tail -f /var/ossec/logs/alerts/alerts.log` |
| Active responses on a pool member | `incus exec ssle-ingestion-p1 -- tail -f /var/ossec/logs/active-responses.log` |
| MTD controller | `curl -H "Authorization: Bearer $(cat .mtd_state/trigger_token)" http://<host bridge IP>:7070/status` |
| Rotation events | `tail -f .mtd_state/mtd_events.log` (path printed by `deploy.sh`) |

Scenarios that only the deployment shows:

1. **Shellshock leading to firewall-drop and a rotation.** Find the gateway with a signed
   lookup, then send the probe from another container:
   `python3 scripts/demo_client.py --key ssle-demo-shared-secret-key-32b ingest --url <gateway URL> --user-agent '() { :; }; /bin/cat /etc/passwd'`.
   Wazuh rule 100100 fires, firewall-drop blocks the source on every pool member
   (`location all`), and the mtd-rotate active response moves the gateway (`trigger=wazuh` in
   the event log).
2. **A Prometheus alert leading to a rotation.** A flood on the gateway (`./bin/attacker -mode
   flood -target <gateway URL> -duration 60`) raises the ingestion flood alert. Alertmanager
   calls the controller (`trigger=prometheus`).
3. **A Byzantine replica on the dashboards.** Restart one replica container with
   `BFT_BYZANTINE_MODE=tamper` and watch rules 100204/100205 and the `bft_*` graphs.
4. **Decoys.** After a rotation, `curl` the old endpoint: rule 100310, then 100311 after 10 hits
   from one address within 60 s. Neither fires an active response.

A script that runs the `run.sh` scenarios against the deployment itself (`run_on_deploy.sh`) is
still to do (see `TODO.md`).

Teardown:

```bash
./cleanup.sh
```

---

## 5. Troubleshooting

| Symptom | Cause and fix |
| :--- | :--- |
| `The system did not start` | A port is held by a process `fuser` could not kill, or a binary failed. See the service logs in `/tmp/ssle_live_demo/*.log`. |
| A `CHECK FAIL` | The output above it is the evidence. The full output is in `/tmp/ssle_live_demo/outputs/NNN.txt`, and the summary lists every failed check. Re-run: the scenes do not depend on a previous run. |
| B.7 skipped | The variants could not be built (`/tmp/ssle_live_demo/variants_build.log`). Run `scripts/build_ingestion_variants.sh -o ./bin/ingestion_variants -m p1,p2,p3`. |
| The run is too long for the video | `DEMO_PAUSE_SECS=0` and `MTD_DECOY_SECS=60`. D.4 waits until the first decoy expires, so the decoy lifetime sets most of the waiting at the end. |

Measured on the development machine with `./run.sh --auto`: 177 s with the default settings,
of which about 60 s are the 2 s pauses. D.4 waits until the first decoy expires, between 0 and
`MTD_DECOY_SECS` seconds depending on when the first rotation happened.
