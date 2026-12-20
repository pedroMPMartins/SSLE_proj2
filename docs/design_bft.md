# SSLE Project 2: Byzantine Fault Tolerant Storage - Design

**Fault tolerated:** Distributed consensus - Byzantine Fault Tolerance (BFT)
**Protected component:** telemetry storage (`cmd/storage` in Project 1)
**Status:** design agreed, already implemented


## 1. Goal

In Project 1, all telemetry is written to one storage service, and analytics reads the same SQLite file directly. A single compromised storage node can therefore silently alter, drop or invent readings, and every downstream consumer (analytics, dashboards, the report) believes it.

Project 2 replaces this single node with `n = 3f + 1` storage replicas that agree on the order and content of every write using a simplified PBFT protocol (Castro and Liskov, 1999). The system keeps returning correct results as long as at most `f` replicas are faulty in arbitrary (Byzantine) ways.

Default deployment: `n = 4`, `f = 1`. The evaluation also runs `n = 7, 10` (`f = 2, 3`).


## 2. Threat model

### 2.1 System model

- `n = 3f + 1` replicas `r1 .. rn`, each in its own Incus container with its own SQLite database.
- Network: partially synchronous. Messages may be delayed, dropped, duplicated or reordered, but delays are eventually bounded.
  - **Safety** (all correct replicas execute the same writes in the same order) holds under any network behavior.
  - **Liveness** (requests eventually commit) requires the eventual delay bound, and is driven by timeouts.

### 2.2 Attacker capabilities

The attacker can:

- Fully control up to `f` replicas, which may collude. A controlled replica can:
  - tamper with stored values or with the replies it returns;
  - equivocate when it is the primary (send different orderings or requests to different backups);
  - stay silent or crash;
  - send malformed, replayed or forged consensus messages (claiming to be another replica).
- Observe, delay, drop, replay and inject messages on the replica network, from a compromised replica or from an external host (`cmd/attacker`).

The attacker cannot:

- Break Ed25519 or SHA-256, or obtain the private key of a correct replica.
- Control more than `f` replicas. Exceeding this threshold is evaluated explicitly (section 9) to show where the guarantee ends.

### 2.3 Trusted components and assumptions

- **Key generation and distribution** at deploy time (run on the host, keys pushed into each container).
- **Static membership configuration**: the list of replica IDs, URLs and public keys. Membership is never read from the registry. Replicas still register in the registry with FQSN names, but only for discovery and incident localization.
- **Ingestion** as the BFT client. A compromised ingestion can submit well-signed but bogus readings. This is outside the BFT fault model: ingestion is protected by the Project 1 defenses (sensor HMAC, input validation) and by MTD (see `docs/design_mtd.md`).
- **Analytics** as a reading client. It verifies replies itself, so it does not trust any single replica.
- The host VM and the Incus daemon.

### 2.4 Fault threshold

`f = floor((n - 1) / 3)`. Quorums used below:

| Quorum | Size | Purpose |
|---|---|---|
| Prepared / committed / view change / stable checkpoint | `2f + 1` | Any two quorums intersect in at least one correct replica |
| Client reply acceptance | `f + 1` matching | At least one correct replica vouches for the result |


## 3. Architecture

```
temperature --HMAC--> ingestion --signed REQUEST--> r1 (primary in view 0)
                                                    r2 \
                                                    r3  > PRE-PREPARE / PREPARE / COMMIT (signed, all-to-all)
                                                    r4 /
                      ingestion <--signed REPLY---- all replicas  (accepts f+1 matching)

analytics --status / snapshot query--> all replicas  (accepts f+1 matching)
```

- **Replicas.** Each replica runs the storage service in BFT mode with its own database (`/var/lib/ssle/replica.db` inside the container). The shared host directory and the `shared-db` disk device are removed from storage and analytics in `deploy.sh`.
- **Shared library.** A new package `internal/bft` holds message types, canonical encoding, signing and verification, quorum tracking, and the client library used by ingestion (writes) and analytics (reads).
- **Naming.** Replicas register with kind `storage-replica` and their replica ID as instance ID, for example `pt-aveiro.lab-ssle.vm-node-1.incus:ssle-storage-r1.r1.storage-replica`. A replica reported as faulty (equivocation, tampered reply, forged message) can be located immediately through `/services/locate/r1`.
- **Transport.** HTTP (JSON) between replicas on `POST /bft/message`, behind the existing DoS middleware, access logging and hardened server.


## 4. Authentication and key management

- Every replica, and the ingestion client, has an **Ed25519 keypair** (Go standard library `crypto/ed25519`).
- A key-generation step (new script, run on the host by `deploy.sh`) produces:
  - one private key per replica and one for ingestion, each pushed only to its own container;
  - `bft_config.json`, holding `n`, `f`, and for each replica its ID, URL and public key, plus the ingestion public key. This file is the static membership and is pushed to every replica, to ingestion and to analytics.
- Every message is signed over the SHA-256 hash of its canonical encoding, which is the message without its signature field and with a fixed field order.
- Signatures can be verified by anyone, so a forged message is rejected and logged, and an equivocating primary leaves **transferable evidence**: two signed PRE-PREPAREs for the same `(view, seq)` with different digests.
- Left out: key rotation and revocation, and storing keys in hardware.


## 5. Normal-case protocol (writes)

Replicated state: the ordered log of telemetry writes and the table built by executing them.

1. **Request.** Ingestion verifies the sensor reading as in Project 1 (HMAC, bounds, blocklist), then builds
   `REQUEST{op: store(device_id, temperature, timestamp), client_id, client_seq, sig_client}`.
   - `timestamp` is taken from the signed request, never from a replica's clock, so execution is deterministic.
   - `client_seq` increases strictly, so replayed requests can be detected.

   Ingestion sends the request to **all** replicas. Backups start a timer for it (section 6) and forward it to the primary.
2. **Pre-prepare.** The primary of view `v` (`primary = v mod n`) assigns sequence number `s` and broadcasts `PRE-PREPARE{v, s, d = H(request), request}`.
   A backup accepts it only if all of these hold:
   - the signature is valid and comes from the primary of `v`;
   - the backup is in view `v`;
   - `s` is within the watermarks `[h, h + L]`;
   - it has no other PRE-PREPARE for `(v, s)` with a different digest;
   - the client signature is valid;
   - `client_seq` is greater than the last one executed for that client.
3. **Prepare.** Each backup broadcasts `PREPARE{v, s, d, i}`. A replica is *prepared* for `(v, s, d)` once it holds the PRE-PREPARE plus `2f` matching PREPAREs from distinct replicas.
4. **Commit.** A prepared replica broadcasts `COMMIT{v, s, d, i}`. The request is *committed-local* once `2f + 1` matching COMMITs are collected.
5. **Execute.** Requests are executed strictly in sequence order:
   - insert the row `(seq = s, device_id, temperature, timestamp, request_digest = d)`;
   - extend the state hash chain `state_s = H(state_{s-1} || d)`.
6. **Reply.** Each replica sends `REPLY{v, client_seq, seq, result, state_s, i, sig}` to ingestion. Ingestion accepts the result once it has `f + 1` replies with the same `(client_seq, seq, result, state_s)`. If that does not happen before the client timeout, ingestion retransmits to all replicas. Replicas answer duplicates from a per-client reply cache.

**Equivocation detection.** A backup that receives two validly signed PRE-PREPAREs for the same `(v, s)` with different digests:

- stores both as proof;
- emits a `BFT_EQUIVOCATION` log event naming the primary's FQSN;
- immediately starts a view change.

**Cost.** One write takes `O(n^2)` messages (the PREPARE and COMMIT phases are all-to-all) and `O(n^2)` signature verifications across the cluster.


## 6. View change (simplified)

- **Trigger.** A backup starts a timer `T_vc` when it learns of a request it has not executed. If the timer expires, or equivocation is detected, the backup stops accepting normal-case messages for `v` and broadcasts
  `VIEW-CHANGE{v + 1, stable checkpoint (s_c, proof of 2f+1 signed CHECKPOINTs), P, i, sig}`,
  where `P` holds every prepared certificate (PRE-PREPARE plus `2f` PREPAREs) for `s > s_c`.
- **New view.** The new primary `(v + 1) mod n` collects `2f + 1` valid VIEW-CHANGEs and broadcasts `NEW-VIEW{v + 1, V, O}`:
  - `V` is the set of VIEW-CHANGEs it used;
  - `O` holds one PRE-PREPARE for every sequence number between the highest stable checkpoint and the highest prepared sequence in `V`. Each reuses the prepared digest if there is one, or a null operation otherwise.
- **Verification.** Backups recompute `O` from `V`, reject the NEW-VIEW if it differs, and otherwise continue with the normal case in `v + 1`.
- **Back-off.** `T_vc` doubles on each consecutive view change without progress, to avoid view-change storms. The default `T_vc` is 2 s and is configurable.

Left out of the full PBFT protocol (stated as limitations in the report):

- request batching;
- MAC authenticators (signatures are used instead, which costs more CPU);
- tentative execution;
- the read-only optimization (reads use snapshots, section 7);
- proactive recovery.

Under an adversarial network, liveness is best-effort.


## 7. Reads for analytics (snapshot reads)

Analytics no longer opens a database. To answer `GET /average`:

1. Analytics calls `GET /bft/status` on every replica and receives signed `{last_executed, state_digest}` replies.
2. It picks `S` = the `(2f + 1)`-th highest reported `last_executed`.
   - At least `2f + 1` replicas claim to have executed `S`, so at least `f + 1` correct replicas really have.
   - A faulty replica that lies about its progress therefore cannot block the read.
3. It calls `GET /bft/query?upto=S&agg=avg` on every replica. Each replica returns a signed `{S, state_S, count, avg}`, computed over rows with `seq <= S` in sequence order and rounded to 2 decimals, so the result is deterministic. A replica that has not yet executed `S` answers "not ready".
4. Analytics accepts once it has `f + 1` identical `(S, state_S, count, avg)` replies. Its response includes `S` and the agreeing replicas. Replicas whose reply differs are logged as `BFT_DIVERGENT_REPLY` with their FQSN.

This costs `O(n)` messages per read and needs no consensus round.


## 8. Checkpoints and state transfer

- **Checkpoints.** Every `K` executed requests (default `K = 50`), each replica broadcasts `CHECKPOINT{s, state_s, i, sig}`. When `2f + 1` matching CHECKPOINTs arrive, the checkpoint becomes *stable*:
  - the message log up to `s` is discarded;
  - the low watermark becomes `h = s`;
  - the high watermark is `h + L`, with `L = 2K`.
- **State transfer.** A replica that is behind requests the committed entries `(seq, request)` for the missing range from a peer (`GET /bft/state?from=x&to=s`). A replica knows it is behind when it sees a stable checkpoint above its last executed sequence, or receives messages above its high watermark.
  - It replays those entries and checks that the resulting hash chain equals the digest of the stable checkpoint, which `2f + 1` replicas signed.
  - If the check fails, it discards the data and tries the next peer. A faulty peer can therefore delay the transfer but cannot corrupt it.
- **Crash recovery.** On restart, a replica reloads `last_executed`, `state_digest` and its current view from its database, then catches up through state transfer. The message log in memory is not persisted; losing it is safe because consensus never needs it after a stable checkpoint.


## 9. Byzantine behaviors used for validation

A replica can be started with `BFT_BYZANTINE_MODE`:

| Mode | Behavior | Expected outcome with `f = 1` |
|---|---|---|
| `tamper` | Stores and returns altered temperatures | Its replies never reach `f + 1`; it is flagged as divergent; results stay correct |
| `equivocate` | When primary, sends conflicting PRE-PREPAREs to different backups | Detected with signed proof; view change; the new primary continues |
| `silent` | Drops all messages | When primary: a view change. When backup: no effect (`2f + 1` correct replicas remain) |
| `forge` | Sends messages with bad signatures or another replica's ID | Rejected and counted in `bft_rejected_messages_total` |

`cmd/attacker` gets a mode that injects forged consensus messages from outside the replica set.

**Beyond the threshold.** With `f + 1 = 2` colluding `tamper` replicas that return the same wrong value, a client can collect `f + 1` matching wrong replies and accept them. This demonstrates that the guarantee holds only up to `f` faults.


## 10. Observability (integration with Project 1)

- `GET /metrics` on each replica (Prometheus text format):
  - `bft_view`
  - `bft_last_executed_seq`
  - `bft_stable_checkpoint_seq`
  - `bft_view_changes_total`
  - `bft_rejected_messages_total{reason}`
  - `bft_equivocations_detected_total`
  - `bft_state_transfers_total`
  - `bft_messages_sent_total{type}` and `bft_messages_received_total{type}` (protocol messages per type, one per recipient: they measure the `O(n^2)` cost, see section 12)
- Structured `BFT_EVENT` log lines (forged message, equivocation, divergent reply, view change, state transfer). Each names the replica FQSN so Wazuh can raise alerts, and the registry's `/services/locate` resolves the source.

### 10.1 Monitoring and SIEM integration (implemented in phase 4)

- **Event file.** With `BFT_EVENT_LOG` set, the replicas and the BFT clients (ingestion, analytics) also append every event to a file (`/var/log/ssle/bft_events.log` in the deployment), one line per event, starting with the tag so the Wazuh pre-decoder keeps it intact:
  `[BFT_EVENT] ts=<UTC RFC 3339> type=<event> replica=<id> fqsn=<FQSN> <fields>`.
  The Wazuh agents of the replicas, the ingestion pool members and analytics read it.
- **Prometheus.** Job `bft_storage` scrapes every replica; `deploy.sh` writes the targets to `/etc/prometheus/bft_targets.json`, so `n` follows `BFT_REPLICAS`. The alerts (`ssle_bft_storage_alerts`) derive `n` and `f = floor((n - 1) / 3)` from the number of targets:

  | Alert | Fires when |
  |---|---|
  | `BFTReplicaDown` | a replica does not answer its scrape for 15 s (tolerated) |
  | `BFTQuorumLost` | more than `f` replicas are down for 10 s |
  | `BFTReplicaLagging` | a replica is more than 10 requests behind the most advanced one for 30 s (divergence) |
  | `BFTViewDisagreement` | a replica stays in an older view than the others for 30 s (divergence) |
  | `BFTStateDivergence` | a replica repaired a state that disagreed with a stable checkpoint |
  | `BFTForgedMessages` | messages or requests failed signature verification (bad signature, unknown sender) |
  | `BFTProtocolViolation` | correctly signed messages broke the protocol (conflicting prepare or commit, invalid new view, ...) |
  | `BFTEquivocatingPrimary` | a primary equivocated |
  | `BFTViewChangeStorm` | a replica started more than 3 view changes in 5 minutes |
  | `BFTViewChangeStuck` | a view change has not completed for 30 s |

  None of them carries `service="ingestion"`, so Alertmanager never sends them to the MTD controller. Unit tests: `monitoring/prometheus_alerts_test.yml`.
- **Wazuh** (decoder `ssle-bft-event`, alert-only rules; they never fire an active response, because BFT already tolerates the fault and blocking a misattributed replica IP could cost the quorum):

  | Rule | Level | Event |
  |---|---|---|
  | 100200 | 3 | base rule for every BFT event |
  | 100201 | 12 | forged consensus message (signature does not verify for the claimed sender) |
  | 100202 | 8 | correctly signed message that breaks the protocol |
  | 100203 | 13 | equivocating primary |
  | 100204 | 10 | a replica's reply disagreed with the `f + 1` quorum (faulty replica) |
  | 100205 | 12 | the same replica diverged 3 times in 120 s |
  | 100206 | 10 | state divergence or repair |
  | 100207 | 7 | view change (a replica suspects the primary) |
  | 100208 | 11 | the same replica started 3 view changes in 300 s |
  | 100209 | 12 | no `f + 1` matching replies (quorum unavailable) |
  | 100210 | 10 | `POST /bft/message` refused with 403 (access log, gives the source IP) |
  | 100211 | 10 | `POST /bft/request` or `/bft/forward` refused with 403 (forged client request) |
  | 100212 | 12 | message from an identity outside the replica set |
  | 100213 | 8 | invalid state transfer rejected |
  | 100214 | 3 | recovery and view progress (new view, state transfer, timeouts) |
- **Correlation.** `scripts/fcaps_event_correlator.py` reads the replica metrics, the event files and the replica access log, names the suspected Byzantine replicas (divergent replies, own state repair, protocol violations, equivocation), localizes them through the registry, compares their number with `f`, and lists the automatic responses (outvoting, state repair, view change) and the recommended ones (reimage the replica).


## 11. Implementation decisions

1. BFT is a **mode of `cmd/storage`** (enabled through environment configuration), not a separate service. The replica logic lives in `internal/bft`, and `cmd/storage` wires it in when BFT mode is on.
2. `run.sh` and `test_runner.sh` **start 4 local replicas** on separate ports (`n = 4`, `f = 1`), so every local stage, the Project 1 ones included, runs against the replicated storage.
3. **Membership and keys** are generated by `cmd/bft_keygen` (`bft_config.json` with every public key, plus one `<id>.key` file per member). The configuration is static and never read from the registry. `deploy.sh` generates it in a temporary directory that is removed on exit, and pushes each private key only to its own container. Analytics is a read-only client and receives no private key.
4. **Rate limiting.** The replica-to-replica endpoints (`/bft/message`, `/bft/forward`, `/bft/state`, `/bft/checkpoint`, `/bft/status`) are exempt from the per-IP rate limiter, because throttling consensus traffic would let a flood from a third party slow down or stall the protocol. These endpoints still go through the Shellshock filter and the body size clamp, and every message is signature-checked. The client-facing endpoints (`/bft/request`, `/bft/query`) keep the Project 1 rate limiter.
5. **The state digest covers the stored values.** The hash chain is `state_s = H(state_{s-1} || d || result || stored_value)`. A replica that stores altered values therefore diverges from the stable checkpoints, not only from the replies.
6. **Self-repair.** A correct replica whose own state disagrees with a stable checkpoint signed by `2f + 1` replicas (for example, one that was compromised and then restored to honest code with its old database) discards its executed log and telemetry table and rebuilds them through state transfer. It does the same when `f + 1` peers serve entries that do not reproduce the checkpoint from its own state. Repairs are logged as `state_repair` events and counted in `bft_state_repairs_total`.
7. **Votes for already executed sequence numbers.** When a new view re-proposes a sequence number a replica has already executed, the replica still sends PREPARE and COMMIT, provided the digest matches the request it executed. It never executes the request twice. Without this, a lagging replica could not gather `2f + 1` votes for a full watermark window, and the cluster could livelock in repeated view changes.
8. **Retransmissions are throttled.** The client sends every request to all `n` replicas and each backup forwards it to the primary, so near-simultaneous copies of one request reach the primary. Before phase 5, each copy that arrived before the commit made the primary re-broadcast its PRE-PREPARE, and each duplicate PRE-PREPARE made the backups re-broadcast their PREPARE and COMMIT. The benchmark measured 72 messages per write instead of `2n(n - 1) = 24` at `n = 4`, and 403 instead of 84 at `n = 7`, where throughput fell to 16 writes/s. A replica now resends its votes for an entry only if it last sent them more than `BFT_RETRANSMIT_MS` ago (default 500 ms). A client retry after a real message loss arrives later than that and is still answered. With the throttle, the measured cost matches the model (24.2 and 84.6 messages per write, checkpoints included), and throughput at `n = 7` with one client rose from 16 to 68 writes/s.
9. **Known limitations.**
   - A restarted replica that is behind catches up through state transfer only up to the latest stable checkpoint. The requests after it are recovered when the next checkpoint becomes stable, or when they are re-proposed in a new view.
   - The ingestion gateway gives up on a write after 4.5 s and answers HTTP 504, but the request can still commit later. A retry is deduplicated by its request digest, so it is not stored twice.
   - Peer endpoints accept bodies up to the default 1 MiB clamp. With the default `K = 50`, a NEW-VIEW for a full window stays below that, but a much larger `K` would need a higher `MAX_PAYLOAD_BYTES`.


## 12. Evaluation (phase 5)

`scripts/run_bft_benchmark.sh` (part of `scripts/run_evaluation.sh`) measures the replica set with `cmd/bft_bench`, which uses the `internal/bft` client directly (signed requests, `f + 1` matching replies) and bypasses the ingestion gateway and its per-IP rate limit. Results go to `results/csv/` and `results/figures/`.

- **Effectiveness** (`n = 4`, 300 sequential writes, a snapshot read every 10 writes). Each operation is classified as correct, wrong (`f + 1` replicas agreed on a false result), failed (no `f + 1` matching replies in time) or not attempted (after 5 consecutive failures the replica set is considered stalled). Scenarios: no fault; one `tamper`, `silent` (primary), `equivocate` (primary) or `forge` replica; and beyond the threshold, 2 `tamper`, 1 `tamper` + 1 `silent` and 2 `silent`.
- **Scalability.** Closed-loop write load for `n = 4, 7, 10` (`f = 1, 2, 3`) with 1, 8 and 32 concurrent clients, 3 repetitions of 20 s. The output is throughput, latency percentiles and protocol messages per committed write (from `bft_messages_sent_total`), compared with the normal-case model `2n(n - 1)`.
- **Baseline.** `scripts/run_scalability_benchmark.sh` section 3 compares the BFT storage (`n = 4`) with the Project 1 single-node storage under the same load. The single node answers HTTP 500 (`SQLITE_BUSY`) to most writes as soon as more than one client writes concurrently, while the replica executes requests sequentially.
- All replicas run on one host, so they share its CPU and disk: absolute numbers are single-host figures, and the trends with `n` are what the evaluation compares.
- **Storage medium.** The replica databases are on tmpfs (`/dev/shm`) by default. On disk, the 4 replicas' synchronous SQLite commits (rollback journal, one sync per executed write) share one disk. On the development laptop (ext4, 90% full NVMe) throughput fell from about 110 to 27 writes/s within a few minutes, with p95 rising from 15 to 180 ms. The same load on tmpfs stayed at about 180 writes/s with p95 around 7 ms. Disk-backed numbers therefore measure that disk rather than the protocol. One extra point (`n = 4`, 1 and 8 clients, `storage = disk` in `bft_scalability.csv`) shows the cost of durable commits separately.
- **Connection reuse.** Replicas and clients use a dedicated HTTP transport (`NewPeerTransport`, 64 idle connections per host instead of Go's default 2). Bursts of concurrent protocol messages no longer reopen connections, and the sockets left in `TIME_WAIT` during a benchmark halved.
