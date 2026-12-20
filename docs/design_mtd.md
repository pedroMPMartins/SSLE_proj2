# SSLE Project 2: Moving Target Defense on the Ingestion Gateway - Design

**Fault tolerated:** Diversification - Moving Target Defense (MTD)
**Protected component:** ingestion gateway (`cmd/ingestion`), the only internet-facing service
**Status:** design agreed, implemented (see section 11 for the implementation decisions)


## 1. Goal

In Project 1, the ingestion gateway lives at one fixed address (`ssle-ingestion.incus:5001`). An attacker scans once and can then attack that address at leisure: flood it, try exploits, or keep probing until something works.

Project 2 makes the gateway a moving target. Its network endpoint (container IP and port) changes:

- periodically, at randomized times;
- immediately, when Prometheus or Wazuh detects an attack.

Legitimate clients follow the endpoint through the registry. An attacker's reconnaissance goes stale, and every attack must start again with a fresh scan.


## 2. Threat model

### 2.1 Attacker capabilities

The attacker is an external host on the network that reaches the ingestion pool. The attacker can:

- scan IP ranges and port ranges to find the gateway;
- once it is found, attack it with the Project 1 attacks (flood/DDoS, Shellshock, malicious-IP traffic, tampered payloads);
- re-scan periodically; each scan costs time proportional to the address space;
- query the registry without credentials.

The attacker cannot:

- compromise the MTD controller, the registry, or the Incus host;
- obtain the sensors' HMAC key or the controller's Ed25519 key.

### 2.2 Trusted components

- **MTD controller**: decides and performs rotations.
- **Registry**: holds the current endpoint. Its integrity is protected by signed writes (section 6).
- **Incus host**, and the **Prometheus / Alertmanager / Wazuh** detection pipeline.
- **Sensors**: they share the HMAC key that also authorizes discovery. A compromised sensor can always find the current endpoint. That case is out of scope here; it is covered by the Project 1 defenses (rate limiting, validation, blocklist).

### 2.3 Threshold

MTD has no replica threshold `f`. The equivalent parameter is the **exposure window**: an attack succeeds only if

`time to find the endpoint + time to exploit it < remaining lifetime of the endpoint`

The lifetime is bounded by the rotation period `T` (proactive). After a detected attack it is cut short (reactive). The evaluation measures attack success rate as a function of `T`.


## 3. Architecture

```
            +----------------- MTD controller (host) ----------------+
            |  proactive timer (T +/- J)                             |
            |  POST /trigger/alertmanager  <-- Prometheus Alertmanager
            |  POST /trigger/wazuh         <-- Wazuh active response |
            |  POST /rotate (manual, demo)                           |
            +---+--------------------------------------------+-------+
                | incus exec: start / stop ingestion         | signed register / deregister
                v                                            v
   ssle-ingestion-p1 / p2 / p3 (pool)                    registry
                ^                                            ^
                |  POST /ingest (HMAC)                       |  signed discovery (HMAC)
            temperature sensors  ----------------------------+
```

- **Pool.** `deploy.sh` creates `N` ingestion containers (`ssle-ingestion-p1 .. pN`, default `N = 3`). They are created ahead of time, each has its own IP, and each runs a Wazuh agent. At any time exactly one is *active*, at most one is *draining*, and the rest are idle. Every instance starts with the same hardened Project 1 configuration: rate limiting, input validation, Shellshock filter, HMAC verification and access logging.
- **Controller** (`cmd/mtd_controller`). It runs on the host because it needs the Incus CLI, and it has two backends:
  - `incus`: starts ingestion inside a pool container through `incus exec` (a transient systemd unit with the chosen `PORT`);
  - `local`: spawns ingestion processes on `127.0.0.1` with a random port. Only the port moves. This backend is used by `run.sh` and `test_runner.sh`, where Incus is not available.
- **Naming.** Each instance registers as kind `ingestion`, with the pool container as its logical location. Its FQSN therefore tells exactly where it currently runs, for example `pt-aveiro.lab-ssle.vm-node-1.incus:ssle-ingestion-p2.<id>.ingestion`, and an incident on the current endpoint is resolved by `/services/locate`.


## 4. Rotation procedure

Rotations are serialized; only one runs at a time.

1. **Choose a target.** Pick a random pool member different from the active one, and a random free port in the range `MTD_PORT_MIN..MTD_PORT_MAX` (default 20000-60000).
2. **Start.** Start ingestion there with `MTD_MANAGED=true`. With this flag the instance does **not** register itself; the controller does, because only the controller holds the registry key for kind `ingestion`.
3. **Health check.** Poll `GET /health` on the new instance until it reports UP, with a timeout. On failure, stop it, keep the old endpoint, log the failure and retry with another target.
4. **Switch.** In the registry, register the new endpoint and deregister the old one (both signed). From now on, discovery returns only the new endpoint.
5. **Overlap.** For `MTD_OVERLAP_SECS` (default **10 s**), the old instance keeps serving normally, so clients holding a cached endpoint do not lose readings.
6. **Drain and close.** The controller sends SIGTERM to the old instance. The instance stops accepting new connections and finishes in-flight requests within `MTD_DRAIN_SECS` (default **5 s**), using `http.Server.Shutdown`. After that it is killed and the port is closed.
7. **Record.** Log `MTD_ROTATION old=<url/fqsn> new=<url/fqsn> trigger=<proactive|prometheus|wazuh|manual> reason=<alert name or rule id> duration_ms=<...>`, and update the metrics (section 8).
8. **Decoy** (added with section 14). Right after the old instance stops, the controller starts a decoy on the same member and port for `MTD_DECOY_SECS` (default 300 s). It answers 410 Gone and logs who still uses the endpoint. No new instance is placed on a port that a decoy holds.

Ingestion needs one change for this: handle SIGTERM with a graceful `Shutdown` instead of exiting immediately.


## 5. Rotation triggers

### 5.1 Proactive

- After each rotation, the next one is scheduled after a uniformly random delay in `[T - J, T + J]`. Demo defaults are `T = 60 s` and `J = 20 s` (`MTD_INTERVAL_SECS`, `MTD_JITTER_SECS`).
- The jitter makes the next move unpredictable, so an attacker cannot time a re-scan to land right after it.
- Any rotation, reactive ones included, resets the timer.

### 5.2 Reactive (integration with Project 1)

| Source | Signal | Path to the controller |
|---|---|---|
| Prometheus | `VolumetricRequestSurge` (flood / DDoS) | New Alertmanager deployment, webhook receiver to `POST /trigger/alertmanager` |
| Wazuh | 100102, 100106 (flood, repeated 429) | New active-response script on the manager, which calls `POST /trigger/wazuh` |
| Wazuh | 100100 (Shellshock), 100101 (AlienVault blacklisted IP), 100104 (signature tampering / MitM) | Same active-response script |

- Only alerts whose source is an ingestion pool agent or instance trigger a rotation.
- The existing `firewall-drop` active response stays in place. Blocking the offending IP and moving the endpoint are complementary.

**Rotation-storm protection.** An attacker could set off alerts on purpose to force constant rotations, which costs availability. To prevent this:

- reactive triggers are debounced with a cooldown (`MTD_REACTIVE_COOLDOWN_SECS`, default 15 s);
- triggers arriving during a rotation or during the cooldown are logged and coalesced.

**Trigger authentication.** The trigger endpoints require a bearer token (`MTD_TRIGGER_TOKEN`), configured in Alertmanager's `http_config` and in the Wazuh active-response script. `POST /rotate` (manual) requires the same token.


## 6. Registry hardening

MTD is only as strong as the registry. In Project 1 anyone can call `POST /register` (to redirect traffic) or `GET /services/ingestion` (to skip reconnaissance altogether). Both are closed for *protected kinds*.

### 6.1 Signed writes

- For protected kinds (`ingestion`, `storage-replica`), `POST /register` and `DELETE /register/{id}` must carry an **Ed25519 signature** in these headers:
  - `X-Key-Id`
  - `X-Signature-Timestamp`
  - `X-Signature`
- The signature covers the method, path, timestamp and body.
- The registry holds the authorized public key per kind:
  - `ingestion`: the MTD controller's key;
  - `storage-replica`: each replica's own key, from `bft_config.json`.
- A request is rejected if its timestamp is outside the drift window (30 s) or if the same signature was already seen within that window (replay).
- Unauthorized attempts return 403 and produce a log line for a new Wazuh rule (TODO phase 4). This extends the Project 1 rogue-deregistration defense, which protected only DELETE, with a static token.
- Unprotected kinds keep the Project 1 behavior.

### 6.2 Authenticated discovery

- Lookups that would reveal a protected ingestion endpoint must be **HMAC-signed** with the sensors' existing key, reusing `SignPayload` / `VerifyPayload` from `internal/function/crypto.go`. The signed input is `<method> <request URI>`, and the same timestamp drift check applies.
- Covered endpoints:
  - `GET /services/ingestion`;
  - `GET /services` (protected kinds are filtered out of unsigned responses);
  - `GET /services/locate/{query}`, when it resolves to a protected kind.
- Unsigned lookups for protected kinds return 403 and are logged.
- Internal consumers that need the ingestion endpoint (the health and diagnostics exporters) sign their lookups with the same key.


## 7. Legitimate clients

The temperature sensor and the diagnostics exporter:

- cache the endpoint obtained from (signed) discovery;
- **re-resolve** when the cache TTL expires (`INGEST_CACHE_TTL_SECS`, default 8 s). The default is kept below the 10 s overlap, so every client moves to the new endpoint before the old one closes;
- **re-resolve and retry once immediately** on a connection error, a timeout or a 5xx from the cached endpoint. A 410 Gone from the decoy on a retired endpoint (section 14) is handled the same way.

This keeps registry load at roughly one query per client per TTL, and keeps lost readings during a rotation measurable (expected: zero in the normal case). The pinned `INGEST_URL` and `STORAGE_URL` values are removed from `deploy.sh`.


## 8. Observability

- `GET /metrics` on the controller:
  - `mtd_rotations_total{trigger}`
  - `mtd_rotation_duration_seconds`
  - `mtd_rotation_failures_total`
  - `mtd_current_endpoint_age_seconds`
  - `mtd_triggers_suppressed_total` (cooldown or coalesced)
  - `mtd_proactive_interval_seconds` and `mtd_proactive_jitter_seconds` (`T` and `J`)
  - `mtd_decoys_active`, `mtd_decoys_started_total` and `mtd_decoy_failures_total` (section 14)
- `MTD_ROTATION` and `MTD_TRIGGER` log lines for Wazuh, and `MTD_DECOY_HIT` lines from the decoys.
- An alert for an endpoint that has not rotated within its expected interval.

### 8.1 Monitoring and SIEM integration (implemented in phase 4)

- **Event file.** `MTD_EVENT_LOG` lines start with the event name, then a UTC timestamp and the fields, so the Wazuh pre-decoder keeps them intact:
  `MTD_ROTATION ts=<UTC RFC 3339> seq=<n> trigger=<...> reason="..." old=<url> old_fqsn=<...> new=<url> new_fqsn=<...> duration_ms=<...> attempts=<n>`.
  The controller runs on the host, which has no Wazuh agent. `deploy.sh` writes the file to its own directory (`.mtd_state/events/`, which holds no key or token) and attaches that directory read-only to `wazuh-container` at `/var/log/ssle/mtd/`, where the manager reads it.
- **Prometheus** (`ssle_mtd_health_alerts`; none carries `service="ingestion"`, so they never trigger a rotation):

  | Alert | Fires when |
  |---|---|
  | `MTDControllerDown` | the controller does not answer its scrape for 15 s |
  | `MTDEndpointNotRotated` | `T > 0` and the active endpoint is older than `T + J + 30 s` |
  | `MTDRotationFailures` | a rotation attempt failed in the last 5 minutes |
  | `MTDSlowRotation` | the last rotation took more than 5 s (rotation latency) |
  | `MTDReactiveRotationStorm` | more than 5 reactive rotations in 10 minutes |
  | `MTDTriggersSuppressed` | more than 10 triggers suppressed in 5 minutes |
  | `MTDNoActiveGateway` | no active ingestion instance answers its scrape for 20 s |

- **Wazuh** (alert-only rules; the rotation itself is still triggered by rules 100100-100108 through `mtd-rotate`):

  | Rule | Level | Event |
  |---|---|---|
  | 100109 | 10 | unsigned or forged `POST /register` refused (redirect attempt; registry access log) |
  | 100110 | 6 | unsigned lookup of the concealed gateway refused |
  | 100111 | 10 | 5 unsigned lookups from the same IP in 60 s (reconnaissance) |
  | 100300 | 3 | base rule for every controller event |
  | 100301 | 3 | initial, proactive or manual rotation |
  | 100302 | 7 | reactive rotation (Prometheus or Wazuh detection) |
  | 100303 | 10 | rotation attempt failed |
  | 100304 | 5 | trigger suppressed (cooldown or rotation in progress) |
  | 100305 | 10 | 5 suppressed triggers in 60 s (rotation storm attempt) |
  | 100306 | 5 | trigger ignored (alert about an endpoint that is no longer active, or a source that is not the active pool member) |
  | 100307 | 3 | old endpoint retired |
  | 100308 | 3 | trigger accepted, rotation starting |
  | 100309 | 10 | controller API called without a valid token (source IP) |
  | 100310 | 5 | request or connection on a retired endpoint, answered by its decoy (section 14) |
  | 100311 | 10 | 10 decoy hits from the same IP in 60 s (stale reconnaissance in use) |
  | 100312 | 3 | decoy started, stopped or closed |
  | 100313 | 5 | decoy failed to start |
- **Correlation.** `scripts/fcaps_event_correlator.py` links attack detections to reactive rotations, and reports alerts aimed at retired endpoints, rotation failures, late rotations, rotation storms, rejected API calls and rogue registry updates. With the decoy logs it also reports stale reconnaissance (section 14.3).
- **Project 1 defenses on rotated instances.** Every instance starts from the same `ingestion.env` (rate limit, input validation, blocklist, Shellshock filter, HMAC verification, access log), and every pool member runs a Wazuh agent with the `firewall-drop` response bound to `location all`. `test_runner.sh` step 8.7 rotates a gateway with the deployment settings and checks each defense on the new endpoint.


## 9. Validation plan (summary)

- **Effectiveness.** The attacker scans once and keeps attacking the address it found. Measure the attack success rate with and without MTD, and how quickly the reconnaissance goes stale.
- **Cost.** Measure:
  - legitimate readings lost or delayed per rotation;
  - rotation duration;
  - the effect of the rotation period `T`.
- **Scalability.** Measure registry load as the number of clients and rotating services grows.


## 10. Left out (limitations and future work)

- **Build diversification** was first left out (only the network endpoint moved) and was then added as `TODO.md` section 9; see section 13. What it still leaves out is listed there.
- **Detecting stale reconnaissance** (hits on retired endpoints) was first left out: a retired endpoint was a closed port, so a scan of it left no log, and only alerts that still named a retired endpoint were visible (rule 100306). It was then added as `TODO.md` section 10; see section 14.
- **Fast re-scanning.** An attacker who re-scans faster than `T` still finds the gateway; MTD raises the attacker's cost but does not eliminate it.
- **Single active instance.** With one active instance, the controller and the pool are availability bottlenecks. Several active instances behind discovery would be the next step.
- **Compromised sensors.** A compromised sensor can resolve the current endpoint, since it holds the discovery key.


## 11. Implementation decisions

Choices made while implementing the design, where it left room or where the code differs from a literal reading.

- **Code layout.**
  - `cmd/mtd_controller` and `internal/mtd`: the controller, its HTTP API and its backends.
  - `internal/registry`: the registry logic, moved out of `cmd/registry` so it can be unit tested.
  - `internal/function/registry_auth.go`: signing and verification helpers shared by the controller, the replicas and the clients.
- **Backends.**
  - `incus` (deployment): each instance is a transient systemd unit `ssle-ingestion-mtd-<port>` inside a pool container `ssle-ingestion-pN`, started with `systemd-run` and the shared settings in `/etc/ssle/ingestion.env`.
  - `local` (`run.sh`, `test_runner.sh`): child processes on 127.0.0.1. Only the port moves; the pool members are logical names.
- **Rotation.**
  - A new instance must answer `/health` with status UP and its own `service_id` before it is registered.
  - A failed attempt is retried on another member and port, up to three times. If every attempt fails, the current endpoint stays in place.
  - The old instance is deregistered immediately, serves for the overlap window (10 s), and is then stopped with SIGTERM and a 5 s drain.
  - A rotation that starts while an older instance is still draining retires that instance at once, so at most two instances run.
- **Triggers.**
  - Reactive triggers have a 15 s cooldown. Triggers that arrive during a rotation or within the cooldown are suppressed and counted.
  - Alerts about an endpoint that is no longer active (a stale target) are ignored, so an attacker who keeps hitting a retired endpoint cannot cause a rotation storm.
  - The Wazuh trigger accepts rules 100100, 100101, 100102, 100104, 100106 and 100108, and only from the agent of the active pool member.
- **Prometheus signal.**
  - Ingestion exports `ingestion_requests_total{code,path}`.
  - Prometheus finds the moving instances through `http_sd` served by the controller (`/sd`, bearer token).
  - Alert `IngestionRequestFlood`: more than 2 rejected (429) requests/s or more than 30 requests/s for 10 s.
- **Registry protection.**
  - Protected kinds: `ingestion` and `storage-replica`. Kind matching ignores case, so `INGESTION` cannot bypass the check.
  - Storage replicas sign their own registrations with their BFT Ed25519 keys, and a replica key may only write its own entry.
  - The Project 1 admin token no longer deregisters protected entries.
  - An ID owned by one kind cannot be re-registered as another kind.
  - Without a configured key, protected writes are refused (fail closed).
- **Concealed discovery.**
  - Only `ingestion` is concealed. Unsigned lookups of it (by kind, in the catalog, or by locate) are refused or filtered.
  - Every other service stays visible, so the Project 1 location features keep working.
- **Clients.**
  - Clients cache the endpoint for 8 s, less than the overlap window.
  - On a transport error, 502 or 503 they re-resolve and retry once.
  - A 504 from the BFT layer is not retried, because the write may already be ordered and a retry would duplicate it.
- **Attacker.** The attacker runs from the host and is not copied into a gateway container. New modes:
  - `mtd-recon`: unsigned discovery, then a port scan.
  - `mtd-stale`: scan once, then keep attacking the stale endpoint.
  - `rogue-register`: unsigned, case-bypass and forged-signature registry writes.
- **Not done by the controller.**
  - The controller does not manage firewall rules. `deploy.sh` opens the whole rotation port range on the pool members.
  - `cmd/pushgateway_publisher` and some Project 1 helper scripts still assume the fixed `ssle-ingestion:5001` address.


## 12. Evaluation (phase 5)

`scripts/run_mtd_benchmark.sh` (part of `scripts/run_evaluation.sh`) runs the controller (local backend) over the BFT storage (`n = 4`) once per proactive interval `T`: static endpoint (no MTD), then 10, 30, 60 and 120 s. The jitter is `J = T/3`, the ratio of the deployment's `T = 60 s`, `J = 20 s`; overlap (10 s) and drain (5 s) keep their defaults. Each run lasts `max(120 s, 3T)` and measures at the same time:

- **Effectiveness.** Three attackers (`attacker -mode mtd-stale`) scan the gateway's port range and flood the address they found: one scans once, one re-scans every 15 s, one every 60 s. Attack success is the **reach rate**, the fraction of attack requests that reach a live ingestion instance. Any HTTP answer counts, including 401, 403 and 429, and including an old instance that is still draining. A 410 Gone from a decoy (section 14) does not count: the request did not reach the gateway. How fast reconnaissance goes stale is computed from the controller's event log: for each scan time `t`, it checks whether the endpoint active at `t` still serves at `t + age` (`results/csv/mtd_staleness.csv`). The one-shot attacker's timeline is the empirical cross-check.
- **Cost.** Five legitimate sensors (`cmd/mtd_bench -mode client`) each send one signed reading every 200 ms. They use the same code as `cmd/temperature` (`function.SendReading`: signed lookup cached for 8 s, re-resolve and retry once when the endpoint has moved). The run records readings lost and retried, their latency, latency by time since the last rotation (`results/csv/mtd_rotation_impact.csv`) and the rotation time (`duration_ms` of the `MTD_ROTATION` events).
- **Registry load** (`scripts/run_scalability_benchmark.sh` section 4, `cmd/mtd_bench -mode registry-load`). `C = 10, 100, 1000, 5000` sensors each resolve the gateway once per TTL (8 s), and `S = 1, 10, 50` rotating services are re-registered every 30 s (signed register, then signed deregister, as the controller does). The output is the offered load (model `C/TTL + 2S/T` requests per second) against the achieved rate, lookup latency, errors and registry CPU.
- **Storage on tmpfs.** The BFT storage behind the gateway keeps its databases on tmpfs, as in the BFT evaluation (`docs/design_bft.md` section 12), so that slow disk syncs on the shared host do not show up as a cost of rotations.
- **Rate limiting is off** in these runs: attackers and sensors all come from 127.0.0.1, so a shared per-IP token bucket would mix attack and legitimate traffic. The other Project 1 defenses (HMAC, Shellshock filter, input validation) stay on, so unsigned attack requests are answered with 401 and never reach the storage.


## 13. Build diversification (TODO section 9)

Sections 1 to 12 move only the network endpoint. An attacker who rescans finds the new endpoint, and if their exploit works against the code or the userland of one gateway instance, it works against every instance after it, because they are all identical. Build diversification makes the instances different: consecutive endpoints run a different ingestion binary on a different base image, so an exploit tuned to one instance has to be redone after a rotation.

### 13.1 What differs between pool members

- **Binary.** `scripts/build_ingestion_variants.sh` builds one ingestion variant per pool member. The ingestion binary is a static, non-PIE Go executable: its code is loaded at fixed virtual addresses, with no ASLR, so an exploit can hard-code the addresses of the code snippets it chains together (ROP gadgets). Each variant has:
  - a random function layout (`-ldflags=-randlayout=<seed>`): the Go linker shuffles every function of the program, runtime included, so every gadget moves;
  - random filler of random length (0 to 16 KiB) in the read-only data (`-X main.buildPadding`), which moves the data that follows it;
  - a random choice of flags: symbol table stripped or not (`-s -w`), inlining on or off (`-gcflags=all=-l`, which changes the code itself);
  - its own build ID and variant ID (`-buildid`, `-X main.buildVariant`), reported in `/health` as `build_variant`;
  - optionally, garble obfuscation with a random seed on top of the above (section 13.2).
- **Base image.** `deploy.sh` launches the pool members on alternating images (`MTD_POOL_IMAGES`, default `images:ubuntu/22.04,images:debian/12`): with the default pool of 3, `p1` and `p3` run Ubuntu 22.04 and `p2` runs Debian 12. The gateway binary is static, so the userland does not change the gateway's own code, but it changes everything around it that an attacker who gets a foothold, or an exploit of the system software, depends on: bash, glibc, OpenSSL, systemd and the package set.
- **Rotation.** The controller knows the image of each member (`MTD_POOL_IMAGES` labels, which `deploy.sh` reads from `/etc/os-release` of each container). A rotation moves the gateway to a member with another image whenever the pool has one, and always to another member, so both the binary and the userland change on every rotation. With two images this makes the image sequence alternate.
- **Visibility.** The controller reads the variant from the new instance's `/health`. `/status` shows the image and variant of the active and draining endpoints and the image of every member (`pool_images`). `MTD_ROTATION` events end with `new_image=` and `new_variant=`, which the Wazuh decoder extracts and rules 100301 and 100302 print, and the FCAPS correlator includes them in reactive rotation incidents.

### 13.2 garble

[garble](https://github.com/burrowers/garble) replaces symbol names and package paths and changes the code further. It is optional because it is an external tool: `--garble auto` (the default in `deploy.sh`, `test_runner.sh` and the evaluation) uses it when it is on `PATH` and can build, and otherwise warns and builds Go-native variants. Two constraints showed up:

- each garble release supports a narrow range of Go versions (v0.15.0 is the last one that supports Go 1.25);
- garble patches the linker sources of the toolchain at build time, which it refuses to do when the toolchain sits in the module cache (as with a toolchain downloaded through `GOTOOLCHAIN`). It needs a Go installation outside the module cache (`GOTOOLCHAIN=local`).

### 13.3 Implementation decisions

- **One variant per member, built at deploy time**, not one per rotation. The controller always moves the gateway to another member, so consecutive endpoints always differ, and a rotation costs no build time. The trade-off: with a pool of `N` members only `N` variants exist, and an attacker who keeps every exploit for all of them can wait for the gateway to come back to a member they know. A fresh build per rotation would remove that, at the cost of build time on every rotation (section 13.4) and of a Go toolchain next to the controller.
- **Seeds.** Every choice of a variant (layout seed, flags, padding, garble seed) comes from 16 bytes of `/dev/urandom`. `bin/ingestion_variants/manifest.csv` records them with the size, SHA-256 and build time of each variant.
- **Local backend.** `MTD_INGESTION_VARIANT_DIR` makes the local backend run `ingestion-<member>` from that directory (`run.sh` and `test_runner.sh`). Local processes have no base image; `test_runner.sh` and the evaluation use emulated labels (`label-a`, `label-b`) to exercise the image alternation.
- **Switch.** `MTD_DIVERSIFY=false` (`deploy.sh`, `run.sh`) puts every member on `BASE_IMAGE` with the same ordinary build, to compare with the undiversified pool.
- **Debian pool members.** The Debian image does not ship `python3`, which the Wazuh agent setup uses to edit `ossec.conf`, so `deploy.sh` installs it with the other agent packages.

### 13.4 Evaluation

`scripts/run_diversity_benchmark.sh` (part of `scripts/run_evaluation.sh`) measures on one host:

- **Diversity: ROP gadget survival** (`cmd/diversity_bench`, `internal/diversity`). A gadget is approximated as the 8 bytes that end in a `ret` (0xc3) anywhere in `.text`, including unintended returns inside other instructions, as gadget finders count them. For every pair of builds A and B:
  - *same-address survival*: the share of A's gadgets found with the same bytes at the same virtual address in B. An exploit built against A keeps working on B only through these.
  - *anywhere survival*: the share found with the same bytes anywhere in B. This shows how much code content the builds share, which an attacker could reuse only after learning the new addresses.
- **Build cost**: build time (with a fresh build cache, so the first build of each kind is cold) and binary size of ordinary builds, Go-native variants and garble variants.
- **Deploy cost**: start-up time of each binary until `/health` answers, and the rotation time of the controller with identical binaries against one variant per member.

Results of the full run on the development laptop (6 Go-native and 3 garble variants, `results/csv/diversity_*.csv`, figures `diversity_gadgets` and `diversity_cost`):

- Same-address gadget survival is 100% between two ordinary builds (Go builds are reproducible: same hash) and at most 0.04% for any pair of builds that differ (below 0.01% on average for each kind of pair). Anywhere survival stays at 70 to 88% per pair.
- A cold build takes about 35 s. With a warm cache a Go-native variant takes about 0.9 s, because only the link step differs, while a garble variant takes 54 to 66 s, because garble rebuilds every package with the new seed.
- Go-native variants are 9.8 to 14.7 MiB and garble variants 13.1 MiB, against 14.6 MiB for an ordinary build. Stripped variants are the smallest.
- Median start-up until `/health` is 6.4 ms for an ordinary build, 9.2 ms for Go-native variants and 10.9 ms for garble variants.
- Rotation time is the same, 107 ms on average, with identical binaries and with one variant per member. Every diversified rotation changed both the binary and the image label.

The base image half needs Incus: `scripts/run_diversity_incus_benchmark.sh`, run on the VM, measures for each image the container launch, binary push and start-up times, the root file system size and package count, and records the userland versions that differ (bash, glibc, OpenSSL, systemd). Its CSV files feed the `diversity_incus` figure.

### 13.5 Limitations

- **Same source, same logic.** The variants are built from the same source. A logic flaw in the gateway (a missing check, a bad parser) works on every variant; diversification only stops exploits that depend on the memory layout or on the exact code bytes. In a memory-safe language like Go, those exploits need a memory-safety bug first (unsafe code, cgo or a runtime bug), so the gain is defense in depth rather than protection against the likely attacks.
- **Shared content.** A layout shuffle moves the code but keeps most of its bytes: about 83% of the gadgets of a Go-native variant exist somewhere in another one. An attacker who can leak one code address can rebuild a gadget chain. garble did not lower this in the measured run (about 85% between garble variants), because it renames symbols and paths but leaves most of the compiled code, the Go runtime above all, the same.
- **Few variants.** As noted in section 13.3, a pool of `N` members has `N` variants and two userlands, and the controller's alternation makes the next image predictable.
- **Cost.** Building the variants costs one cold build plus about a second per Go-native variant, or about a minute per garble variant. The variants start more slowly than an ordinary build (median 6 to 17 ms against 6.3 ms in the measured run), and the build flags do not explain the spread, which is probably due to the random layout spreading the start-up code over more pages. This does not show in the rotation time, which the controller's 100 ms health polling dominates. Run-time throughput of the variants was not measured. Each image in the pool must also be patched and hardened separately.


## 14. Decoys on retired endpoints (TODO section 10)

Without decoys, a retired endpoint is a closed port. An attacker who keeps attacking it, or scanning it, gets connection refused and leaves no log anywhere. The defender only sees stale reconnaissance indirectly, when an alert still names a retired endpoint (rule 100306). A decoy on the retired endpoint turns that silence into evidence: who still uses the old address, and for how long after the rotation.

### 14.1 Decoy

- **Binary.** `cmd/mtd_decoy` is a separate, minimal program (`internal/mtd/decoy.go`). It contains none of the ingestion code, so a decoy cannot be exploited like the gateway it replaces, and an attacker gains nothing by reaching it. It answers every request with **410 Gone** (`{"error":"gone"}`) and closes the connection.
- **Lifecycle.** After step 6 of the rotation (section 4), the controller starts the decoy through its backend on the member and port the instance just left:
  - local backend: a child process;
  - Incus backend: a transient systemd unit `ssle-mtd-decoy-<port>` in the member container, with `RuntimeMaxSec` as a second limit.

  The decoy exits by itself after `MTD_DECOY_SECS` (default 300 s; 0 disables decoys). The controller also stops it at that time, and stops every decoy when it shuts down. No decoy is started for the endpoints it closes while shutting down.
- **Ports.** A port held by a decoy is never chosen for a new instance, so the active gateway never shares a port with a decoy.
- **Log.** One line per request, and one per connection that sends no request (a TCP connect scan):

  `MTD_DECOY_HIT ts=<UTC> kind=request|probe method=POST path=/ingest src=<IP> endpoint=<retired URL> member=<pool member> service_id=<retired instance> retired_secs=<seconds since retirement> device=<device_id claimed in the body, or -> suppressed=<n>`

  Values are reduced to one token without spaces or quotes, so a crafted path or device ID cannot forge fields. The decoy logs at most 20 lines per source per second (`DECOY_MAX_LINES_PER_SEC`). Requests over the cap are counted and reported as `suppressed=<n>` on that source's next line, so a flood cannot fill the disk. On exit it writes `MTD_DECOY_CLOSED` with its totals.
- **Where the log goes.** On the deployment, the decoy writes to `/var/log/ssle/mtd_decoy.log` in the pool member, which the member's Wazuh agent reads (`deploy.sh`, `ossec.conf`). The pool members' firewall already opens the whole MTD port range. Locally (`run.sh`, `test_runner.sh`, the evaluation) the log is a file of the run. The controller's own decoy events (`MTD_DECOY_STARTED`, `MTD_DECOY_STOPPED`, `MTD_DECOY_FAILED`) go to its event log. `/status` lists the running decoys.
- **Legitimate clients.** A sensor whose cached endpoint is now a decoy gets 410, re-resolves the gateway through the registry and resends at once (`function.EndpointGone`, section 7). The reading is not lost, and the sensor shows up in the decoy log only once per endpoint.

### 14.2 Detection (Wazuh)

The `ssle-mtd-event` decoder reads the decoy lines (`srcip`, `url`, `retired_endpoint`, `pool_member`, `retired_secs`, `decoy_kind`, `method`). The rules (table in section 8.1):

- **100310** (level 5) fires on every hit;
- **100311** (level 10) fires on 10 hits from the same IP within 60 s. A sensor that re-resolves after its first 410 does not reach this, while an attacker still working from old reconnaissance does.

Both are **alert-only**: they are in no active-response list, which `scripts/check_monitoring.py` checks. Rotating on a decoy hit would let anyone who knows an old address force rotations at will (a rotation storm), and blocking the source would also block a sensor that has not re-resolved yet.

### 14.3 Correlation

`scripts/fcaps_event_correlator.py --decoy-log <file>` (repeatable, one per pool member) adds the incident **`MTD_STALE_RECONNAISSANCE`**. Sources are matched by IP. For every IP that hit a decoy, it reports, per retired endpoint:

- when the endpoint became active and when it was retired (controller event log; for a retirement outside the window, from the hit's `retired_secs`);
- when the IP was first seen while the endpoint was active (ingestion access log). The access log is shared by all instances and does not name the endpoint, so this is the IP's first request inside the endpoint's active window;
- the first and last decoy hit, the requests and probes, and the **stale usage**: the time from the retirement to the last hit;
- the age of the reconnaissance: last hit minus first sighting.

Per IP, it also reports the unsigned registry lookups refused to it (registry access log, rule 100110), the device IDs it claimed, and whether it repeated its hits like rule 100311 or only had isolated hits (as a re-resolving client does). The incident names the repeating IPs. Its stage 4 actions record that the decoys answered and that nothing was rotated or blocked, and recommend investigating those IPs.

### 14.4 Implementation decisions

- **A separate binary, not an ingestion mode.** A decoy that ran the ingestion code would keep the attack surface of the instance it replaces on the retired port. The decoy has only an HTTP server that writes a line and answers 410.
- **410 Gone**, rather than a silent drop or a fake success. A 410 tells legitimate clients to re-resolve at once, it does not pretend that data was accepted, and it gives the attacker no new information: the endpoint is known to them already.
- **Lifetime.** 300 s covers several proactive periods (`T = 60 s`), long enough to see whether an attacker re-scans or keeps the old address. A decoy that stayed forever would keep a port and a process per rotation.
- **Matching by IP.** IPs are what the decoys, the ingestion access log and the registry access log all record. The `device` field is kept as supporting evidence only, because the attacker chooses it.
- **Local evaluation.** All clients share 127.0.0.1 locally, so the benchmark attributes hits by the device ID each client claims, and raises the per-source line cap (`MTD_DECOY_MAX_LINES_PER_SEC`, local backend only) so that every hit is logged.

### 14.5 Evaluation

`scripts/run_mtd_benchmark.sh` (section 12) runs every interval with decoys on (300 s). The attackers count a decoy's 410 as not reaching the gateway (`decoy_answers` in `results/csv/mtd_attack.csv`). From the decoy log of each run, `results/csv/mtd_decoy.csv` gives, per client and interval, the hits and the time from an endpoint's retirement to the client's last hit on it (mean and maximum over the endpoints it hit), plotted as `figures/mtd_decoy`. Results of the full run on the development laptop:

- **Attackers who scan once keep using the old address until the end.** The one-shot attacker sent 3,200 to 9,500 requests per run to the decoy, and its last hit came 85 to 252 s after the retirement. That is the rest of the run in every case, so the real figure is "for as long as it is observed".
- **Re-scanning attackers leave a retired endpoint after about one re-scan period.** The attacker that re-scans every 15 s stopped using a retired endpoint 3 to 9 s after its retirement on average (at most 14 s). The one that re-scans every 60 s stopped after 27 to 45 s (at most 46 s) when `T` was 10 to 60 s, and after 8 s at `T = 120 s`. The bound is about one re-scan period: the endpoint a re-scan finds can be replaced right after the scan, and the attacker keeps attacking it until its next re-scan, by which time it may already be retired.
- **Legitimate sensors never reached a decoy.** Their 8 s cache is shorter than the 10 s overlap, so they move to the new endpoint while the old one still serves. Every reading was accepted with no retry, as without decoys.
- **Scans show up too.** The re-scans' TCP connects and `/health` fingerprints on decoy ports were logged as 10 to 35 probes and as many requests per run (`scans`). Locally they cannot be attributed to one attacker, because they carry no device ID.
- **No cost for the gateway.** Rotation time stayed at 107 to 114 ms on average, and no reading was lost at any `T`.

The re-run moved the reach rates by up to 25 percentage points against the phase 5 run (`T = 10 s`: 14%, 26% and 58% for the one-shot, 60 s and 15 s attackers, against 15%, 31% and 57%). Rotation times are random (jitter `T/3`), and the attackers' reach depends on where the rotations fall within a run. For example, the `T = 120 s` run had 2 rotations this time instead of 3. The decoys do not change what reaches the gateway: before, the same requests failed with connection refused.

### 14.6 Limitations

- **IP attribution.** Several clients behind one NAT address look like one source. An attacker who changes IP between reconnaissance and attack breaks the link to the earlier reconnaissance, although the hits on the decoy are still logged and alerted.
- **First sighting is approximate.** The ingestion access log does not name the instance, so the first sighting of an IP while an endpoint was active may come from a request to another endpoint that overlapped with it (the 10 s overlap).
- **Bounded observation.** After `MTD_DECOY_SECS` the endpoint is a closed port again, so stale usage longer than the lifetime is not seen. In the evaluation, the one-shot attacker's usage is cut at the end of the run or at the decoy's lifetime, whichever comes first.
- **Decoys reveal the rotation.** A 410 tells the attacker that the gateway moved, which they would learn from the connection errors anyway. A decoy that imitated the gateway would hide the rotation for longer, but it would have to accept fake readings or run gateway code, which the design avoids.
- **Resources.** Each rotation adds one process (or systemd unit) and one port for the decoy's lifetime. With `T = 60 s` and 300 s decoys, about 5 decoys run at any time.
