# SSLE Project 2: Moving Target Defense on the Ingestion Gateway - Design

**Fault tolerated:** Diversification - Moving Target Defense (MTD)
**Protected component:** ingestion gateway (`cmd/ingestion`), the only internet-facing service
**Status:** design agreed, not yet implemented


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
- **re-resolve and retry once immediately** on a connection error, a timeout or a 5xx from the cached endpoint.

This keeps registry load at roughly one query per client per TTL, and keeps lost readings during a rotation measurable (expected: zero in the normal case). The pinned `INGEST_URL` and `STORAGE_URL` values are removed from `deploy.sh`.


## 8. Observability

- `GET /metrics` on the controller:
  - `mtd_rotations_total{trigger}`
  - `mtd_rotation_duration_seconds`
  - `mtd_rotation_failures_total`
  - `mtd_current_endpoint_age_seconds`
  - `mtd_triggers_suppressed_total` (cooldown or coalesced)
- `MTD_ROTATION` and `MTD_TRIGGER` log lines for Wazuh.
- An alert for an endpoint that has not rotated within its expected interval.
- The concrete rules are defined in TODO phase 4.


## 9. Validation plan (summary)

- **Effectiveness.** The attacker scans once and keeps attacking the address it found. Measure the attack success rate with and without MTD, and how quickly the reconnaissance goes stale.
- **Cost.** Measure:
  - legitimate readings lost or delayed per rotation;
  - rotation duration;
  - the effect of the rotation period `T`.
- **Scalability.** Measure registry load as the number of clients and rotating services grows.


## 10. Left out (limitations and future work)

- **Build diversification** (randomized binaries, alternating base images). Only the network endpoint moves; this is listed as an optional bonus at the end of `TODO.md`.
- **Detecting stale reconnaissance** (hits on retired endpoints as a rotation trigger). Left out to keep the design simple.
- **Fast re-scanning.** An attacker who re-scans faster than `T` still finds the gateway; MTD raises the attacker's cost but does not eliminate it.
- **Single active instance.** With one active instance, the controller and the pool are availability bottlenecks. Several active instances behind discovery would be the next step.
- **Compromised sensors.** A compromised sensor can resolve the current endpoint, since it holds the discovery key.
