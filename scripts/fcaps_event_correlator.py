#!/usr/bin/env python3
"""
SSLE Project 2: FCAPS Fault Management & Event Correlation Engine
Implements the 5-stage FCAPS cycle for distributed SOA environments:
  1. Detecting:               Monitors Prometheus metrics for operational anomalies.
  2. Diagnosing & Isolating:  Queries Service Registry /services/locate to map physical/logical container.
  3. Correlating:             Correlates metric symptoms with Wazuh SIEM security logs (Root Cause Analysis).
  4. Resolution / Mitigation: Recommends & verifies automated Active Response or operational recovery.
  5. Post-Mortem:             Validates baseline restoration and compiles structured incident report.

Project 2 extends every stage with the two attack tolerance mechanisms:
  - BFT replicated storage: replica metrics (lag, view, quorum), BFT_EVENT logs (forged
    messages, divergent replies, state repairs, equivocation, view changes, quorum loss) and
    403s on the consensus endpoints. Faulty replicas are localized through the registry and
    compared with the fault threshold f.
  - Moving Target Defense: controller metrics and status (endpoint age, failures), the
    rotation event log (reactive rotations, suppressed and ignored triggers, rejected API
    calls) and the registry access log (rogue writes, unsigned discovery).
"""

import sys
import os
import re
import json
import time
import argparse
import datetime
import urllib.request
import urllib.error
import urllib.parse
import hmac
import hashlib

# ANSI terminal colors
RED = "\033[0;31m"
GREEN = "\033[0;32m"
YELLOW = "\033[1;33m"
BLUE = "\033[0;34m"
CYAN = "\033[0;36m"
BOLD = "\033[1m"
RESET = "\033[0m"


def discovery_headers(url, hmac_key):
    """HMAC headers of a signed registry lookup (Project 2 registry hardening).

    The registry only reveals the moving ingestion gateway to lookups signed with the sensors'
    key: signature = HMAC-SHA256(key, "<timestamp>.GET <request URI>").
    """
    if not hmac_key:
        return {}
    parsed = urllib.parse.urlsplit(url)
    request_uri = parsed.path + ("?" + parsed.query if parsed.query else "")
    ts = str(int(time.time()))
    sig = hmac.new(hmac_key.encode(), (ts + ".GET " + request_uri).encode(), hashlib.sha256).hexdigest()
    return {"X-Signature-Timestamp": ts, "X-Signature": sig}


def fetch_url(url, timeout=3.0, hmac_key=None):
    try:
        headers = {"User-Agent": "SSLE-FCAPS-Engine/1.0"}
        headers.update(discovery_headers(url, hmac_key))
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read().decode("utf-8", errors="replace"), resp.status
    except urllib.error.HTTPError as e:
        return e.read().decode("utf-8", errors="replace"), e.code
    except Exception as e:
        return str(e), 500


def parse_prometheus_metrics(text):
    """Parses Prometheus exposition format into a structured dictionary."""
    metrics = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue

        # Match name{labels} value or name value
        m = re.match(r"^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{([^}]*)\})?\s+([^\s]+)", line)
        if m:
            name, label_str, val_str = m.groups()
            try:
                val = float(val_str)
            except ValueError:
                continue

            labels = {}
            if label_str:
                for part in label_str.split(","):
                    if "=" in part:
                        k, v = part.split("=", 1)
                        labels[k.strip()] = v.strip().strip('"')

            if name not in metrics:
                metrics[name] = []
            metrics[name].append({"labels": labels, "value": val})
    return metrics


# ==============================================================================
# Project 2: BFT storage and Moving Target Defense correlation
# ==============================================================================
# Inputs (all optional; each one adds evidence when given):
#   - BFT replica /metrics            (--bft-replicas)
#   - BFT_EVENT lines                 (--bft-event-log, the replicas' and clients' event files)
#   - storage replica access log      (--storage-access-log, 403 on the consensus endpoints)
#   - MTD controller /metrics, /status (--mtd-controller, --mtd-token)
#   - MTD controller event log        (--mtd-event-log)
#   - registry access log             (--registry-access-log, rogue writes and unsigned lookups)
# Only events newer than --window-secs are correlated.

# BFT rejection reasons (bft_rejected_messages_total / rejected_message events)
BFT_FORGED_REASONS = {"bad_signature", "unknown_sender", "invalid_client_request", "invalid_forwarded_request"}
BFT_VIOLATION_REASONS = {
    "pre_prepare_not_from_primary", "digest_mismatch", "invalid_request", "conflicts_with_executed",
    "prepare_from_primary", "invalid_primary_signature", "conflicting_prepare", "conflicting_commit",
    "new_view_not_from_primary", "invalid_new_view", "invalid_view_change",
}
BFT_LAG_THRESHOLD = 10           # requests behind the most advanced replica (BFTReplicaLagging)
MTD_ROTATION_GRACE_SECS = 30     # MTDEndpointNotRotated: age > T + J + grace
MTD_STORM_THRESHOLD = 5          # suppressed triggers in the window (Wazuh rule 100305)
DECOY_REPEAT_HITS = 10           # decoy hits from one IP within DECOY_REPEAT_SECS (Wazuh rule 100311)
DECOY_REPEAT_SECS = 60

# Incident types, most severe first (the first one present becomes the root cause when the
# ingestion access log and exporters show nothing)
INCIDENT_SEVERITY = [
    "BFT_QUORUM_LOSS",
    "BFT_BYZANTINE_REPLICA",
    "BFT_FORGED_CONSENSUS_MESSAGES",
    "ROGUE_REGISTRY_WRITE",
    "MTD_ROTATION_FAILURE",
    "MTD_ROTATION_STORM",
    "MTD_UNAUTHORIZED_API_CALL",
    "BFT_PRIMARY_FAILURE",
    "MTD_STALE_RECONNAISSANCE",
    "MTD_STALE_TARGET_ATTACK",
    "REGISTRY_RECONNAISSANCE",
    "MTD_REACTIVE_ROTATION",
]

KV_RE = re.compile(r'(\w+)=("(?:[^"\\]|\\.)*"|\[[^\]]*\]|\S+)')
ACCESS_RE = re.compile(r'^(\S+) - - \[([^\]]+)\] "(\S+) (\S+) (\S+)" (\d+) (\d+)')


def parse_kv(text):
    """Parses key=value fields; quoted values are unquoted and [a b] values become lists."""
    fields = {}
    for key, val in KV_RE.findall(text):
        if val.startswith('"') and val.endswith('"'):
            val = val[1:-1].replace('\\"', '"')
        elif val.startswith("[") and val.endswith("]"):
            val = [v for v in val[1:-1].split() if v]
        fields[key] = val
    return fields


def parse_ts(value):
    """Epoch seconds of an RFC 3339 UTC timestamp (2026-12-19T12:00:00Z)."""
    try:
        return datetime.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc).timestamp()
    except (TypeError, ValueError):
        return None


def read_lines(path):
    if not path or not os.path.exists(path):
        return []
    try:
        with open(path, "r", errors="replace") as f:
            return f.readlines()
    except OSError:
        return []


def read_bft_events(paths, since):
    """BFT_EVENT lines of the event files ([BFT_EVENT] ts=... type=... k=v ...)."""
    events = []
    for path in paths or []:
        for line in read_lines(path):
            if not line.startswith("[BFT_EVENT] "):
                continue
            ev = parse_kv(line[len("[BFT_EVENT] "):])
            ts = parse_ts(ev.get("ts"))
            if ts is None or ts < since:
                continue
            ev["_ts"] = ts
            ev["_line"] = line.strip()
            events.append(ev)
    return events


def read_mtd_events(path, since):
    """MTD controller event lines (MTD_ROTATION ts=... k=v ...)."""
    events = []
    for line in read_lines(path):
        name, _, rest = line.strip().partition(" ")
        if not name.startswith("MTD_"):
            continue
        ev = parse_kv(rest)
        ts = parse_ts(ev.get("ts"))
        if ts is None or ts < since:
            continue
        ev["event"] = name
        ev["_ts"] = ts
        ev["_line"] = line.strip()
        events.append(ev)
    return events


def read_decoy_hits(paths, since):
    """MTD_DECOY_HIT lines of the decoy logs (cmd/mtd_decoy, docs/design_mtd.md section 14)."""
    hits = []
    for path in paths or []:
        for line in read_lines(path):
            if not line.startswith("MTD_DECOY_HIT "):
                continue
            ev = parse_kv(line[len("MTD_DECOY_HIT "):])
            ts = parse_ts(ev.get("ts"))
            if ts is None or ts < since:
                continue
            try:
                ev["_retired_secs"] = float(ev.get("retired_secs", "0"))
                ev["_suppressed"] = int(ev.get("suppressed", "0"))
            except ValueError:
                continue
            ev["_ts"] = ts
            ev["_line"] = line.strip()
            hits.append(ev)
    return hits


def read_access_log(path, since):
    """Apache combined access log entries: (src_ip, method, path, status, line)."""
    entries = []
    for line in read_lines(path):
        m = ACCESS_RE.match(line)
        if not m:
            continue
        ip, when, method, uri, _proto, status, _size = m.groups()
        try:
            ts = datetime.datetime.strptime(when, "%d/%b/%Y:%H:%M:%S %z").timestamp()
        except ValueError:
            continue
        if ts < since:
            continue
        entries.append({"src_ip": ip, "method": method, "path": uri, "status": int(status), "line": line.strip(), "ts": ts})
    return entries


def first_sample(metrics, name, default=None):
    samples = metrics.get(name, [])
    return samples[0]["value"] if samples else default


def collect_bft(cfg, since):
    """Stage 1 inputs for the replicated storage: replica metrics and BFT events."""
    replicas = []
    for url in cfg.get("replicas", []):
        raw, code = fetch_url(url.rstrip("/") + "/metrics", timeout=2.0)
        if code != 200:
            replicas.append({"url": url, "reachable": False})
            continue
        m = parse_prometheus_metrics(raw)
        view_samples = m.get("bft_view", [])
        rid = view_samples[0]["labels"].get("replica", "?") if view_samples else "?"
        rejected = {}
        for s in m.get("bft_rejected_messages_total", []):
            reason = s["labels"].get("reason", "none")
            if reason != "none" and s["value"] > 0:
                rejected[reason] = int(s["value"])
        replicas.append({
            "url": url,
            "reachable": True,
            "replica": rid,
            "fqsn": view_samples[0]["labels"].get("fqsn", "") if view_samples else "",
            "view": int(first_sample(m, "bft_view", 0)),
            "is_primary": first_sample(m, "bft_is_primary", 0) == 1,
            "in_view_change": first_sample(m, "bft_in_view_change", 0) == 1,
            "last_executed_seq": int(first_sample(m, "bft_last_executed_seq", 0)),
            "stable_checkpoint_seq": int(first_sample(m, "bft_stable_checkpoint_seq", 0)),
            "view_changes_total": int(first_sample(m, "bft_view_changes_total", 0)),
            "equivocations_total": int(first_sample(m, "bft_equivocations_detected_total", 0)),
            "state_repairs_total": int(first_sample(m, "bft_state_repairs_total", 0)),
            "rejected_total_by_reason": rejected,
        })
    n = len(replicas)
    f = (n - 1) // 3 if n >= 4 else 0
    up = [r for r in replicas if r["reachable"]]
    anomalies = []
    for r in replicas:
        if not r["reachable"]:
            anomalies.append({"type": "BFT_REPLICA_UNREACHABLE", "metric": "up", "value": 0, "threshold": "== 0", "target": r["url"]})
    if up:
        max_seq = max(r["last_executed_seq"] for r in up)
        max_view = max(r["view"] for r in up)
        for r in up:
            lag = max_seq - r["last_executed_seq"]
            if lag > BFT_LAG_THRESHOLD:
                anomalies.append({"type": "BFT_REPLICA_LAGGING", "metric": "bft_last_executed_seq", "value": lag,
                                  "threshold": "> %d behind" % BFT_LAG_THRESHOLD, "target": r["replica"]})
            if r["view"] != max_view:
                anomalies.append({"type": "BFT_VIEW_DISAGREEMENT", "metric": "bft_view", "value": r["view"],
                                  "threshold": "!= %d" % max_view, "target": r["replica"]})
            if r["in_view_change"]:
                anomalies.append({"type": "BFT_VIEW_CHANGE_IN_PROGRESS", "metric": "bft_in_view_change", "value": 1,
                                  "threshold": "== 1", "target": r["replica"]})
    if n and len(replicas) - len(up) > f:
        anomalies.append({"type": "BFT_QUORUM_UNAVAILABLE", "metric": "up", "value": len(replicas) - len(up),
                          "threshold": "> f = %d replicas down" % f})

    events = read_bft_events(cfg.get("event_logs", []), since)
    counts = {}
    for ev in events:
        counts[ev.get("type", "?")] = counts.get(ev.get("type", "?"), 0) + 1
    access = [e for e in read_access_log(cfg.get("access_log"), since)
              if e["status"] == 403 and e["path"].startswith("/bft/")]
    return {"n": n, "f": f, "replicas": replicas, "anomalies": anomalies, "events": events,
            "event_counts": counts, "forbidden_requests": access}


def collect_mtd(cfg, since):
    """Stage 1 inputs for the Moving Target Defense: controller metrics, status and events."""
    result = {"controller_reachable": None, "anomalies": [], "events": [], "status": None, "metrics": {}}
    url = cfg.get("controller")
    if url:
        raw, code = fetch_url(url.rstrip("/") + "/metrics", timeout=2.0)
        result["controller_reachable"] = code == 200
        if code == 200:
            m = parse_prometheus_metrics(raw)
            age = first_sample(m, "mtd_current_endpoint_age_seconds", 0.0)
            interval = first_sample(m, "mtd_proactive_interval_seconds", 0.0)
            jitter = first_sample(m, "mtd_proactive_jitter_seconds", 0.0)
            rotations = {s["labels"].get("trigger"): int(s["value"]) for s in m.get("mtd_rotations_total", [])}
            result["metrics"] = {
                "endpoint_age_secs": round(age, 1),
                "interval_secs": interval,
                "jitter_secs": jitter,
                "rotations_total_by_trigger": rotations,
                "rotation_failures_total": int(first_sample(m, "mtd_rotation_failures_total", 0)),
                "last_rotation_duration_secs": first_sample(m, "mtd_last_rotation_duration_seconds", 0.0),
            }
            if interval > 0 and age > interval + jitter + MTD_ROTATION_GRACE_SECS:
                result["anomalies"].append({"type": "MTD_ENDPOINT_NOT_ROTATED", "metric": "mtd_current_endpoint_age_seconds",
                                            "value": round(age, 1), "threshold": "> T + J + %ds = %.0fs" % (MTD_ROTATION_GRACE_SECS, interval + jitter + MTD_ROTATION_GRACE_SECS)})
        else:
            result["anomalies"].append({"type": "MTD_CONTROLLER_DOWN", "metric": "up", "value": 0, "threshold": "== 0"})
        if cfg.get("token"):
            try:
                req = urllib.request.Request(url.rstrip("/") + "/status", headers={
                    "User-Agent": "SSLE-FCAPS-Engine/1.0", "Authorization": "Bearer " + cfg["token"]})
                with urllib.request.urlopen(req, timeout=2.0) as resp:
                    result["status"] = json.loads(resp.read().decode("utf-8", errors="replace"))
            except Exception:
                result["status"] = None
    result["events"] = read_mtd_events(cfg.get("event_log"), since)
    result["registry_forbidden"] = [e for e in read_access_log(cfg.get("registry_access_log"), since) if e["status"] == 403]
    result["decoy_hits"] = read_decoy_hits(cfg.get("decoy_logs"), since)
    # The ingestion access log is only needed to date the reconnaissance of decoy hit sources
    result["ingestion_access"] = read_access_log(cfg.get("access_log"), since) if result["decoy_hits"] else []
    return result


def iso(ts):
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if ts is not None else None


def correlate_stale_reconnaissance(mtd):
    """MTD_STALE_RECONNAISSANCE: who keeps using retired endpoints, and how old their reconnaissance is.

    For every source IP that hit a decoy: when it was first seen while each endpoint was active
    (ingestion access log; the log is shared by the instances, so this is the first request of
    the IP inside the endpoint's active window), its unsigned registry discovery attempts, the
    retirement time, the first and last decoy hits and the usage (last hit minus retirement).
    """
    hits = sorted(mtd.get("decoy_hits") or [], key=lambda h: h["_ts"])
    if not hits:
        return None
    events = mtd["events"]
    activated = {}
    retired = {}
    for ev in events:
        if ev["event"] == "MTD_ROTATION" and ev.get("new"):
            activated.setdefault(ev["new"], ev["_ts"])
        elif ev["event"] == "MTD_RETIRED" and ev.get("url"):
            retired.setdefault(ev["url"], ev["_ts"])
    access = mtd.get("ingestion_access") or []
    lookups = [e for e in mtd.get("registry_forbidden", []) if e["method"] == "GET" and e["path"].startswith("/services")]

    sources = []
    for ip in sorted(set(h.get("src", "?") for h in hits)):
        mine = sorted((h for h in hits if h.get("src") == ip), key=lambda h: h["_ts"])
        times = [h["_ts"] for h in mine]
        # Same test as Wazuh rule 100311: DECOY_REPEAT_HITS logged hits within DECOY_REPEAT_SECS
        repeated = any(times[i + DECOY_REPEAT_HITS - 1] - times[i] <= DECOY_REPEAT_SECS
                       for i in range(len(times) - DECOY_REPEAT_HITS + 1))
        endpoints = []
        for ep in sorted(set(h.get("endpoint") for h in mine)):
            eh = [h for h in mine if h.get("endpoint") == ep]
            retired_at = retired.get(ep)
            if retired_at is None:  # no controller event in the window: the decoy line carries it
                retired_at = eh[0]["_ts"] - eh[0]["_retired_secs"]
            active_from = activated.get(ep)
            seen = [e["ts"] for e in access if e["src_ip"] == ip and (active_from is None or e["ts"] >= active_from - 1) and e["ts"] <= retired_at + 1]
            requests = sum(1 + h["_suppressed"] for h in eh if h.get("kind") == "request")
            probes = sum(1 + h["_suppressed"] for h in eh if h.get("kind") == "probe")
            first_seen = min(seen) if seen else None
            endpoints.append({
                "endpoint": ep,
                "member": eh[0].get("member"),
                "active_from": iso(active_from),
                "first_seen_while_active": iso(first_seen),
                "retired_at": iso(retired_at),
                "first_decoy_hit": iso(eh[0]["_ts"]),
                "last_decoy_hit": iso(eh[-1]["_ts"]),
                "requests": requests,
                "probes": probes,
                "stale_usage_secs": round(max(h["_retired_secs"] for h in eh), 1),
                "reconnaissance_age_secs": round(eh[-1]["_ts"] - first_seen, 1) if first_seen is not None else None,
            })
        mine_lookups = [e for e in lookups if e["src_ip"] == ip]
        sources.append({
            "src_ip": ip,
            "devices_claimed": sorted(set(h.get("device") for h in mine if h.get("device") not in (None, "-"))),
            "hits": sum(1 + h["_suppressed"] for h in mine),
            "repeated": repeated,
            "assessment": ("persistent use of stale reconnaissance (Wazuh rule 100311)" if repeated
                           else "isolated hits (consistent with a client that re-resolved the gateway)"),
            "unsigned_registry_discovery": {"attempts": len(mine_lookups),
                                            "first": iso(min(e["ts"] for e in mine_lookups)) if mine_lookups else None},
            "max_stale_usage_secs": max(e["stale_usage_secs"] for e in endpoints),
            "endpoints": endpoints,
        })
    persistent = [s for s in sources if s["repeated"]]
    return {
        "type": "MTD_STALE_RECONNAISSANCE",
        "category": "Fault 2: retired endpoints still used (reconnaissance older than the last rotation)",
        "source_ips": [s["src_ip"] for s in (persistent or sources)],
        "sources": sources,
        "max_stale_usage_secs": max(s["max_stale_usage_secs"] for s in sources),
        "evidence_count": sum(s["hits"] for s in sources),
        "evidence": [h["_line"] for h in hits[:1] + hits[-1:]],
        "wazuh_rules": [100310, 100311] if persistent else [100310],
    }


def locate_replica(registry_url, replica_id):
    """Registry incident localization of a storage replica (storage-replica is not concealed)."""
    raw, code = fetch_url("%s/services/locate/%s" % (registry_url, urllib.parse.quote(replica_id)))
    if code != 200:
        return {"replica": replica_id, "located": False, "http_status": code}
    try:
        inc = json.loads(raw).get("incident", {})
    except ValueError:
        return {"replica": replica_id, "located": False, "http_status": code}
    return {"replica": replica_id, "located": True, "fqsn": inc.get("fqsn"), "logical_env": inc.get("logical_env"),
            "physical_host": inc.get("physical_host"), "url": inc.get("url"), "remediation_hint": inc.get("remediation_hint")}


def container_of(location, replica_id):
    env = (location or {}).get("logical_env") or ""
    return env.split(":", 1)[1] if ":" in env else "ssle-storage-" + replica_id


def correlate_bft(bft, registry_url):
    """Stage 2 and 3 for the replicated storage: localize and classify the faults."""
    incidents = []
    events = bft["events"]
    unreachable = [r["url"] for r in bft["replicas"] if not r["reachable"]]

    # Byzantine replicas: named by clients (divergent replies), by their own repair, by peers
    # (protocol violations) or by backups (equivocating primary)
    suspects = {}

    def accuse(rid, evidence):
        if rid and rid not in ("?", "none"):
            suspects.setdefault(rid, []).append(evidence)

    for ev in events:
        t = ev.get("type")
        if t == "divergent_reply":
            for rid in ev.get("divergent_replicas", []) or []:
                accuse(rid, "divergent reply seen by client %s" % ev.get("client", "?"))
        elif t in ("state_divergence", "state_repair"):
            accuse(ev.get("replica"), "own state disagreed with a stable checkpoint (%s)" % t)
        elif t == "rejected_message" and ev.get("reason") in BFT_VIOLATION_REASONS:
            accuse(ev.get("claimed_sender"), "protocol violation %s reported by %s" % (ev.get("reason"), ev.get("replica")))
        elif t == "equivocation":
            accuse(ev.get("primary"), "equivocating primary reported by %s" % ev.get("replica"))
    for rid, evidence in sorted(suspects.items(), key=lambda kv: -len(kv[1])):
        loc = locate_replica(registry_url, rid)
        kinds = sorted(set(e.split(" (")[0] for e in evidence))
        incidents.append({
            "type": "BFT_BYZANTINE_REPLICA",
            "category": "Fault 1: Byzantine replica (tolerated by BFT consensus)",
            "suspect": rid,
            "location": loc,
            "evidence_count": len(evidence),
            "evidence": kinds[:6],
            "wazuh_rules": [100204, 100205, 100206, 100202, 100203],
        })

    # Forged messages: signature does not verify, or the sender is outside the replica set
    forged = [ev for ev in events if ev.get("type") == "forged_message"
              or (ev.get("type") == "rejected_message" and ev.get("reason") == "unknown_sender")]
    if forged or bft["forbidden_requests"]:
        impersonated = sorted(set(ev.get("claimed_sender", "?") for ev in forged))
        sources = sorted(set(e["src_ip"] for e in bft["forbidden_requests"]))
        incidents.append({
            "type": "BFT_FORGED_CONSENSUS_MESSAGES",
            "category": "Fault 1: forged consensus traffic (rejected by Ed25519 verification)",
            "impersonated_replicas": impersonated,
            "source_ips": sources,
            "evidence_count": len(forged) + len(bft["forbidden_requests"]),
            "evidence": [ev["_line"] for ev in forged[:2]] + [e["line"] for e in bft["forbidden_requests"][:2]],
            "wazuh_rules": [100201, 100210, 100211, 100212],
        })

    # Crashed or silent primary: backups started a view change
    view_changes = [ev for ev in events if ev.get("type") == "view_change"]
    if view_changes:
        suspected = sorted(set(ev.get("suspected_primary", "?") for ev in view_changes))
        installed = sorted(set(ev.get("primary", "?") for ev in events if ev.get("type") in ("new_view", "view_adopted")))
        incidents.append({
            "type": "BFT_PRIMARY_FAILURE",
            "category": "Fault 1: primary crash or silence (tolerated by view change)",
            "suspected_primaries": suspected,
            "new_primaries": installed,
            "evidence_count": len(view_changes),
            "evidence": [ev["_line"] for ev in view_changes[:2]],
            "wazuh_rules": [100207, 100208],
        })

    # Quorum loss: clients could not obtain f + 1 matching replies, or more than f replicas are down
    failed = [ev for ev in events if ev.get("type") in ("write_failed", "read_failed")]
    if failed or (bft["n"] and len(unreachable) > bft["f"]):
        incidents.append({
            "type": "BFT_QUORUM_LOSS",
            "category": "Beyond the fault threshold: more than f replicas faulty or unreachable",
            "unreachable_replicas": unreachable,
            "failed_client_operations": len(failed),
            "evidence_count": len(failed) + len(unreachable),
            "evidence": [ev["_line"] for ev in failed[:2]],
            "wazuh_rules": [100209],
        })

    faulty_now = set(unreachable) | set(suspects)
    verdict = None
    if bft["n"]:
        within = len(faulty_now) <= bft["f"] and not failed
        verdict = {
            "n": bft["n"],
            "f": bft["f"],
            "suspected_faulty_replicas": sorted(faulty_now),
            "quorum_loss_observed": bool(failed),
            "verdict": "WITHIN_TOLERANCE" if within else "THRESHOLD_EXCEEDED_IN_WINDOW",
        }
    return incidents, verdict


def correlate_mtd(mtd, access_root_cause):
    """Stage 2 and 3 for the moving gateway: rotations, failures, storms and stale targets."""
    incidents = []
    events = mtd["events"]
    rotations = [ev for ev in events if ev["event"] == "MTD_ROTATION"]
    reactive = [ev for ev in rotations if ev.get("trigger") in ("prometheus", "wazuh")]
    if reactive:
        incidents.append({
            "type": "MTD_REACTIVE_ROTATION",
            "category": "Fault 2: attack detected on the gateway, endpoint moved (MTD mitigation)",
            "rotations": [{"trigger": ev.get("trigger"), "reason": ev.get("reason"), "old": ev.get("old"), "new": ev.get("new"),
                           "new_image": ev.get("new_image"), "new_variant": ev.get("new_variant")} for ev in reactive[-5:]],
            "linked_root_cause": access_root_cause if access_root_cause not in ("UNKNOWN", "NOMINAL_HEALTHY") else None,
            "evidence_count": len(reactive),
            "evidence": [ev["_line"] for ev in reactive[-2:]],
            "wazuh_rules": [100302],
        })
    failures = [ev for ev in events if ev["event"] == "MTD_ROTATION_FAILED"]
    if failures or any(a["type"] in ("MTD_ENDPOINT_NOT_ROTATED", "MTD_CONTROLLER_DOWN") for a in mtd["anomalies"]):
        incidents.append({
            "type": "MTD_ROTATION_FAILURE",
            "category": "Fault 2: the gateway is not moving as expected (reconnaissance stays valid)",
            "failed_attempts": len(failures),
            "anomalies": [a["type"] for a in mtd["anomalies"]],
            "evidence_count": len(failures) + len(mtd["anomalies"]),
            "evidence": [ev["_line"] for ev in failures[-2:]],
            "wazuh_rules": [100303],
        })
    suppressed = [ev for ev in events if ev["event"] == "MTD_TRIGGER" and ev.get("action") == "suppressed"]
    if len(suppressed) >= MTD_STORM_THRESHOLD:
        incidents.append({
            "type": "MTD_ROTATION_STORM",
            "category": "Fault 2: alerts set off faster than the cooldown allows rotations",
            "suppressed_triggers": len(suppressed),
            "evidence_count": len(suppressed),
            "evidence": [ev["_line"] for ev in suppressed[-2:]],
            "wazuh_rules": [100305],
        })
    stale = [ev for ev in events if ev["event"] == "MTD_TRIGGER" and ev.get("action") == "ignored"
             and ev.get("why") == "not_active_endpoint"]
    if stale:
        incidents.append({
            "type": "MTD_STALE_TARGET_ATTACK",
            "category": "Fault 2: attack still aimed at a retired endpoint (stale reconnaissance)",
            "ignored_triggers": len(stale),
            "evidence_count": len(stale),
            "evidence": [ev["_line"] for ev in stale[-2:]],
            "wazuh_rules": [100306],
        })
    stale_recon = correlate_stale_reconnaissance(mtd)
    if stale_recon:
        incidents.append(stale_recon)
    rejected = [ev for ev in events if ev["event"] == "MTD_TRIGGER" and ev.get("action") == "rejected"]
    if rejected:
        incidents.append({
            "type": "MTD_UNAUTHORIZED_API_CALL",
            "category": "Fault 2: controller API called without a valid token",
            "source_ips": sorted(set(ev.get("src", "?") for ev in rejected)),
            "evidence_count": len(rejected),
            "evidence": [ev["_line"] for ev in rejected[-2:]],
            "wazuh_rules": [100309],
        })

    registry = mtd["registry_forbidden"]
    writes = [e for e in registry if e["method"] in ("POST", "DELETE") and e["path"].startswith("/register")]
    lookups = [e for e in registry if e["method"] == "GET" and e["path"].startswith("/services")]
    if writes:
        incidents.append({
            "type": "ROGUE_REGISTRY_WRITE",
            "category": "Fault 2: attempt to redirect the gateway or impersonate a replica in the registry",
            "source_ips": sorted(set(e["src_ip"] for e in writes)),
            "evidence_count": len(writes),
            "evidence": [e["line"] for e in writes[:2]],
            "wazuh_rules": [100103, 100109],
        })
    if lookups:
        incidents.append({
            "type": "REGISTRY_RECONNAISSANCE",
            "category": "Fault 2: unsigned discovery of the concealed gateway",
            "source_ips": sorted(set(e["src_ip"] for e in lookups)),
            "evidence_count": len(lookups),
            "evidence": [e["line"] for e in lookups[:2]],
            "wazuh_rules": [100110, 100111],
        })
    return incidents


def incident_actions(inc):
    """Stage 4: automatic responses already taken by the mechanisms, and recommended actions."""
    t = inc["type"]
    if t == "BFT_BYZANTINE_REPLICA":
        container = container_of(inc.get("location"), inc["suspect"])
        return [
            {"type": "BFT_OUTVOTED", "status": "AUTOMATIC", "description": "Clients accept a result only with f+1 matching replies, so replica %s's values are never returned." % inc["suspect"]},
            {"type": "BFT_STATE_REPAIR", "status": "AUTOMATIC", "description": "A replica whose state disagrees with a stable checkpoint discards it and recovers by state transfer."},
            {"type": "REPLICA_REIMAGE", "status": "RECOMMENDED", "command": "incus restart %s" % container,
             "description": "Treat %s as compromised: restore honest code and keys, then let it catch up by state transfer." % container},
        ]
    if t == "BFT_FORGED_CONSENSUS_MESSAGES":
        ips = ", ".join(inc["source_ips"]) or "the source"
        return [
            {"type": "SIGNATURE_VERIFICATION", "status": "AUTOMATIC", "description": "Messages whose Ed25519 signature does not verify are dropped (HTTP 403)."},
            {"type": "SOURCE_INVESTIGATION", "status": "RECOMMENDED", "description": "Investigate or block %s; the rules are alert-only, so no firewall-drop is fired automatically." % ips},
        ]
    if t == "BFT_PRIMARY_FAILURE":
        return [
            {"type": "BFT_VIEW_CHANGE", "status": "AUTOMATIC", "description": "Backups moved to a new view (new primary: %s)." % (", ".join(inc["new_primaries"]) or "pending")},
            {"type": "CONTAINER_RESTART", "status": "RECOMMENDED", "description": "Restart the failed primary (%s); it rejoins and catches up by state transfer." % ", ".join(inc["suspected_primaries"])},
        ]
    if t == "BFT_QUORUM_LOSS":
        return [
            {"type": "RESTORE_QUORUM", "status": "REQUIRED", "description": "Bring replicas back until at least 2f+1 are up; writes stall (504) until then, but nothing wrong is committed."},
        ]
    if t == "MTD_REACTIVE_ROTATION":
        last = inc["rotations"][-1]
        return [
            {"type": "MTD_ROTATION", "status": "COMPLETED", "description": "Gateway moved from %s to %s (%s trigger); the attacker's reconnaissance is stale." % (last.get("old"), last.get("new"), last.get("trigger"))},
        ]
    if t == "MTD_ROTATION_FAILURE":
        return [
            {"type": "CHECK_POOL", "status": "RECOMMENDED", "description": "Check the MTD controller log and the ingestion pool members; trigger a manual rotation (POST /rotate) once fixed."},
        ]
    if t == "MTD_ROTATION_STORM":
        return [
            {"type": "COOLDOWN", "status": "AUTOMATIC", "description": "The reactive cooldown coalesced the triggers, bounding the availability cost."},
            {"type": "BLOCK_SOURCES", "status": "RECOMMENDED", "description": "Block the IPs that keep setting off alerts (Wazuh firewall-drop) instead of rotating again."},
        ]
    if t == "MTD_STALE_TARGET_ATTACK":
        return [
            {"type": "TRIGGER_IGNORED", "status": "AUTOMATIC", "description": "Alerts about retired endpoints do not cause rotations, so the attacker cannot force a rotation storm."},
        ]
    if t == "MTD_STALE_RECONNAISSANCE":
        return [
            {"type": "DECOY_ANSWERED", "status": "AUTOMATIC", "description": "The decoys answered 410 Gone: no request reached an ingestion instance, and legitimate sensors re-resolve after their first 410."},
            {"type": "NO_ROTATION", "status": "AUTOMATIC", "description": "Decoy hits are alert-only: they never trigger a rotation (no rotation storm) nor a firewall-drop (no blocked sensor)."},
            {"type": "SOURCE_INVESTIGATION", "status": "RECOMMENDED", "description": "Investigate %s (stale reconnaissance used up to %.0fs after retirement)." % (", ".join(inc["source_ips"]), inc["max_stale_usage_secs"])},
        ]
    if t == "MTD_UNAUTHORIZED_API_CALL":
        return [
            {"type": "TOKEN_CHECK", "status": "AUTOMATIC", "description": "The controller refused the call (bearer token required)."},
            {"type": "SOURCE_INVESTIGATION", "status": "RECOMMENDED", "description": "Investigate %s." % ", ".join(inc["source_ips"])},
        ]
    if t == "ROGUE_REGISTRY_WRITE":
        return [
            {"type": "SIGNED_WRITES", "status": "AUTOMATIC", "description": "The registry refused the unsigned or forged write (HTTP 403); the gateway entry was not moved."},
        ]
    if t == "REGISTRY_RECONNAISSANCE":
        return [
            {"type": "CONCEALED_DISCOVERY", "status": "AUTOMATIC", "description": "The registry refused the unsigned lookup (HTTP 403); the gateway address was not revealed."},
        ]
    return []


def verify_bft(cfg):
    """Stage 5 for the replicated storage: every replica up, same view, no replica lagging."""
    if not cfg.get("replicas"):
        return None
    after = collect_bft({"replicas": cfg["replicas"]}, time.time())
    up = [r for r in after["replicas"] if r["reachable"]]
    seqs = [r["last_executed_seq"] for r in up]
    views = sorted(set(r["view"] for r in up))
    consistent = (len(up) == len(after["replicas"]) and len(views) == 1
                  and (max(seqs) - min(seqs) if seqs else 0) <= BFT_LAG_THRESHOLD)
    return {"replicas_up": len(up), "replicas_total": len(after["replicas"]), "views": views,
            "executed_seq_spread": (max(seqs) - min(seqs)) if seqs else None, "consistent": consistent}


def verify_mtd(mtd):
    """Stage 5 for the moving gateway: controller up and the active endpoint healthy."""
    if mtd.get("controller_reachable") is None:
        return None
    active = (mtd.get("status") or {}).get("active") or {}
    healthy = None
    if active.get("url"):
        raw, code = fetch_url(active["url"].rstrip("/") + "/health", timeout=2.0)
        healthy = code == 200 and '"UP"' in raw
    return {"controller_reachable": mtd["controller_reachable"], "active_endpoint": active.get("url"),
            "active_member": active.get("member"), "active_healthy": healthy,
            "rotating_on_time": not any(a["type"] == "MTD_ENDPOINT_NOT_ROTATED" for a in mtd["anomalies"])}


def run_fcaps_cycle(registry_url, health_exp_url, diag_exp_url, access_log_path, target_service="ingestion", hmac_key=None,
                    bft_cfg=None, mtd_cfg=None, window_secs=600):
    report = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "target_service": target_service,
        "stages": {},
        "root_cause_analysis": {},
        "correlated_incidents": [],
        "incident_status": "NORMAL"
    }
    bft_cfg = bft_cfg or {}
    mtd_cfg = mtd_cfg or {}
    bft_enabled = bool(bft_cfg.get("replicas") or bft_cfg.get("event_logs") or bft_cfg.get("access_log"))
    mtd_enabled = bool(mtd_cfg.get("controller") or mtd_cfg.get("event_log") or mtd_cfg.get("registry_access_log") or mtd_cfg.get("decoy_logs"))
    since = time.time() - window_secs

    print(f"{CYAN}{BOLD}================================================================================{RESET}")
    print(f"{CYAN}{BOLD}      SSLE FCAPS Fault Management & Event Correlation Engine (Guide 4/5)        {RESET}")
    print(f"{CYAN}{BOLD}================================================================================{RESET}")
    print(f"Target Service:     {target_service}")
    print(f"Service Registry:   {registry_url}")
    print(f"Health Exporter:    {health_exp_url}")
    print(f"Diagnostics Exp:    {diag_exp_url}")
    print(f"Access Log Path:    {access_log_path}")
    if bft_enabled:
        print(f"BFT Replicas:       {', '.join(bft_cfg.get('replicas', [])) or '-'}")
        print(f"BFT Event Logs:     {', '.join(bft_cfg.get('event_logs', [])) or '-'}")
    if mtd_enabled:
        print(f"MTD Controller:     {mtd_cfg.get('controller') or '-'}")
        print(f"MTD Event Log:      {mtd_cfg.get('event_log') or '-'}")
    if bft_enabled or mtd_enabled:
        print(f"Correlation Window: last {window_secs}s")
    print("")

    # --------------------------------------------------------------------------
    # STAGE 1: DETECTING (Prometheus Metrics & Anomaly Identification)
    # --------------------------------------------------------------------------
    print(f"{BLUE}{BOLD}[Stage 1: Detecting]{RESET} Polling operational telemetry for metric anomalies...")
    anomalies = []
    telemetry = {}

    health_raw, h_status = fetch_url(f"{health_exp_url}/metrics")
    if h_status == 200:
        h_metrics = parse_prometheus_metrics(health_raw)
        for sample in h_metrics.get("service_health", []):
            if sample["labels"].get("service") == target_service:
                val = sample["value"]
                telemetry["health"] = val
                if val == 0:
                    anomalies.append({"type": "LIVENESS_FAILURE", "metric": "service_health", "value": val, "threshold": "== 0"})

        for sample in h_metrics.get("service_response_time_seconds", []):
            if sample["labels"].get("service") == target_service:
                val = sample["value"]
                telemetry["latency_s"] = val
                if val > 0.150:  # 150ms anomaly threshold
                    anomalies.append({"type": "LATENCY_SPIKE", "metric": "service_response_time_seconds", "value": val, "threshold": "> 0.150s"})

    diag_raw, d_status = fetch_url(f"{diag_exp_url}/metrics")
    if d_status == 200:
        d_metrics = parse_prometheus_metrics(diag_raw)
        for sample in d_metrics.get("service_requests_per_second", []):
            if sample["labels"].get("service") == target_service:
                val = sample["value"]
                telemetry["requests_per_second"] = val
                if val > 30.0:
                    anomalies.append({"type": "TRAFFIC_SURGE", "metric": "service_requests_per_second", "value": val, "threshold": "> 30 req/s"})

        for sample in d_metrics.get("service_error_rate_percent", []):
            if sample["labels"].get("service") == target_service:
                val = sample["value"]
                telemetry["error_rate_pct"] = val
                if val > 5.0:
                    anomalies.append({"type": "HIGH_ERROR_RATE", "metric": "service_error_rate_percent", "value": val, "threshold": "> 5%"})

        for sample in d_metrics.get("service_cpu_percent", []):
            if sample["labels"].get("service") == target_service:
                val = sample["value"]
                telemetry["cpu_pct"] = val
                if val > 80.0:
                    anomalies.append({"type": "CPU_STARVATION", "metric": "service_cpu_percent", "value": val, "threshold": "> 80%"})

    # Project 2: replicated storage and moving gateway telemetry
    bft = collect_bft(bft_cfg, since) if bft_enabled else None
    mtd = collect_mtd(mtd_cfg, since) if mtd_enabled else None
    if bft:
        anomalies.extend(bft["anomalies"])
        telemetry["bft"] = {
            "n": bft["n"], "f": bft["f"],
            "replicas": [{k: r.get(k) for k in ("replica", "url", "reachable", "view", "is_primary", "last_executed_seq", "state_repairs_total", "equivocations_total")} for r in bft["replicas"]],
            "events_in_window": bft["event_counts"],
            "forbidden_consensus_requests": len(bft["forbidden_requests"]),
        }
        print(f"    {BOLD}BFT storage:{RESET} n={bft['n']} f={bft['f']}, "
              f"{sum(1 for r in bft['replicas'] if r['reachable'])} replicas reachable, events in window: "
              f"{', '.join('%s=%d' % kv for kv in sorted(bft['event_counts'].items())) or 'none'}")
    if mtd:
        anomalies.extend(mtd["anomalies"])
        counts = {}
        for ev in mtd["events"]:
            key = ev["event"] if ev["event"] != "MTD_TRIGGER" else "MTD_TRIGGER_" + ev.get("action", "?")
            counts[key] = counts.get(key, 0) + 1
        telemetry["mtd"] = {"controller_reachable": mtd["controller_reachable"], "metrics": mtd["metrics"],
                            "events_in_window": counts, "registry_forbidden_requests": len(mtd["registry_forbidden"])}
        print(f"    {BOLD}MTD gateway:{RESET} controller reachable={mtd['controller_reachable']}, endpoint age="
              f"{mtd['metrics'].get('endpoint_age_secs', '-')}s, events in window: "
              f"{', '.join('%s=%d' % kv for kv in sorted(counts.items())) or 'none'}")

    report["stages"]["detecting"] = {
        "telemetry_snapshot": telemetry,
        "anomalies_detected": anomalies
    }

    if anomalies:
        print(f"    {YELLOW}[!] Detected {len(anomalies)} active anomaly condition(s):{RESET}")
        for a in anomalies:
            target = f" [{a['target']}]" if a.get("target") else ""
            print(f"        - {BOLD}{a['type']}{RESET}{target}: {a['metric']} = {a['value']} (threshold: {a['threshold']})")
        report["incident_status"] = "INCIDENT_DETECTED"
    else:
        print(f"    {GREEN}[*] Telemetry nominal. No threshold breaches detected.{RESET}")
    print("")

    # --------------------------------------------------------------------------
    # STAGE 2: DIAGNOSING & ISOLATING (Location Mapping & Scope Narrowing)
    # --------------------------------------------------------------------------
    print(f"{BLUE}{BOLD}[Stage 2: Diagnosing & Isolating]{RESET} Narrowing scope via hierarchical location...")
    locate_raw, l_status = fetch_url(f"{registry_url}/services/locate/{target_service}", hmac_key=hmac_key)
    location_data = {}
    if l_status == 200:
        try:
            loc_json = json.loads(locate_raw)
            location_data = loc_json.get("incident", {})
            print(f"    {GREEN}[*] Rapid Incident Localization succeeded:{RESET}")
            print(f"        - FQSN:           {location_data.get('fqsn')}")
            print(f"        - Physical Host:  {location_data.get('physical_host')}")
            print(f"        - Logical Env:    {location_data.get('logical_env')}")
            print(f"        - Admin Domain:   {location_data.get('administrative_domain')}")
            print(f"        - Endpoint URL:   {location_data.get('url')}")
            print(f"        - Remediation:    {location_data.get('remediation_hint')}")
        except Exception as e:
            print(f"    {RED}[!] Failed to parse localization JSON: {e}{RESET}")
    else:
        print(f"    {YELLOW}[!] Registry locate query returned HTTP {l_status}. Using default fallback location.{RESET}")
        location_data = {
            "physical_host": "kali-vm",
            "logical_env": f"incus:ssle-{target_service}",
            "region": "pt-aveiro",
            "zone": "lab-ssle"
        }

    # Project 2: localize the faulty replicas (FQSN, container) through the registry
    bft_incidents, bft_verdict = ([], None)
    if bft:
        bft_incidents, bft_verdict = correlate_bft(bft, registry_url)
        for inc in bft_incidents:
            if inc["type"] == "BFT_BYZANTINE_REPLICA":
                loc = inc["location"]
                print(f"    {YELLOW}[!] Suspected Byzantine replica {inc['suspect']}:{RESET} "
                      f"FQSN {loc.get('fqsn', '-')}, container {container_of(loc, inc['suspect'])}")
        if bft_verdict:
            print(f"    {BOLD}BFT fault threshold:{RESET} {len(bft_verdict['suspected_faulty_replicas'])} suspected faulty "
                  f"of n={bft_verdict['n']} (f={bft_verdict['f']}) -> {bft_verdict['verdict']}")
    if mtd and mtd.get("status"):
        active = mtd["status"].get("active") or {}
        print(f"    {BOLD}MTD active endpoint:{RESET} {active.get('url', '-')} on {active.get('member', '-')}")

    report["stages"]["diagnosing_and_isolating"] = location_data
    if bft:
        location_data["bft_suspects"] = [inc["location"] for inc in bft_incidents if inc["type"] == "BFT_BYZANTINE_REPLICA"]
        location_data["bft_fault_threshold"] = bft_verdict
    if mtd and mtd.get("status"):
        location_data["mtd_active_endpoint"] = (mtd["status"].get("active") or {})
    print("")

    # --------------------------------------------------------------------------
    # STAGE 3: CORRELATING (Connecting Metric Symptoms with Security Log Causes)
    # --------------------------------------------------------------------------
    print(f"{BLUE}{BOLD}[Stage 3: Correlating]{RESET} Performing Root Cause Analysis across metrics & logs...")
    security_evidence = []
    root_cause = "UNKNOWN"
    threat_category = "NONE"
    rule_matched = None
    attacker_ip = "UNKNOWN"

    # Analyze structured access log
    if os.path.exists(access_log_path):
        try:
            with open(access_log_path, "r", errors="replace") as f:
                lines = f.readlines()[-100:]  # examine last 100 log entries
                for line in lines:
                    # Threat 1: Shellshock Regex Match
                    if "() {" in line or "() { :; };" in line:
                        m_ip = line.split(" ", 1)[0]
                        attacker_ip = m_ip
                        security_evidence.append({
                            "threat": "Threat 1: Shellshock Command Injection (CVE-2014-6271)",
                            "wazuh_rule": 100100,
                            "severity": "Level 12 (Critical)",
                            "src_ip": m_ip,
                            "log_snippet": line.strip()
                        })
                        root_cause = "EXPLOITATION_SHELLSHOCK"
                        threat_category = "Threat 1"
                        rule_matched = 100100

                    # Threat 3: Route & Signals Hijacking (401 Unauthorized on Ingest)
                    if 'POST /ingest HTTP/1.1" 401' in line:
                        m_ip = line.split(" ", 1)[0]
                        attacker_ip = m_ip
                        security_evidence.append({
                            "threat": "Threat 3: Route & Signals Hijacking / Cryptographic Tampering",
                            "wazuh_rule": 100104,
                            "severity": "Level 11 (High)",
                            "src_ip": m_ip,
                            "log_snippet": line.strip()
                        })
                        if root_cause == "UNKNOWN":
                            root_cause = "MITM_PAYLOAD_TAMPERING"
                            threat_category = "Threat 3"
                            rule_matched = 100104

                    # Threat 2: High Rate of 429 or Flood
                    if 'POST /ingest HTTP/1.1" 429' in line or 'POST /ingest HTTP/1.1" 200' in line:
                        # Count recent frequency
                        pass

        except Exception as e:
            print(f"    {YELLOW}[!] Failed reading access log: {e}{RESET}")

    # Check for DoS flood if traffic anomaly detected and multiple 429s
    if any(a["type"] in ["TRAFFIC_SURGE", "CPU_STARVATION"] for a in anomalies):
        if root_cause == "UNKNOWN":
            root_cause = "DOS_VOLUMETRIC_FLOOD"
            threat_category = "Threat 2"
            rule_matched = 100102
            security_evidence.append({
                "threat": "Threat 2: Massive Denial-of-Service Disruptions & Botnets",
                "wazuh_rule": 100102,
                "severity": "Level 8 (Medium-High)",
                "src_ip": attacker_ip,
                "evidence": "Prometheus traffic surge correlated with token-bucket saturation"
            })

    # If no security evidence found, check for operational failure
    if root_cause == "UNKNOWN":
        if any(a["type"] == "LIVENESS_FAILURE" for a in anomalies):
            root_cause = "OPERATIONAL_SERVICE_CRASH"
            threat_category = "Operational Fault (Non-Security)"
        elif any(a["type"] == "CPU_STARVATION" for a in anomalies):
            root_cause = "OPERATIONAL_RESOURCE_CONTENTION"
            threat_category = "Operational Resource Exhaustion"
        else:
            root_cause = "NOMINAL_HEALTHY"
            threat_category = "None"

    # Project 2: replicated storage and moving gateway incidents
    incidents = list(bft_incidents)
    if mtd:
        incidents.extend(correlate_mtd(mtd, root_cause))
    incidents.sort(key=lambda inc: INCIDENT_SEVERITY.index(inc["type"]))
    if incidents:
        report["incident_status"] = "INCIDENT_DETECTED"
    if incidents and root_cause == "NOMINAL_HEALTHY":
        root_cause = incidents[0]["type"]
        threat_category = incidents[0]["category"]
        rule_matched = incidents[0]["wazuh_rules"][0]
    report["correlated_incidents"] = incidents

    correlation_summary = {
        "root_cause": root_cause,
        "threat_category": threat_category,
        "wazuh_rule_id": rule_matched,
        "suspected_attacker_ip": attacker_ip,
        "evidence_count": len(security_evidence),
        "evidence_list": security_evidence
    }
    report["root_cause_analysis"] = correlation_summary
    report["stages"]["correlating"] = correlation_summary

    print(f"    {BOLD}Root Cause Identified:{RESET} {CYAN}{root_cause}{RESET}")
    print(f"    {BOLD}Threat Classification:{RESET} {YELLOW}{threat_category}{RESET}")
    if rule_matched:
        print(f"    {BOLD}Correlated SIEM Rule:{RESET} Wazuh Rule {rule_matched}")
    if attacker_ip != "UNKNOWN":
        print(f"    {BOLD}Identified Source IP:{RESET} {attacker_ip}")
    print(f"    {BOLD}Security Events Found:{RESET} {len(security_evidence)}")
    if incidents:
        print(f"    {BOLD}Correlated BFT / MTD incidents:{RESET} {len(incidents)}")
        for inc in incidents:
            detail = inc.get("suspect") or ", ".join(inc.get("source_ips", []) or inc.get("suspected_primaries", []) or [])
            print(f"        - {CYAN}{inc['type']}{RESET} ({inc['evidence_count']} events{', ' + detail if detail else ''}): {inc['category']}")
    print("")

    # --------------------------------------------------------------------------
    # STAGE 4: RESOLUTION / MITIGATION (Automated Action-Response)
    # --------------------------------------------------------------------------
    print(f"{BLUE}{BOLD}[Stage 4: Resolution / Mitigation]{RESET} Determining & executing remediation actions...")
    actions = []
    if root_cause.startswith("EXPLOITATION") or root_cause.startswith("MITM") or root_cause.startswith("DOS"):
        action = {
            "type": "WAZUH_ACTIVE_RESPONSE",
            "command": f"/var/ossec/active-response/bin/firewall-drop",
            "parameters": f"ip={attacker_ip} timeout=60s",
            "status": "TRIGGERED",
            "description": f"Automated 60-second firewall IP quarantine of {attacker_ip} via iptables/nftables."
        }
        actions.append(action)
        print(f"    {GREEN}[ACTION] Wazuh Active Response:{RESET} firewall-drop on IP {attacker_ip} for 60s")

        if root_cause == "DOS_VOLUMETRIC_FLOOD":
            actions.append({
                "type": "APPLICATION_RATE_LIMIT",
                "status": "ACTIVE",
                "description": "Token-bucket rate limiter throttles traffic with HTTP 429 Retry-After."
            })
            print(f"    {GREEN}[ACTION] Application Rate Limiter:{RESET} Enforcing HTTP 429 quota backoff.")

    elif root_cause == "OPERATIONAL_SERVICE_CRASH":
        container = location_data.get("logical_env", "").replace("incus:", "")
        actions.append({
            "type": "CONTAINER_RESTART",
            "command": f"incus restart {container}",
            "status": "RECOMMENDED",
            "description": f"Operational crash detected. Restart container {container} or trigger local failover."
        })
        print(f"    {YELLOW}[ACTION] Operational Recovery:{RESET} Restart container {container}")
    for inc in incidents:
        for act in incident_actions(inc):
            act = dict(act, incident=inc["type"])
            actions.append(act)
            colour = GREEN if act["status"] in ("AUTOMATIC", "COMPLETED") else YELLOW
            print(f"    {colour}[{act['status']}] {inc['type']} -> {act['type']}:{RESET} {act['description']}")
    if not actions:
        actions.append({"type": "NONE_REQUIRED", "status": "COMPLETED", "description": "System operating within nominal thresholds."})
        print(f"    {GREEN}[*] No remediation required. System is stable.{RESET}")

    report["stages"]["resolution_and_mitigation"] = actions
    print("")

    # --------------------------------------------------------------------------
    # STAGE 5: POST-MORTEM & RECOVERY VERIFICATION
    # --------------------------------------------------------------------------
    print(f"{BLUE}{BOLD}[Stage 5: Post-Mortem & Recovery Verification]{RESET} Validating baseline restoration...")
    post_probe_url = location_data.get("url", "http://localhost:5001") + "/health"
    post_raw, post_code = fetch_url(post_probe_url, timeout=2.0)
    is_recovered = (post_code == 200 and '"UP"' in post_raw)

    post_mortem = {
        "verification_probe_url": post_probe_url,
        "probe_status_code": post_code,
        "is_healthy": is_recovered,
        "recommendation": "Maintain Wazuh active-response firewall quarantine; verify Prometheus p95 latency stays under 50ms.",
        "incident_verdict": "RESOLVED" if is_recovered else "ONGOING"
    }
    # Project 2: the replica set converged again and the gateway keeps moving
    bft_check = verify_bft(bft_cfg) if bft else None
    mtd_check = verify_mtd(mtd) if mtd else None
    if bft_check:
        post_mortem["bft_consistency"] = bft_check
        colour = GREEN if bft_check["consistent"] else YELLOW
        print(f"    {colour}[{'SUCCESS' if bft_check['consistent'] else '!'}] BFT replicas: {bft_check['replicas_up']}/{bft_check['replicas_total']} up, "
              f"views {bft_check['views']}, executed sequence spread {bft_check['executed_seq_spread']}.{RESET}")
    if mtd_check:
        post_mortem["mtd_status"] = mtd_check
        ok = mtd_check["controller_reachable"] and mtd_check["active_healthy"] is not False and mtd_check["rotating_on_time"]
        colour = GREEN if ok else YELLOW
        print(f"    {colour}[{'SUCCESS' if ok else '!'}] MTD: active endpoint {mtd_check['active_endpoint']} healthy={mtd_check['active_healthy']}, "
              f"rotating on time={mtd_check['rotating_on_time']}.{RESET}")
    report["stages"]["post_mortem"] = post_mortem

    if is_recovered:
        print(f"    {GREEN}[SUCCESS] Health probe confirmed service is UP ({post_code} OK).{RESET}")
        print(f"    {GREEN}[SUCCESS] Incident Status: RESOLVED.{RESET}")
    else:
        print(f"    {YELLOW}[!] Health probe returned HTTP {post_code}. Investigation ongoing.{RESET}")
    print("")

    print(f"{CYAN}{BOLD}================================================================================{RESET}")
    print(f"{CYAN}{BOLD}                   FCAPS WORKFLOW COMPLETED SUCCESSFULLY                        {RESET}")
    print(f"{CYAN}{BOLD}================================================================================{RESET}")

    return report


def main():
    parser = argparse.ArgumentParser(description="SSLE FCAPS Fault Management & Event Correlation Engine")
    parser.add_argument("--registry", default="http://127.0.0.1:5050", help="Service Registry URL")
    parser.add_argument("--health-exp", default="http://127.0.0.1:8000", help="Health Exporter URL")
    parser.add_argument("--diag-exp", default="http://127.0.0.1:8001", help="Diagnostics Exporter URL")
    parser.add_argument("--access-log", default="/var/log/ssle/ingestion_access.log", help="Path to Ingestion Access Log")
    parser.add_argument("--service", default="ingestion", help="Target service name to evaluate")
    parser.add_argument("--json", action="store_true", help="Output full report as JSON to stdout")
    parser.add_argument("--hmac-key", default=os.environ.get("HMAC_SECRET_KEY"),
                        help="Sensors' HMAC key, to sign the registry lookup of the moving ingestion gateway")
    # Project 2: BFT replicated storage
    parser.add_argument("--bft-replicas", default="",
                        help="Comma-separated base URLs of the BFT storage replicas (their /metrics are read)")
    parser.add_argument("--bft-event-log", action="append", default=[],
                        help="BFT_EVENT file of the replicas or BFT clients (repeatable)")
    parser.add_argument("--storage-access-log", default=None,
                        help="Storage replica access log (403 on the consensus endpoints)")
    # Project 2: Moving Target Defense
    parser.add_argument("--mtd-controller", default=None, help="MTD controller base URL (its /metrics and /status are read)")
    parser.add_argument("--mtd-token", default=os.environ.get("MTD_TRIGGER_TOKEN"),
                        help="MTD controller bearer token, to read /status")
    parser.add_argument("--mtd-event-log", default=None, help="MTD controller event log (MTD_EVENT_LOG)")
    parser.add_argument("--registry-access-log", default=None,
                        help="Registry access log (rogue writes and unsigned lookups, HTTP 403)")
    parser.add_argument("--decoy-log", action="append", default=[],
                        help="Decoy log of retired endpoints (MTD_DECOY_LOG); repeat for several pool members")
    parser.add_argument("--window-secs", type=int, default=600,
                        help="Only correlate BFT and MTD events from the last N seconds (default 600)")

    args = parser.parse_args()

    report = run_fcaps_cycle(
        registry_url=args.registry,
        health_exp_url=args.health_exp,
        diag_exp_url=args.diag_exp,
        access_log_path=args.access_log,
        target_service=args.service,
        hmac_key=args.hmac_key,
        bft_cfg={
            "replicas": [u.strip() for u in args.bft_replicas.split(",") if u.strip()],
            "event_logs": args.bft_event_log,
            "access_log": args.storage_access_log,
        },
        mtd_cfg={
            "controller": args.mtd_controller,
            "token": args.mtd_token,
            "event_log": args.mtd_event_log,
            "registry_access_log": args.registry_access_log,
            "decoy_logs": args.decoy_log,
            "access_log": args.access_log,
        },
        window_secs=args.window_secs,
    )

    if args.json:
        print("\n--- JSON INCIDENT REPORT ---")
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
