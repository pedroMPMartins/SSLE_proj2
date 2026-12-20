#!/usr/bin/env python3
"""
SSLE Project 2: offline validation of the monitoring and SIEM configuration.

Run by test_runner.sh (no Prometheus or Wazuh needed). It checks:

  Prometheus / Alertmanager
    - prometheus.yml, alertmanager.yml and prometheus_alerts.yml parse and have the expected
      jobs, receivers and rule structure (alert, expr, severity, tier, fcaps_stage, summary,
      description; unique names);
    - only the MTD reactive trigger group can reach the MTD controller (service="ingestion");
    - every bft_* and mtd_* metric used by an alert is exported by the code;
    - with promtool on PATH: promtool check config / check rules / test rules
      (monitoring/prometheus_alerts_test.yml); without it, a warning.

  Wazuh
    - decoders and rules are well-formed, rule IDs are unique, every parent reference exists;
    - the active responses (firewall-drop, mtd-rotate) list the same rules in ossec.conf and
      deploy.sh, all of them defined, and none of the alert-only Project 2 rules;
    - a small emulator of the custom decoders and rules (PCRE2 patterns, if_sid, if_group,
      decoded_as, field, match, frequency with same_source_ip / same_field) fires the expected
      rule for every line of monitoring/wazuh/rule_samples.txt and for frequency scenarios;
    - optionally (--log), real log files captured during the test run: every BFT and MTD
      event line must be decoded, and the --expect rules must fire at least once.

With --alerts-only (used by run.sh) the configuration checks are skipped: the --log files are
replayed through the emulator and the alerts are printed, one row per rule (level, number of
alerts, active response from ossec.conf, last alert with its fields filled in).

The emulator approximates wazuh-analysisd for these rules only; deploy.sh runs the same
samples through wazuh-logtest on the deployed manager (monitoring/wazuh/verify_rules.sh).

Exit code: 0 when every check passes, 1 otherwise.
"""

import argparse
import datetime
import os
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

try:
    import yaml
except ImportError:  # pragma: no cover - reported as a failure below
    yaml = None

GREEN = "\033[0;32m"
RED = "\033[0;31m"
YELLOW = "\033[1;33m"
BLUE = "\033[0;34m"
NC = "\033[0m"

FAILURES = []

# Alert-only Project 2 rules: they must never fire an active response
ALERT_ONLY_RULES = {"100109", "100110", "100111"} | {str(i) for i in range(100200, 100300)} | {str(i) for i in range(100300, 100400)}
# Built-in Wazuh parents referenced by the custom rules (the web access log rule group)
BUILTIN_WEB_GROUPS = "web,accesslog,access_log"


def ok(msg):
    print(f"{GREEN}[SUCCESS]{NC} {msg}")


def fail(msg):
    print(f"{RED}[ERROR]{NC} {msg}")
    FAILURES.append(msg)


def warn(msg):
    print(f"{YELLOW}[WARNING]{NC} {msg}")


def info(msg):
    print(f"{BLUE}[INFO]{NC} {msg}")


def check(cond, success, failure):
    if cond:
        ok(success)
    else:
        fail(failure)
    return cond


# ==============================================================================
# Prometheus and Alertmanager
# ==============================================================================

def exported_metrics(repo):
    """Metric names written by the BFT replica and MTD controller /metrics handlers."""
    names = {"up"}
    for rel in ("internal/bft/http.go", "internal/mtd/http.go", "internal/function/request_metrics.go"):
        path = os.path.join(repo, rel)
        if os.path.exists(path):
            with open(path) as f:
                names |= set(re.findall(r"\b((?:bft|mtd)_[a-z_]+)\b", f.read()))
    return names


def check_prometheus(repo):
    print("\n--- Prometheus and Alertmanager ---")
    if yaml is None:
        fail("PyYAML is not installed (python3-yaml); cannot parse the Prometheus configuration")
        return
    mon = os.path.join(repo, "monitoring")
    try:
        prom = yaml.safe_load(open(os.path.join(mon, "prometheus.yml")))
        am = yaml.safe_load(open(os.path.join(mon, "alertmanager.yml")))
        alerts = yaml.safe_load(open(os.path.join(mon, "prometheus_alerts.yml")))
    except (OSError, yaml.YAMLError) as e:
        fail(f"Monitoring YAML does not parse: {e}")
        return
    ok("prometheus.yml, alertmanager.yml and prometheus_alerts.yml parse")

    jobs = {j["job_name"]: j for j in prom.get("scrape_configs", [])}
    for job in ("bft_storage", "mtd_controller", "ingestion_mtd"):
        check(job in jobs, f"Scrape job '{job}' is configured", f"Scrape job '{job}' is missing from prometheus.yml")
    if "bft_storage" in jobs:
        files = [f for sd in jobs["bft_storage"].get("file_sd_configs", []) for f in sd.get("files", [])]
        check("/etc/prometheus/bft_targets.json" in files, "bft_storage reads its targets from /etc/prometheus/bft_targets.json (written by deploy.sh)",
              "bft_storage does not use /etc/prometheus/bft_targets.json")
    check("prometheus_alerts.yml" in prom.get("rule_files", []), "prometheus.yml loads prometheus_alerts.yml",
          "prometheus.yml does not load prometheus_alerts.yml")

    routes = am.get("route", {}).get("routes", [])
    mtd_routes = [r for r in routes if r.get("receiver") == "mtd-controller"]
    check(len(mtd_routes) == 1 and mtd_routes[0].get("matchers") == ['service = "ingestion"'],
          "Alertmanager sends only service=\"ingestion\" alerts to the MTD controller",
          f"Unexpected Alertmanager routes to the MTD controller: {mtd_routes}")

    exported = exported_metrics(repo)
    seen = set()
    problems = []
    groups = alerts.get("groups", [])
    for g in groups:
        for r in g.get("rules", []):
            name = r.get("alert", "<unnamed>")
            if name in seen:
                problems.append(f"duplicate alert name {name}")
            seen.add(name)
            labels = r.get("labels", {})
            ann = r.get("annotations", {})
            for key in ("severity", "tier", "fcaps_stage"):
                if key not in labels:
                    problems.append(f"{name}: missing label {key}")
            for key in ("summary", "description"):
                if key not in ann:
                    problems.append(f"{name}: missing annotation {key}")
            expr = str(r.get("expr", ""))
            if not expr.strip():
                problems.append(f"{name}: empty expr")
            if g["name"] != "ssle_mtd_reactive_triggers":
                # Only the reactive trigger may carry service="ingestion" (it rotates the gateway)
                if labels.get("service") == "ingestion" or 'service="ingestion"' in expr.replace(" ", ""):
                    problems.append(f"{name}: carries service=\"ingestion\" and would trigger an MTD rotation")
                if "ingestion_mtd" in expr and not expr.strip().startswith("absent("):
                    problems.append(f"{name}: keeps the ingestion_mtd labels (service=\"ingestion\") and would trigger a rotation")
            unquoted = re.sub(r'"[^"]*"', '""', expr)  # label values such as job="bft_storage"
            for metric in set(re.findall(r"\b((?:bft|mtd)_[a-z_]+)\b", unquoted)):
                base = re.sub(r"_(sum|count|bucket)$", "", metric)
                if metric not in exported and base not in exported:
                    problems.append(f"{name}: metric {metric} is not exported by the code")
    p2 = [r["alert"] for g in groups if g["name"] in ("ssle_bft_storage_alerts", "ssle_mtd_health_alerts") for r in g["rules"]]
    check(not problems, f"{len(seen)} alert rules well-formed ({len(p2)} BFT and MTD health alerts); metrics exist and routing is safe",
          "Alert rule problems: " + "; ".join(problems))

    promtool = shutil.which("promtool")
    if not promtool:
        warn("promtool not found on PATH: skipping promtool check config/rules and the alert unit tests "
             "(monitoring/prometheus_alerts_test.yml). Install it (e.g. apt install prometheus) to run them.")
        return
    with tempfile.TemporaryDirectory() as tmp:
        rendered = open(os.path.join(mon, "prometheus.yml")).read()
        rendered = rendered.replace("__MTD_CONTROLLER_ADDR__", "127.0.0.1:7070").replace("__MTD_TRIGGER_TOKEN__", "token")
        rendered = rendered.replace("/etc/prometheus/bft_targets.json", os.path.join(tmp, "bft_targets.json"))
        open(os.path.join(tmp, "prometheus.yml"), "w").write(rendered)
        open(os.path.join(tmp, "bft_targets.json"), "w").write('[{"targets": ["127.0.0.1:5011"]}]\n')
        shutil.copy(os.path.join(mon, "prometheus_alerts.yml"), tmp)
        for args, what in (([promtool, "check", "config", os.path.join(tmp, "prometheus.yml")], "promtool check config"),
                           ([promtool, "check", "rules", os.path.join(mon, "prometheus_alerts.yml")], "promtool check rules")):
            res = subprocess.run(args, capture_output=True, text=True)
            check(res.returncode == 0, f"{what} passed", f"{what} failed:\n{res.stdout}{res.stderr}")
    test_file = os.path.join(mon, "prometheus_alerts_test.yml")
    if os.path.exists(test_file):
        res = subprocess.run([promtool, "test", "rules", test_file], capture_output=True, text=True, cwd=mon)
        check(res.returncode == 0, "promtool test rules (alert unit tests) passed",
              f"promtool test rules failed:\n{res.stdout}{res.stderr}")


# ==============================================================================
# Wazuh: parsing
# ==============================================================================

def parse_xml_fragment(path):
    """Wazuh files may hold several top-level elements; wrap them in a root."""
    with open(path) as f:
        return ET.fromstring("<root>" + f.read() + "</root>")


def pcre(pattern):
    """Wazuh PCRE2 patterns used here are compatible with Python re."""
    return re.compile(pattern)


class Decoder:
    def __init__(self, el):
        self.name = el.get("name")
        self.parent = el.findtext("parent")
        self.type = el.findtext("type") or "syslog"
        pm = el.find("prematch")
        self.prematch = pcre(pm.text) if pm is not None and pm.get("type") == "pcre2" else None
        self.prematch_raw = pm.text if pm is not None else None
        rg = el.find("regex")
        self.regex = pcre(rg.text) if rg is not None and rg.get("type") == "pcre2" else None
        self.order = [o.strip() for o in (el.findtext("order") or "").split(",") if o.strip()]


class Rule:
    def __init__(self, el, groups):
        self.id = el.get("id")
        self.level = int(el.get("level", "0"))
        self.frequency = int(el.get("frequency", "0"))
        self.timeframe = int(el.get("timeframe", "0"))
        self.groups = groups + [g for g in (el.findtext("group") or "").split(",") if g]
        self.if_sid = [s.strip() for s in (el.findtext("if_sid") or "").replace(",", " ").split() if s.strip()]
        self.if_group = el.findtext("if_group")
        self.if_matched_sid = el.findtext("if_matched_sid")
        self.if_matched_group = el.findtext("if_matched_group")
        self.decoded_as = el.findtext("decoded_as")
        self.same_source_ip = el.find("same_source_ip") is not None
        self.same_field = el.findtext("same_field")
        self.has_list = el.find("list") is not None
        self.match = el.find("match")
        self.id_match = el.findtext("id")
        self.fields = [(f.get("name"), pcre(f.text) if f.get("type") == "pcre2" else f.text) for f in el.findall("field")]
        self.description = " ".join((el.findtext("description") or "").split())
        self.children = []
        self.composites = []

    def emulated(self):
        return not self.has_list and not self.if_matched_group


def os_match(pattern, text):
    """Wazuh os_match: literal alternatives separated by '|', case-insensitive."""
    text = (text or "").lower()
    return any(alt.lower() in text for alt in pattern.split("|"))


def load_wazuh(repo):
    wdir = os.path.join(repo, "monitoring", "wazuh")
    dec_root = parse_xml_fragment(os.path.join(wdir, "decoders", "local_decoder.xml"))
    rule_root = parse_xml_fragment(os.path.join(wdir, "rules", "local_rules.xml"))
    decoders = [Decoder(el) for el in dec_root.findall("decoder")]
    rules = []
    for grp in rule_root.findall("group"):
        names = [g for g in grp.get("name", "").split(",") if g]
        for el in grp.findall("rule"):
            rules.append(Rule(el, names))
    return decoders, rules


# ==============================================================================
# Wazuh: emulator
# ==============================================================================

class Emulator:
    def __init__(self, decoders, rules):
        self.parents = [d for d in decoders if not d.parent]
        self.children = {}
        for d in decoders:
            if d.parent:
                self.children.setdefault(d.parent, []).append(d)
        self.rules = {r.id: r for r in rules}
        self.top = []          # decoded_as rules without a parent rule
        self.web_children = []  # children of the built-in web access log rule (if_group web)
        for r in rules:
            if r.if_sid:
                for sid in r.if_sid:
                    if sid in self.rules:
                        self.rules[sid].children.append(r)
            elif r.if_matched_sid:
                if r.if_matched_sid in self.rules:
                    self.rules[r.if_matched_sid].composites.append(r)
            elif r.if_group:
                self.web_children.append(r)
            elif r.decoded_as:
                self.top.append(r)
        self.history = {}  # rule id -> [(time, event)]

    def decode(self, line):
        for d in self.parents:
            if d.prematch and d.prematch.search(line):
                fields = {}
                for c in [d] + self.children.get(d.name, []):
                    if c.regex:
                        m = c.regex.search(line)
                        if m:
                            for k, v in zip(c.order, m.groups()):
                                if v is not None:
                                    fields[k] = v
                return {"decoder": d.name, "type": d.type, "fields": fields, "log": line}
        return None

    def rule_matches(self, r, ev):
        if not r.emulated():
            return False
        if r.decoded_as and ev["decoder"] != r.decoded_as:
            return False
        if r.match is not None:
            if r.match.get("type") == "pcre2":
                if not pcre(r.match.text).search(ev["log"]):
                    return False
            elif not os_match(r.match.text, ev["log"]):
                return False
        if r.id_match and not os_match(r.id_match, ev["fields"].get("id")):
            return False
        for name, pat in r.fields:
            val = ev["fields"].get(name)
            if val is None:
                return False
            if hasattr(pat, "search"):
                if not pat.search(val):
                    return False
            elif not os_match(pat, val):
                return False
        return True

    def composite_fires(self, comp, ev, now):
        past = [(t, e) for t, e in self.history.get(comp.if_matched_sid, []) if now - t <= comp.timeframe]
        if comp.same_source_ip:
            past = [(t, e) for t, e in past if e["fields"].get("srcip") == ev["fields"].get("srcip")]
        if comp.same_field:
            past = [(t, e) for t, e in past if e["fields"].get(comp.same_field) == ev["fields"].get(comp.same_field)]
        return len(past) >= comp.frequency

    def descend(self, rule, ev, now):
        """Records the match of rule, then returns the deepest matching descendant."""
        self.history.setdefault(rule.id, []).append((now, ev))
        for comp in rule.composites:
            if self.composite_fires(comp, ev, now):
                self.history.setdefault(comp.id, []).append((now, ev))
                return comp
        for child in rule.children:
            if self.rule_matches(child, ev):
                return self.descend(child, ev, now)
        return rule

    def process(self, line, now):
        """Returns (decoded event, fired rule) for one log line."""
        ev = self.decode(line)
        if ev is None:
            return None, None
        if ev["type"] == "web-log":
            # Parent: the built-in web access log rule (groups web, accesslog)
            ev["fields"].setdefault("srcip", ev["fields"].get("srcip"))
            for r in self.web_children:
                if any(os_match(g, BUILTIN_WEB_GROUPS) for g in r.if_group.split("|")) and self.rule_matches(r, ev):
                    return ev, self.descend(r, ev, now)
            return ev, None
        for r in self.top:
            if self.rule_matches(r, ev):
                return ev, self.descend(r, ev, now)
        return ev, None


# ==============================================================================
# Wazuh: checks
# ==============================================================================

def ar_rule_lists(text):
    """rules_id lists of the firewall-drop and mtd-rotate active responses in a text."""
    out = {}
    for cmd in ("firewall-drop", "mtd-rotate"):
        lists = re.findall(r"<command>" + cmd + r"</command>\s*<location>[^<]*</location>\s*<rules_id>([^<]*)</rules_id>", text)
        out[cmd] = [sorted(s.strip() for s in l.split(",")) for l in lists]
    return out


def check_wazuh_structure(repo, decoders, rules):
    print("\n--- Wazuh decoders, rules and active responses ---")
    ids = [r.id for r in rules]
    dup = sorted(set(i for i in ids if ids.count(i) > 1))
    check(not dup, f"{len(ids)} custom rules with unique IDs", f"Duplicate Wazuh rule IDs: {dup}")
    known = set(ids)
    dec_names = {d.name for d in decoders}
    problems = []
    for r in rules:
        for sid in r.if_sid + ([r.if_matched_sid] if r.if_matched_sid else []):
            if sid not in known:
                problems.append(f"rule {r.id} refers to unknown rule {sid}")
        if r.decoded_as and r.decoded_as not in dec_names:
            problems.append(f"rule {r.id} decoded_as unknown decoder {r.decoded_as}")
        if r.same_field and r.same_field not in {o for d in decoders for o in d.order}:
            problems.append(f"rule {r.id} same_field {r.same_field} is not extracted by any decoder")
        for name, _ in r.fields:
            if name not in {o for d in decoders for o in d.order}:
                problems.append(f"rule {r.id} field {name} is not extracted by any decoder")
    for d in decoders:
        if d.parent and d.parent not in dec_names:
            problems.append(f"decoder {d.name} has unknown parent {d.parent}")
        if d.prematch_raw and not d.prematch:
            problems.append(f"decoder {d.name} prematch is not PCRE2")
    check(not problems, "Every rule and decoder reference resolves (parents, decoders, extracted fields)",
          "Wazuh reference problems: " + "; ".join(problems))

    ossec = open(os.path.join(repo, "monitoring", "wazuh", "ossec.conf")).read()
    deploy = open(os.path.join(repo, "deploy.sh")).read()
    tpl, dep = ar_rule_lists(ossec), ar_rule_lists(deploy)
    for cmd in ("firewall-drop", "mtd-rotate"):
        lists = tpl[cmd] + dep[cmd]
        same = len(lists) >= 2 and all(l == lists[0] for l in lists)
        defined = all(i in known for l in lists for i in l)
        alert_only = not any(i in ALERT_ONLY_RULES for l in lists for i in l)
        check(same and defined and alert_only,
              f"Active response {cmd} fires on rules {','.join(lists[0]) if lists else '-'} (same in ossec.conf and deploy.sh, all defined, no alert-only Project 2 rule)",
              f"Active response {cmd} rule lists are inconsistent: ossec.conf={tpl[cmd]} deploy.sh={dep[cmd]}")
    for path in ("/var/log/ssle/bft_events.log", "/var/log/ssle/mtd/mtd_events.log", "/var/log/ssle/mtd_decoy.log"):
        check(path in ossec and path in deploy, f"{path} is collected (ossec.conf template and deploy.sh)",
              f"{path} is not collected in both ossec.conf and deploy.sh")


def check_wazuh_samples(repo, emu):
    print("\n--- Wazuh rule samples (emulated decoders and rules) ---")
    path = os.path.join(repo, "monitoring", "wazuh", "rule_samples.txt")
    total, bad = 0, []
    t = 0
    for raw in open(path):
        raw = raw.rstrip("\n")
        if not raw.strip() or raw.startswith("#"):
            continue
        expected, line = raw.split("\t", 1)
        t += 1000  # isolate samples from each other's frequency windows
        ev, rule = emu.process(line, t)
        got = rule.id if rule else None
        total += 1
        if got != expected:
            bad.append(f"expected {expected}, got {got} (decoder {ev['decoder'] if ev else None}): {line[:110]}")
    check(not bad, f"All {total} rule samples fire their expected rule", "Rule sample mismatches:\n  " + "\n  ".join(bad))
    skipped = sorted(r.id for r in emu.rules.values() if not r.emulated())
    if skipped:
        info(f"Not emulated (CDB lists or if_matched_group, checked by wazuh-logtest at deploy time): {', '.join(skipped)}")


def check_wazuh_frequency(emu_factory):
    print("\n--- Wazuh frequency rules (emulated) ---")
    ts = "2026-12-19T12:00:00Z"

    def run(lines, step=1):
        emu = emu_factory()
        fired = []
        for i, line in enumerate(lines):
            _, rule = emu.process(line, i * step)
            fired.append(rule.id if rule else None)
        return fired

    div = lambda rid: f"[BFT_EVENT] ts={ts} type=divergent_reply client=ingestion seq=1 divergent_replicas=[{rid}] agreeing_replicas=[r1 r2]"
    vc = lambda rid: f"[BFT_EVENT] ts={ts} type=view_change replica={rid} fqsn=x.{rid}.storage-replica from_view=0 to_view=1 suspected_primary=r1 new_primary=r2"
    lookup = lambda ip: f'{ip} - - [19/Dec/2026:12:00:00 +0000] "GET /services/ingestion HTTP/1.1" 403 87 "-" "curl/8.5.0"'
    supp = f'MTD_TRIGGER ts={ts} source=wazuh reason="rule 100102" action=suppressed why=cooldown'
    limited = lambda ip: f'{ip} - - [19/Dec/2026:12:00:00 +0000] "POST /ingest HTTP/1.1" 429 38 "-" "Go-http-client/1.1"'
    decoy = lambda ip: (f"MTD_DECOY_HIT ts={ts} kind=request method=POST path=/ingest src={ip} endpoint=http://10.0.0.5:31337 "
                        f"member=ssle-ingestion-p2 service_id=ingestion-mtd-2 retired_secs=12.0 device=- suppressed=0")

    scenarios = [
        ("Third divergent reply from the same replica fires 100205", run([div("r3")] * 3), "100205", True),
        ("Divergent replies spread over different replicas do not fire 100205", run([div("r2"), div("r3"), div("r4")]), "100205", False),
        ("Third view change of the same replica within 300s fires 100208", run([vc("r2")] * 3, step=60), "100208", True),
        ("One primary crash (one view change per backup) does not fire 100208", run([vc("r2"), vc("r3"), vc("r4")]), "100208", False),
        ("View changes more than 300s apart do not fire 100208", run([vc("r2")] * 3, step=400), "100208", False),
        ("Fifth unsigned lookup from the same IP fires 100111", run([lookup("10.0.0.9")] * 5), "100111", True),
        ("Unsigned lookups from different IPs do not fire 100111", run([lookup("10.0.0.%d" % i) for i in range(5)]), "100111", False),
        ("Fifth suppressed MTD trigger within 60s fires 100305", run([supp] * 5), "100305", True),
        ("Fifth HTTP 429 from the same IP fires 100106 (Project 1)", run([limited("10.0.0.9")] * 5), "100106", True),
        ("Tenth decoy hit from the same IP within 60s fires 100311", run([decoy("10.0.0.9")] * 10, step=5), "100311", True),
        ("One 410 per sensor (re-resolving after the first) does not fire 100311", run([decoy("10.0.0.%d" % i) for i in range(10)]), "100311", False),
        ("Decoy hits spread over more than 60s do not fire 100311", run([decoy("10.0.0.9")] * 10, step=10), "100311", False),
    ]
    for name, fired, rule, expected in scenarios:
        got = rule in fired
        check(got == expected, name, f"{name}: rule sequence {fired}")


def event_time(line):
    m = re.search(r"\bts=(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)", line)
    if m:
        return datetime.datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc).timestamp()
    m = re.search(r"\[(\d\d/\w{3}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4})\]", line)
    if m:
        return datetime.datetime.strptime(m.group(1), "%d/%b/%Y:%H:%M:%S %z").timestamp()
    return 0


def check_captured_logs(emu_factory, logs, expect):
    print("\n--- Real logs captured during the test run (emulated decoders and rules) ---")
    emu = emu_factory()
    fired_total = {}
    for spec in logs:
        name, _, path = spec.partition("=")
        if not os.path.exists(path):
            fail(f"Captured log {name} not found: {path}")
            continue
        lines = [l.rstrip("\n") for l in open(path, errors="replace") if l.strip()]
        undecoded = []
        fired = {}
        for line in sorted(lines, key=event_time):
            ev, rule = emu.process(line, event_time(line))
            if ev is None:
                undecoded.append(line)
                continue
            if rule:
                fired[rule.id] = fired.get(rule.id, 0) + 1
                fired_total[rule.id] = fired_total.get(rule.id, 0) + 1
        is_event_log = name in ("bft_events", "mtd_events", "mtd_decoy")
        if is_event_log:
            check(not undecoded, f"{name}: all {len(lines)} lines decoded; rules fired: {dict(sorted(fired.items()))}",
                  f"{name}: {len(undecoded)} lines not decoded, e.g. {undecoded[:2]}")
        else:
            info(f"{name}: {len(lines)} lines, rules fired: {dict(sorted(fired.items()))}")
    missing = [r for r in expect if r not in fired_total]
    if expect:
        check(not missing, f"Every expected rule fired on the captured logs: {', '.join(expect)}",
              f"Expected rules did not fire on the captured logs: {missing}")


def render_description(rule, ev):
    """The rule description with its $(field) placeholders filled from the decoded event."""
    fields = dict(ev["fields"])
    fields.setdefault("url", fields.get("url") or "-")
    return re.sub(r"\$\((\w+)\)", lambda m: str(fields.get(m.group(1), "-")), rule.description)


def show_alerts(repo, logs, expect):
    """--alerts-only: the alerts the custom rules raise on captured logs, one row per rule."""
    decoders, rules = load_wazuh(repo)
    emu = Emulator(decoders, rules)
    responses = ar_rule_lists(open(os.path.join(repo, "monitoring", "wazuh", "ossec.conf")).read())
    response_of = {}
    for cmd, lists in responses.items():
        for rid in (lists[0] if lists else []):
            response_of.setdefault(rid, []).append(cmd)

    events = []
    for spec in logs:
        name, _, path = spec.partition("=")
        if not os.path.exists(path):
            print(f"{name}: log not found ({path})")
            continue
        lines = [l.rstrip("\n") for l in open(path, errors="replace") if l.strip()]
        events.extend((event_time(l), l) for l in lines)
        print(f"{name}: {len(lines)} lines read from {path}")
    count, last = {}, {}
    for t, line in sorted(events, key=lambda e: e[0]):
        ev, rule = emu.process(line, t)
        if rule is None or rule.level == 0:
            continue
        count[rule.id] = count.get(rule.id, 0) + 1
        last[rule.id] = (rule, ev)

    print("")
    print(f"{'rule':<7} {'level':>5} {'alerts':>6}  {'active response':<24}  last alert")
    for rid in sorted(count):
        rule, ev = last[rid]
        response = ",".join(response_of.get(rid, [])) or "alert only"
        print(f"{rid:<7} {rule.level:>5} {count[rid]:>6}  {response:<24}  {render_description(rule, ev)}")
    missing = [r for r in expect if r not in count]
    if expect:
        print("")
        print(f"expected rules missing: {', '.join(missing)}" if missing else f"every expected rule fired: {', '.join(expect)}")
    return 1 if missing else 0


def main():
    parser = argparse.ArgumentParser(description="Offline validation of the SSLE monitoring and SIEM configuration")
    parser.add_argument("--repo", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    parser.add_argument("--log", action="append", default=[],
                        help="name=path of a captured log (bft_events, mtd_events, *_access)")
    parser.add_argument("--expect", default="", help="Comma-separated rule IDs that must fire on the captured logs")
    parser.add_argument("--alerts-only", action="store_true",
                        help="Skip the configuration checks; print the alerts the rules raise on the --log files "
                             "(rule, level, count, active response, last alert)")
    args = parser.parse_args()

    if args.alerts_only:
        return show_alerts(args.repo, args.log, [r for r in args.expect.split(",") if r])

    check_prometheus(args.repo)
    try:
        decoders, rules = load_wazuh(args.repo)
    except (OSError, ET.ParseError) as e:
        fail(f"Wazuh decoders or rules do not parse: {e}")
        decoders, rules = None, None
    if decoders is not None:
        check_wazuh_structure(args.repo, decoders, rules)

        def factory():
            d, r = load_wazuh(args.repo)
            return Emulator(d, r)

        check_wazuh_samples(args.repo, factory())
        check_wazuh_frequency(factory)
        if args.log:
            check_captured_logs(factory, args.log, [r for r in args.expect.split(",") if r])

    print("")
    if FAILURES:
        print(f"{RED}[ERROR]{NC} {len(FAILURES)} monitoring check(s) failed.")
        return 1
    ok("All monitoring and SIEM configuration checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
