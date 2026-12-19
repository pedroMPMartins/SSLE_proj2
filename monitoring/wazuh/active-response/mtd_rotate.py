#!/usr/bin/env python3
"""
SSLE Project 2: Wazuh active response that triggers a Moving Target Defense rotation.

Installed on the Wazuh manager as /var/ossec/active-response/bin/mtd_rotate.py and bound to
rules 100100, 100101, 100102, 100104, 100106 and 100108 (see monitoring/wazuh/ossec.conf).

Wazuh 4.x passes the alert as one JSON line on standard input:
    {"version": 1, "command": "add", "parameters": {"alert": {...}}, ...}
The script forwards the rule ID, the agent name and the source IP to the MTD controller:
    POST <url>/trigger/wazuh   Authorization: Bearer <token>
with <url> and <token> read from /var/ossec/etc/mtd_controller.json (written by deploy.sh).
The controller decides whether to rotate (only for alerts from the active pool member, and
not within its cooldown). Every call is logged to /var/ossec/logs/active-responses.log.
"""
import datetime
import json
import os
import sys
import urllib.error
import urllib.request

CONFIG_PATH = os.environ.get("MTD_AR_CONFIG", "/var/ossec/etc/mtd_controller.json")
LOG_PATH = os.environ.get("MTD_AR_LOG", "/var/ossec/logs/active-responses.log")


def log(message):
    line = "{} mtd_rotate: {}\n".format(datetime.datetime.now().strftime("%Y/%m/%d %H:%M:%S"), message)
    try:
        with open(LOG_PATH, "a") as f:
            f.write(line)
    except OSError:
        sys.stderr.write(line)


def extract(alert_msg):
    """Returns (command, rule_id, agent_name, srcip) from a Wazuh active-response message."""
    command = alert_msg.get("command", "add")
    alert = alert_msg.get("parameters", {}).get("alert", {})
    rule_id = str(alert.get("rule", {}).get("id", ""))
    agent_name = alert.get("agent", {}).get("name", "")
    srcip = alert.get("data", {}).get("srcip", "")
    return command, rule_id, agent_name, srcip


def trigger(cfg, rule_id, agent_name, srcip):
    body = json.dumps({"rule_id": rule_id, "agent_name": agent_name, "srcip": srcip}).encode()
    req = urllib.request.Request(
        cfg["url"].rstrip("/") + "/trigger/wazuh",
        data=body,
        headers={"Content-Type": "application/json", "Authorization": "Bearer " + cfg["token"]},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return resp.status, resp.read().decode(errors="replace")


def main():
    raw = sys.stdin.readline()
    try:
        msg = json.loads(raw)
    except ValueError:
        log("invalid input: {!r}".format(raw[:200]))
        return 1
    command, rule_id, agent_name, srcip = extract(msg)
    if command != "add":
        return 0
    try:
        with open(CONFIG_PATH) as f:
            cfg = json.load(f)
    except (OSError, ValueError) as exc:
        log("cannot read {}: {}".format(CONFIG_PATH, exc))
        return 1
    try:
        status, text = trigger(cfg, rule_id, agent_name, srcip)
        log("rule={} agent={} srcip={} -> HTTP {} {}".format(rule_id, agent_name, srcip, status, text.strip()))
    except urllib.error.HTTPError as exc:
        log("rule={} agent={} srcip={} -> HTTP {}".format(rule_id, agent_name, srcip, exc.code))
        return 1
    except (urllib.error.URLError, OSError) as exc:
        log("rule={} agent={} srcip={} -> controller unreachable: {}".format(rule_id, agent_name, srcip, exc))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
