#!/usr/bin/env python3
"""
SSLE Project 2: a minimal client for the demo (run.sh) and for manual checks.

It sends the same requests a sensor or an attacker would, and prints exactly what the
server answered: one line "HTTP <code> <body>". Nothing is interpreted or hidden.

  lookup   GET a registry path, signed like the sensors' discovery (HMAC over
           "<ts>.GET <path>"), or unsigned with --unsigned.
  ingest   POST one reading to the ingestion gateway, signed like cmd/temperature
           (HMAC over "<ts>.<body>"). The gateway is given with --url, or resolved through a
           signed registry lookup with --registry (as a sensor does). Options alter the
           request the way an attacker would:
             --tamper-temp T   change the temperature after signing (MitM)
             --ts-offset S     sign with a timestamp S seconds off (replay)
             --unsigned        send no signature
             --user-agent UA   e.g. a Shellshock probe
             --pad-bytes N     add an N-byte field (oversized payload)

The HMAC key is read from --key or the HMAC_SECRET_KEY environment variable.

Exit code: 0 when the server answered (any HTTP status), 1 when nothing answered.
"""

import argparse
import hashlib
import hmac
import json
import os
import sys
import time
import urllib.error
import urllib.request


def sign(key, message):
    return hmac.new(key.encode(), message.encode(), hashlib.sha256).hexdigest()


def send(req, timeout):
    """Returns (status, body) for any HTTP answer, or (None, error) when nothing answered."""
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")
    except Exception as e:  # connection refused, timeout, reset
        return None, str(getattr(e, "reason", e))


def show(status, body):
    body = " ".join(body.split())
    if status is None:
        print(f"NO ANSWER ({body})")
        return 1
    print(f"HTTP {status} {body}")
    return 0


def registry_get(registry, path, key, unsigned, timeout):
    headers = {}
    if not unsigned:
        ts = str(int(time.time()))
        headers = {"X-Signature-Timestamp": ts, "X-Signature": sign(key, f"{ts}.GET {path}")}
    return send(urllib.request.Request(registry.rstrip("/") + path, headers=headers), timeout)


def cmd_lookup(args):
    return show(*registry_get(args.registry, args.path, args.key, args.unsigned, args.timeout))


def cmd_ingest(args):
    url = args.url
    if not url:
        status, body = registry_get(args.registry, "/services/ingestion", args.key, False, args.timeout)
        try:
            url = json.loads(body)[0]["url"]
        except (ValueError, LookupError, TypeError):
            print(f"gateway lookup failed: HTTP {status} {body}")
            return 1
        print(f"resolved gateway {url} (signed registry lookup)")

    reading = {"device_id": args.device, "temperature": args.temp}
    if args.pad_bytes:
        reading["padding"] = "A" * args.pad_bytes
    signed_body = json.dumps(reading, separators=(",", ":"))
    sent_body = signed_body
    if args.tamper_temp is not None:
        reading["temperature"] = args.tamper_temp
        sent_body = json.dumps(reading, separators=(",", ":"))

    headers = {"Content-Type": "application/json"}
    if args.user_agent:
        headers["User-Agent"] = args.user_agent
    if not args.unsigned:
        ts = str(int(time.time()) + args.ts_offset)
        headers["X-Signature-Timestamp"] = ts
        headers["X-Signature"] = sign(args.key, f"{ts}.{signed_body}")
    req = urllib.request.Request(url.rstrip("/") + "/ingest", data=sent_body.encode(), headers=headers, method="POST")
    return show(*send(req, args.timeout))


def main():
    parser = argparse.ArgumentParser(description="SSLE demo client: signed registry lookups and ingest requests")
    parser.add_argument("--key", default=os.environ.get("HMAC_SECRET_KEY", ""), help="HMAC key (default: $HMAC_SECRET_KEY)")
    parser.add_argument("--timeout", type=float, default=10.0)
    sub = parser.add_subparsers(dest="command", required=True)

    lk = sub.add_parser("lookup", help="GET a registry path (signed unless --unsigned)")
    lk.add_argument("registry")
    lk.add_argument("path")
    lk.add_argument("--unsigned", action="store_true")
    lk.set_defaults(func=cmd_lookup)

    ing = sub.add_parser("ingest", help="POST one reading to the ingestion gateway")
    target = ing.add_mutually_exclusive_group(required=True)
    target.add_argument("--url", help="gateway base URL")
    target.add_argument("--registry", help="resolve the gateway through a signed lookup on this registry")
    ing.add_argument("--device", default="demo-sensor")
    ing.add_argument("--temp", type=float, default=21.5)
    ing.add_argument("--tamper-temp", type=float, default=None)
    ing.add_argument("--ts-offset", type=int, default=0)
    ing.add_argument("--unsigned", action="store_true")
    ing.add_argument("--user-agent", default="")
    ing.add_argument("--pad-bytes", type=int, default=0)
    ing.set_defaults(func=cmd_ingest)

    args = parser.parse_args()
    if not args.key and not getattr(args, "unsigned", False):
        print("no HMAC key: pass --key or set HMAC_SECRET_KEY", file=sys.stderr)
        return 2
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
