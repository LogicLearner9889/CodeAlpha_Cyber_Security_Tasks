#!/usr/bin/env python3
"""Watch Suricata's eve.json, log alerts, build a dashboard, optionally block."""
import argparse
import html
import ipaddress
import json
import os
import socket
import subprocess
import sys
import time
from collections import Counter, deque

signatures, sources = Counter(), Counter()
recent = deque(maxlen=25)
blocked = set()


def clean(value):
    """Strip control characters from untrusted log values."""
    return "".join(c for c in str(value) if c.isprintable())[:200]


def block(ip, allowed):
    """Add an inbound Windows Firewall block rule (needs Administrator)."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return
    if (address in allowed or address in blocked or address.is_loopback
            or address.is_multicast or address.is_unspecified):
        return
    try:
        subprocess.run(
            ["netsh", "advfirewall", "firewall", "add", "rule",
             f"name=IDS_BLOCK_{address}", "dir=in", "action=block",
             f"remoteip={address}"],
            check=True, capture_output=True, timeout=10)
        blocked.add(address)
        print(f"    BLOCKED {address}")
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"    Block failed (run as Administrator): {exc}", file=sys.stderr)


def process(line, args, allowed):
    try:
        event = json.loads(line)
        if event.get("event_type") != "alert":
            return False
        name = clean(event["alert"]["signature"])
        severity = int(event["alert"]["severity"])
        sid = int(event["alert"]["signature_id"])
        src = clean(event.get("src_ip", "?"))
        dst = clean(event.get("dest_ip", "?"))
        stamp = clean(event.get("timestamp", ""))[:19]
    except (ValueError, KeyError, TypeError, AttributeError):
        print("Skipped a malformed log line", file=sys.stderr)
        return False

    signatures[name] += 1
    sources[src] += 1
    recent.appendleft((stamp, severity, name, src, dst))
    message = f"{stamp} severity={severity} {name} {src} -> {dst}"
    print(message)
    try:
        with open("incidents.log", "a", encoding="utf-8") as log:
            log.write(message + "\n")
    except OSError as exc:
        print(f"Cannot write incident log: {exc}", file=sys.stderr)

    # Only our own high-priority rules can trigger a block.
    if args.block and severity == 1 and 1000000 <= sid < 2000000:
        block(src, allowed)
    return True


def bars(title, counter):
    top = counter.most_common(8)
    peak = top[0][1] if top else 1
    rows = "".join(
        f"<p>{html.escape(k)} ({v})<br><span style='display:block;height:12px;"
        f"background:#c0392b;width:{v * 100 // peak}%'></span></p>"
        for k, v in top)
    return f"<h2>{title}</h2>{rows or '<p>No alerts yet.</p>'}"


def dashboard():
    table = "".join(
        "<tr>" + "".join(f"<td>{html.escape(str(c))}</td>" for c in row) + "</tr>"
        for row in recent)
    page = (
        "<!doctype html><meta charset='utf-8'><meta http-equiv='refresh' content='5'>"
        "<title>IDS Dashboard</title><style>body{font-family:system-ui;margin:2rem}"
        "td,th{border:1px solid #ccc;padding:4px 8px}table{border-collapse:collapse}"
        f"</style><h1>IDS Dashboard</h1><p>Total alerts: {sum(signatures.values())}</p>"
        + bars("Alerts by type", signatures) + bars("Top sources", sources)
        + "<h2>Recent alerts</h2><table><tr><th>Time</th><th>Severity</th>"
        f"<th>Alert</th><th>Source</th><th>Destination</th></tr>{table}</table>")
    try:
        with open("dashboard.html", "w", encoding="utf-8") as out:
            out.write(page)
    except OSError as exc:
        print(f"Cannot write dashboard: {exc}", file=sys.stderr)


def monitor(args, allowed):
    position, partial = 0, b""
    dashboard()
    while True:
        changed = False
        try:
            if os.path.getsize(args.log) < position:  # log was rotated
                position, partial = 0, b""
            with open(args.log, "rb") as handle:
                handle.seek(position)
                for line in handle:
                    partial += line
                    if partial.endswith(b"\n"):
                        text = partial.decode("utf-8", "replace")
                        changed = process(text, args, allowed) or changed
                        partial = b""
                position = handle.tell()
        except FileNotFoundError:
            print(f"Waiting for {args.log} ...")
        except OSError as exc:
            print(f"Cannot read log: {exc}", file=sys.stderr)
        if changed:
            dashboard()
        if args.once:
            return
        time.sleep(2)


def main():
    parser = argparse.ArgumentParser(description="Suricata alert monitor")
    parser.add_argument("log", help="path to eve.json")
    parser.add_argument("--block", action="store_true",
                        help="block sources of severity 1 lab alerts")
    parser.add_argument("--allow", action="append", default=[],
                        help="IP never to block (router, DNS); repeatable")
    parser.add_argument("--once", action="store_true", help="read once and exit")
    args = parser.parse_args()

    try:
        allowed = {ipaddress.ip_address(a) for a in args.allow}
    except ValueError as exc:
        parser.error(str(exc))
    if args.block and not allowed:
        parser.error("--block needs --allow with at least your router IP")
    try:  # never block this computer's own addresses
        for info in socket.getaddrinfo(socket.gethostname(), None):
            allowed.add(ipaddress.ip_address(info[4][0].split("%")[0]))
    except (OSError, ValueError) as exc:
        if args.block:
            parser.error(f"cannot determine local addresses: {exc}")

    try:
        monitor(args, allowed)
    except KeyboardInterrupt:
        print("\nMonitor stopped.")


if __name__ == "__main__":
    main()
