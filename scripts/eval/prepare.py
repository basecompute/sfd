"""Turns one capture's Zeek and Suricata output into the two replay inputs.

usage: prepare.py <capture output dir>

zeek.jsonl: every Zeek log the zeek preset maps, tagged with `_path`, merged in the order a
live Zeek writes them (a connection is written when it ends: ts + duration).
alerts.jsonl: the `alert` records of Suricata's eve.json. Suricata's flow and DNS records are
left out so that no flow or query is counted twice.
info.json: record counts, the capture's time span and the addresses that originate the most
connections (link-local, multicast, loopback and unspecified addresses are not counted).
"""
import collections
import glob
import ipaddress
import heapq
import json
import os
import sys

LOGS = ("conn", "dns", "http", "ssl", "x509", "files", "notice", "weird", "ssh", "smtp")


def zeek_records(path, name):
    last = 0.0
    with open(path, errors="replace") as lines:
        for line in lines:
            try:
                record = json.loads(line)
                ts = float(record["ts"])
            except (ValueError, KeyError, TypeError):
                continue
            written = ts + float(record.get("duration") or 0.0) if name == "conn" else ts
            last = max(last, written)
            record["_path"] = name
            yield last, name, record


def is_host_address(text):
    try:
        a = ipaddress.ip_address(text)
    except (ValueError, TypeError):
        return False
    return not (a.is_link_local or a.is_multicast or a.is_loopback or a.is_unspecified)


def main(out):
    counts = collections.Counter()
    originators = collections.Counter()
    first = last = None
    streams = []
    for name in LOGS:
        path = os.path.join(out, "zeek", name + ".log")
        if os.path.exists(path):
            streams.append(zeek_records(path, name))
    with open(os.path.join(out, "zeek.jsonl"), "w") as merged:
        for _, name, record in heapq.merge(*streams, key=lambda item: item[0]):
            counts["zeek." + name] += 1
            if name == "conn":
                ts = record["ts"]
                end = ts + float(record.get("duration") or 0.0)
                first = ts if first is None else min(first, ts)
                last = end if last is None else max(last, end)
                if is_host_address(record.get("id.orig_h")):
                    originators[record["id.orig_h"]] += 1
            merged.write(json.dumps(record, separators=(",", ":")) + "\n")
    with open(os.path.join(out, "alerts.jsonl"), "w") as alerts:
        for path in sorted(glob.glob(os.path.join(out, "suricata", "eve*.json"))):
            with open(path, errors="replace") as lines:
                for line in lines:
                    if '"event_type":"alert"' not in line:
                        continue
                    try:
                        record = json.loads(line)
                    except ValueError:
                        continue
                    if record.get("event_type") != "alert":
                        continue
                    counts["suricata.alert"] += 1
                    counts["suricata.alert.severity%s" % record.get("alert", {}).get("severity")] += 1
                    alerts.write(line if line.endswith("\n") else line + "\n")
    info = {
        "counts": dict(sorted(counts.items())),
        "first_ts": first,
        "last_ts": last,
        "hours": None if first is None else (last - first) / 3600.0,
        "top_originators": originators.most_common(5),
    }
    with open(os.path.join(out, "info.json"), "w") as f:
        json.dump(info, f, indent=1)
    print(json.dumps(info))


if __name__ == "__main__":
    main(sys.argv[1])
