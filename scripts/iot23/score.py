"""Scores replay reports against the IoT-23 labels.

usage: score.py <dir with *.conn.log.labeled> <work dir with <capture>.report.json>

Per capture: the findings by type, and for every malicious label which finding types name one
of its destinations (a finding with a destination entity) or its originating host (a
host-level finding: scan, flood, volume). A host-level finding is listed for every label of
that host, so read it as "the host was reported", not as "this label was recognised".
"""
import collections
import glob
import json
import os
import sys


def labels(path):
    cats = collections.defaultdict(lambda: {"flows": 0, "dests": set(), "hosts": set()})
    with open(path, errors="replace") as lines:
        for line in lines:
            if line.startswith("#") or not line.strip():
                continue
            row = line.rstrip("\n").replace("   ", "\t").split("\t")
            if not row[-2].lower().startswith("mal"):
                continue
            cat = cats[row[-1]]
            cat["flows"] += 1
            cat["dests"].add(row[4])
            cat["hosts"].add(row[2])
    return cats


def main(data_dir, work_dir):
    for path in sorted(glob.glob(os.path.join(data_dir, "*.conn.log.labeled"))):
        base = os.path.basename(path)
        name = base.split("Capture-")[1].split(".")[0]
        report = os.path.join(work_dir, name + ".report.json")
        if not os.path.exists(report):
            print(f"\n{name}: no report")
            continue
        findings = json.load(open(report))["findings"]
        cats = labels(path)
        malicious_dests = set().union(*(c["dests"] for c in cats.values())) if cats else set()
        by_type = collections.Counter(f["finding_type"] for f in findings)
        by_dest = collections.defaultdict(set)
        by_host = collections.defaultdict(set)
        elsewhere = 0
        for f in findings:
            ids = collections.defaultdict(list)
            for e in f["entities"]:
                kind, _, value = e.partition(":")
                ids[kind].append(value)
            if ids["destination"]:
                for d in ids["destination"]:
                    by_dest[d].add(f["finding_type"])
                if not malicious_dests.intersection(ids["destination"]):
                    elsewhere += 1
            else:
                for h in ids["host"]:
                    by_host[h].add(f["finding_type"])
        kind = "benign" if "Honeypot" in base else "malicious"
        print(f"\n{name} [{kind}] findings={len(findings)} "
              f"(with a destination that no malicious label names: {elsewhere})")
        for t, n in sorted(by_type.items()):
            print(f"   {n:5d} {t}")
        for cat, c in sorted(cats.items(), key=lambda kv: -kv[1]["flows"]):
            dest = sorted(set().union(*(by_dest.get(d, set()) for d in c["dests"])))
            host = sorted(set().union(*(by_host.get(h, set()) for h in c["hosts"])))
            print(f"   label {cat:28s} flows={c['flows']:7d} dests={len(c['dests']):6d} "
                  f"destination findings={dest} host findings={host}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
