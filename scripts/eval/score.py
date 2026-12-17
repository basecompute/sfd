"""Scores replay reports against the capture list and labels. Definitions: docs/evaluation.md.

usage: score.py <captures.tsv> <out root> <dev|test> [--labels <dir>] [--reports <dir>] [--json <file>]

--labels: a directory with <capture>/**/conn.log.labeled (IoT-23) for per-category recall.
--reports: where the replay reports are, when not under <out root>.
"""
import argparse
import collections
import glob
import json
import math
import os
import statistics

RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
LAYER = {
    "security.unusual_outbound_volume": "behavioural",
    "network.new_destination": "behavioural",
    "network.new_destinations": "behavioural",
    "security.suspected_beaconing": "behavioural",
    "security.port_scan": "behavioural",
    "security.outbound_flood": "behavioural",
    "security.suspected_c2_attempts": "behavioural",
    "security.suspected_dns_tunnelling": "dns rule",
    "security.dynamic_dns_lookup": "dns rule",
    "security.ids_alert": "ids rule",
    "security.suspected_data_exfiltration": "correlation",
    "security.ids_corroborated_anomaly": "correlation",
}
LAYERS = ("behavioural", "dns rule", "ids rule", "correlation")
HOST_LEVEL = {
    "scan": {"security.port_scan"},
    "ddos": {"security.outbound_flood", "security.unusual_outbound_volume"},
}


def wilson(k, n, z=1.959964):
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    centre = p + z * z / (2 * n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return ((centre - half) / (1 + z * z / n), (centre + half) / (1 + z * z / n))


def rate(k, n):
    lo, hi = wilson(k, n)
    share = 100.0 * k / n if n else 0.0
    return "%d/%d (%.1f %%, 95 %% CI %.1f-%.1f %%)" % (k, n, share, 100 * lo, 100 * hi)


def entities(finding, kind):
    return [e.partition(":")[2] for e in finding["entities"] if e.startswith(kind + ":")]


def category(detailed):
    d = detailed.lower()
    if "filedownload" in d:
        return "file download"
    if "c&c" in d:
        return "c&c"
    if "portscan" in d:
        return "scan"
    if "ddos" in d:
        return "ddos"
    if "attack" in d:
        return "attack"
    return "other (" + detailed + ")"


def read_labels(path):
    cats = {}
    with open(path, errors="replace") as lines:
        for line in lines:
            if line.startswith("#") or not line.strip():
                continue
            row = line.rstrip("\n").replace("   ", "\t").split("\t")
            if not row[-2].lower().startswith("mal"):
                continue
            c = cats.setdefault(category(row[-1]), {"flows": 0, "peers": set(), "hosts": set(), "t0": None, "t1": None})
            ts = float(row[0])
            c["flows"] += 1
            c["hosts"].add(row[2])
            c["peers"].add(row[4])
            c["t0"] = ts if c["t0"] is None else min(c["t0"], ts)
            c["t1"] = ts if c["t1"] is None else max(c["t1"], ts)
    return cats


def alert_peers(out_dir):
    peers = collections.defaultdict(set)
    path = os.path.join(out_dir, "alerts.jsonl")
    if os.path.exists(path):
        with open(path, errors="replace") as lines:
            for line in lines:
                try:
                    a = json.loads(line)
                    peers[(str(a["alert"]["signature_id"]), a["src_ip"])].add(a["dest_ip"])
                except (ValueError, KeyError):
                    continue
    return peers


def epoch(text):
    import datetime
    return datetime.datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()


def finding_peers(finding, peers):
    found = set(entities(finding, "destination"))
    if finding["finding_type"] == "security.ids_alert":
        parts = finding["dedupe_key"].split(":")
        for host in entities(finding, "host"):
            for i, part in enumerate(parts):
                found |= peers.get((part, host), set())
    return found


def score_capture(row, out_root, labels_root, mode, reports_root):
    d = os.path.join(out_root, row["capture"])
    report_path = os.path.join(reports_root or out_root, row["capture"], mode + ".report.json")
    if not os.path.exists(report_path):
        return None
    info = json.load(open(os.path.join(d, "info.json")))
    findings = json.load(open(report_path))["findings"]
    stated = [h for h in row.get("infected_hosts", "").split(",") if h and h != "-"]
    infected = stated or [h for h, _ in info["top_originators"][:1]]
    res = {
        "capture": row["capture"], "family": row["family"], "source": row["source"],
        "hours": info["hours"] or 0.0, "infected_host": infected, "findings": len(findings),
        "by_severity": dict(collections.Counter(f["severity"] for f in findings)),
        "by_type": dict(collections.Counter(f["finding_type"] for f in findings)),
    }
    if row["class"] == "benign":
        res["medium_plus"] = sum(RANK[f["severity"]] >= 2 for f in findings)
        res["medium_plus_types"] = dict(collections.Counter(
            f["finding_type"] for f in findings if RANK[f["severity"]] >= 2))
        return res
    own = [f for f in findings if set(infected) & set(entities(f, "host"))]
    res["attributed"] = len(own)
    res["host_from_readme"] = bool(stated)
    res["best"] = max((RANK[f["severity"]] for f in own), default=0)
    res["layers_medium"] = sorted({LAYER.get(f["finding_type"], "other") for f in own if RANK[f["severity"]] >= 2})
    res["types_medium"] = sorted({f["finding_type"] for f in own if RANK[f["severity"]] >= 2})
    labelled = glob.glob(os.path.join(labels_root, row["capture"], "**", "conn.log.labeled"), recursive=True) if labels_root else []
    if labelled:
        peers = alert_peers(d)
        cats = read_labels(labelled[0])
        res["categories"] = {}
        for name, c in cats.items():
            hit = set()
            for f in findings:
                if RANK[f["severity"]] < 2:
                    continue
                if finding_peers(f, peers) & c["peers"] and set(entities(f, "host")) & c["hosts"]:
                    hit.add(f["finding_type"])
                elif (f["finding_type"] in HOST_LEVEL.get(name, ()) and set(entities(f, "host")) & c["hosts"]
                      and epoch(f["first_observed_at"]) <= c["t1"] + 600 and epoch(f["last_observed_at"]) >= c["t0"] - 600):
                    hit.add(f["finding_type"])
            res["categories"][name] = {"flows": c["flows"], "peers": len(c["peers"]), "detected_by": sorted(hit)}
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("captures"); ap.add_argument("out_root"); ap.add_argument("split")
    ap.add_argument("--labels"); ap.add_argument("--reports"); ap.add_argument("--json")
    args = ap.parse_args()
    with open(args.captures) as f:
        header = f.readline().rstrip("\n").split("\t")
        rows = [dict(zip(header, line.rstrip("\n").split("\t"))) for line in f if line.strip()]
    other_families = {r["family"] for r in rows if r["split"] != args.split and r["source"] == "ctu-malware"}
    rows = [r for r in rows if r["split"] == args.split]
    result = {}
    for mode in ("full", "no-ids"):
        scored = [(r, score_capture(r, args.out_root, args.labels, mode, args.reports)) for r in rows]
        missing = [r["capture"] for r, s in scored if s is None]
        mal = [s for r, s in scored if s and r["class"] == "malicious"]
        ben = [s for r, s in scored if s and r["class"] == "benign"]
        result[mode] = {"malicious": mal, "benign": ben, "missing": missing}
        print("\n===== %s set, %s =====" % (args.split, "all layers" if mode == "full" else "without IDS alerts and Zeek notices"))
        if missing:
            print("not scored (no report):", ", ".join(missing))
        print("malicious captures detected at medium or higher:", rate(sum(s["best"] >= 2 for s in mal), len(mal)))
        print("malicious captures detected at high or higher:  ", rate(sum(s["best"] >= 3 for s in mal), len(mal)))
        for source in sorted({s["source"] for s in mal}):
            sub = [s for s in mal if s["source"] == source]
            print("  %-12s medium+ %s; high+ %s" % (source, rate(sum(s["best"] >= 2 for s in sub), len(sub)),
                                                  rate(sum(s["best"] >= 3 for s in sub), len(sub))))
        unseen = [s for s in mal if s["source"] == "ctu-malware" and s["family"] not in other_families]
        print("  families only in this split: medium+ %s; high+ %s" % (
            rate(sum(s["best"] >= 2 for s in unseen), len(unseen)), rate(sum(s["best"] >= 3 for s in unseen), len(unseen))))
        print("benign captures with a finding at medium or higher:", rate(sum(s["medium_plus"] > 0 for s in ben), len(ben)))
        hours = sum(s["hours"] for s in ben)
        for sev in ("low", "medium", "high", "critical"):
            n = sum(s["by_severity"].get(sev, 0) for s in ben)
            print("  benign findings at %-8s %4d in %.1f capture-hours = %.3f per hour" % (sev, n, hours, n / hours if hours else 0))
        print("layers with a medium+ finding on the infected host (a capture can appear in several):")
        detected = [s for s in mal if s["best"] >= 2]
        for layer in LAYERS:
            n = sum(layer in s["layers_medium"] for s in detected)
            only = sum(s["layers_medium"] == [layer] for s in detected)
            print("  %-12s %3d captures (the only layer in %d)" % (layer, n, only))
        types = collections.Counter(t for s in detected for t in s["types_medium"])
        for t, n in types.most_common():
            print("    %-40s %3d captures" % (t, n))
        for name, group in (("malicious", mal), ("benign", ben)):
            counts = [s["findings"] for s in group]
            if counts:
                print("findings per %s capture: median %s, mean %.1f, max %d; capture hours: median %.1f, total %.0f" % (
                    name, statistics.median(counts), statistics.mean(counts), max(counts),
                    statistics.median(s["hours"] for s in group), sum(s["hours"] for s in group)))
        if mal:
            other = [s["findings"] - s["attributed"] for s in mal]
            print("findings in malicious captures not on the infected host: median %s, mean %.1f, max %d" % (
                statistics.median(other), statistics.mean(other), max(other)))
            print("infected host taken from the README in %d of %d malicious captures" % (
                sum(s["host_from_readme"] for s in mal), len(mal)))
        cats = collections.defaultdict(lambda: [0, 0])
        for s in mal:
            for name, c in s.get("categories", {}).items():
                cats[name][1] += 1
                cats[name][0] += bool(c["detected_by"])
        if cats:
            print("per labelled category (capture and category pairs, IoT-23 flow labels):")
            for name, (k, n) in sorted(cats.items()):
                print("  %-28s %d/%d" % (name, k, n))
        print("missed malicious captures:", ", ".join("%s (%s, %.1f h)" % (s["capture"].split("Capture-")[-1], s["family"], s["hours"]) for s in mal if s["best"] < 2) or "none")
        print("benign captures with medium+:", "; ".join("%s %s" % (s["capture"], s["medium_plus_types"]) for s in ben if s["medium_plus"]) or "none")
    if args.json:
        with open(args.json, "w") as f:
            json.dump(result, f, indent=1)


if __name__ == "__main__":
    main()
