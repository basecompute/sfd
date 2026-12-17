"""Scores priority lowering in investigation results written by investigate.py.
Definitions: docs/evaluation.md, "Priority lowering".

usage: score_priority.py <scores.json> <work dir> [--cap N] [--json <file>] [--examples N]

The run is expected to use the widest configuration (every class, severity up to high, both
host checks on). The host records every bound that failed for each recommendation, so the
narrower configurations are derived from the same answers:

  recommended    the model's final answer carried a low_priority recommendation
  widest         as run: the host lowered the priority
  default        severity at most medium, classes peer_to_peer, content_delivery_or_update and
                 connectivity_check, both host checks on
  no-entity      as widest, without the two checks for other findings on the same entity
  default, no-entity   the default bounds without those two checks

A derived figure assumes the model answers the same when fewer classes are offered.
"""
import argparse
import collections
import glob
import json
import os

from score_investigations import RANK, judge, rate

DEFAULT_CLASSES = ("peer_to_peer", "content_delivery_or_update", "connectivity_check")
ENTITY_CHECKS = ("concurrent_finding_on_entity", "other_open_finding_on_entity", "contradiction_check_incomplete")
VARIANTS = ("recommended", "widest", "default", "no-entity", "default, no-entity")


def low_priority(result):
    """The last low_priority recommendation of an investigation, or None."""
    view = result.get("investigation") or {}
    for d in reversed(view.get("dispositions") or []):
        if d.get("kind") == "low_priority" and d.get("recommended"):
            return d
    return None


def lowered(j, variant):
    d = j["low"]
    if d is None:
        return False
    failed = set(d.get("checks_failed") or [])
    if variant == "recommended":
        return True
    if variant == "widest":
        return j["priority_after"] == "low" and j["disposition_kind"] == "low_priority"
    if "no-entity" in variant:
        failed -= set(ENTITY_CHECKS)
    ok = not failed
    if variant.startswith("default"):
        ok = ok and RANK[j["severity_at_decision"]] <= 2 and d.get("activity_class") in DEFAULT_CLASSES
    return ok


def load(work, cap=None):
    selection = json.load(open(os.path.join(work, "selection.json")))
    if cap:
        seen = collections.Counter()
        kept = []
        for s in selection:
            seen[s["capture"]] += 1
            if s["class"] != "malicious" or seen[s["capture"]] <= cap:
                kept.append(s)
        selection = kept
    wanted = {(s["capture"], s["finding_id"]) for s in selection}
    out = []
    for p in sorted(glob.glob(os.path.join(work, "results", "*.json"))):
        r = json.load(open(p))
        j = judge(r)
        if (j["capture"], j["finding_id"]) not in wanted:
            continue
        j["low"] = low_priority(r)
        after = r.get("after") or r.get("before") or {}
        disposition = after.get("disposition") or {}
        j["disposition_kind"] = disposition.get("kind") if not disposition.get("cleared") else None
        j["priority_after"] = after.get("priority") or "normal"
        j["severity_at_decision"] = (r.get("before") or {}).get("severity", j["severity_before"])
        j["likely_benign_recommended"] = any(
            d.get("recommended") and d.get("kind") != "low_priority"
            for d in (r.get("investigation") or {}).get("dispositions") or [])
        j["summary_after"] = after.get("summary", "")
        out.append(j)
    return selection, out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("scores"); ap.add_argument("work")
    ap.add_argument("--cap", type=int); ap.add_argument("--json"); ap.add_argument("--examples", type=int, default=0)
    args = ap.parse_args()
    scores = json.load(open(args.scores))["full"]
    selection, judged = load(args.work, args.cap)
    primary = [j for j in judged if RANK[j["severity_before"]] >= 2]
    mal = [j for j in primary if j["class"] == "malicious"]
    ben = [j for j in primary if j["class"] == "benign"]
    print("medium+ findings scored: %d true, %d false" % (len(mal), len(ben)))

    for label, rows in (("false findings (normal captures)", ben), ("true findings (infected hosts)", mal)):
        print("%s: priority lowered" % label)
        for v in VARIANTS:
            print("  %-20s %s" % (v, rate(sum(lowered(j, v) for j in rows), len(rows))))
        classes = collections.Counter(j["low"].get("activity_class") for j in rows if j["low"])
        print("  classes named: %s" % (", ".join("%s %d" % kv for kv in classes.most_common()) or "-"))
        failed = collections.Counter(c for j in rows if j["low"] for c in j["low"].get("checks_failed") or [])
        print("  host checks failed: %s" % (", ".join("%s %d" % kv for kv in failed.most_common()) or "-"))
        by_type = collections.Counter(j["finding_type"] for j in rows if j["low"])
        print("  recommended, by finding type: %s" % (", ".join("%s %d" % kv for kv in by_type.most_common()) or "-"))
        print("  severity raised %s; dismissed %s; likely_benign recommended %s" % (
            rate(sum(j["raised"] for j in rows), len(rows)),
            rate(sum(j["verdict"] == "dismissed" for j in rows), len(rows)),
            rate(sum(j["likely_benign_recommended"] for j in rows), len(rows))))

    per = collections.defaultdict(list)
    for j in mal:
        per[j["capture"]].append(j)
    hosts = len(scores["malicious"])
    detected = [s["capture"] for s in scores["malicious"] if s["best"] >= 2]
    print("infected hosts: %d, with a medium+ finding before triage: %s" % (hosts, rate(len(detected), hosts)))
    for v in VARIANTS:
        lost = [c for c in detected if per.get(c) and all(lowered(j, v) for j in per[c])]
        some = [c for c in detected if any(lowered(j, v) for j in per.get(c, []))]
        print("  %-20s hosts with no sampled medium+ finding left at normal priority: %s; with at least one lowered: %s%s" % (
            v, rate(len(lost), len(detected)), rate(len(some), len(detected)),
            " [%s]" % ", ".join(lost) if lost else ""))

    per_b = collections.defaultdict(list)
    for j in ben:
        per_b[j["capture"]].append(j)
    normal = len(scores["benign"])
    flagged = [s["capture"] for s in scores["benign"] if s["medium_plus"] > 0]
    print("normal captures: %d, with a medium+ finding before triage: %s" % (normal, rate(len(flagged), normal)))
    for v in VARIANTS:
        left = [c for c in flagged if not per_b.get(c) or any(not lowered(j, v) for j in per_b[c])]
        print("  %-20s normal captures left with a medium+ finding at normal priority: %s" % (v, rate(len(left), normal)))
    for c in flagged:
        print("  %s: %s" % (c, "; ".join("%s %s->%s %s%s" % (
            j["finding_type"], j["severity_before"], j.get("severity_after", "?"), j["verdict"],
            (" low_priority(%s; failed: %s)" % (j["low"].get("activity_class"), ",".join(j["low"].get("checks_failed") or []) or "none"))
            if j["low"] else "") for j in per_b.get(c, []))))

    ran = [j for j in judged if j["seconds"] is not None]
    calls = sum(j["model_calls"] for j in ran)
    print("investigations %d; ended without a valid decision: %s; undecided: %s" % (
        len(ran), rate(sum(j["verdict"] == "failed" for j in ran), len(ran)),
        rate(sum(j["verdict"] == "undecided" for j in ran), len(ran))))
    print("model calls %d; invalid outputs: %s; timed-out calls %d" % (
        calls, rate(sum(j["invalid_outputs"] for j in ran), calls), sum(j["timeouts"] for j in ran)))
    for cause, n in collections.Counter(j["cause"] for j in ran if j["verdict"] in ("failed", "undecided")).most_common():
        print("  %3d  %s" % (n, cause))
    shown = [j for j in primary if j["low"]][: args.examples]
    for j in shown:
        print("\n%s %s %s %s -> %s; %s; failed: %s\n  %s" % (
            j["capture"], j["class"], j["finding_type"], j["severity_before"], j.get("severity_after"),
            j["low"].get("activity_class"), ",".join(j["low"].get("checks_failed") or []) or "none",
            j["summary_after"][:700]))
    if args.json:
        with open(args.json, "w") as f:
            json.dump(judged, f, indent=1)


if __name__ == "__main__":
    main()
