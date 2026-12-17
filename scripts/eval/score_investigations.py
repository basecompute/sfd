"""Scores investigation results written by investigate.py. Definitions: docs/evaluation.md.

usage: score_investigations.py <scores.json> <work dir> [--cap N] [--json <file>] [--examples N]

--cap N: score only the first N selected findings of each malware capture.

<scores.json>  written by score.py --json for the split (all captures, with the infected hosts).
<work dir>     the work directory of investigate.py (selection.json, results/).

Verdict of one investigation, from the host's own records:
  kept        the last valid model decision is emit_finding
  kept+benign the same, with a likely-benign recommendation attached to it
  dismissed   the last valid model decision is dismiss
  undecided   the last valid decision is abstain, or a request that was never followed by a decision
  failed      no valid model decision (time-out, invalid output, refused, harness error)
  not_investigated  the enqueue policy did not select the finding when it was created
Two readings of "survives triage" are printed: strict (only kept, undecided, failed and
not_investigated survive: any benign recommendation counts against the finding) and by decision
(everything but dismissed survives, unless the host applied a benign mark).
"""
import argparse
import collections
import glob
import json
import math
import os
import statistics

RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
VERDICTS = ("kept", "kept+benign", "dismissed", "undecided", "failed", "not_investigated")


def wilson(k, n, z=1.959964):
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    centre = p + z * z / (2 * n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return ((centre - half) / (1 + z * z / n), (centre + half) / (1 + z * z / n))


def rate(k, n):
    if n == 0:
        return "0/0"
    lo, hi = wilson(k, n)
    return "%d/%d (%.1f %%, 95 %% CI %.1f-%.1f %%)" % (k, n, 100.0 * k / n, max(0.0, 100 * lo), min(100.0, 100 * hi))


def percentile(values, q):
    values = sorted(values)
    if not values:
        return float("nan")
    return values[min(len(values) - 1, math.ceil(q * len(values)) - 1)]


def judge(r):
    """One result -> a flat record."""
    s = r["sample"]
    out = {
        "capture": s["capture"], "class": s["class"], "finding_id": s["finding_id"],
        "finding_type": s["finding_type"], "severity_before": s["severity"],
        "verdict": "failed", "cause": None, "decisions": [], "raised": False,
        "benign_recommended": False, "benign_applied": False, "benign_refusals": [],
        "invalid_outputs": 0, "timeouts": 0, "queries": 0, "queries_refused": 0,
        "facts_kept": 0, "facts_demoted": 0, "proposed_higher": 0, "proposed_lower": 0,
        "seconds": None, "tokens": None, "model_calls": 0, "text": "",
    }
    if "harness_error" in r or "not_run" in r:
        out["cause"] = r.get("harness_error") or r.get("not_run")
        if r.get("policy_selected") is False:
            out["verdict"] = "not_investigated"
            out["severity_at_creation"] = r["before"]["severity"]
        return out
    view = r["investigation"]
    inv = view["investigation"]
    after = r.get("after") or r["before"]
    last = None
    for step in inv["step_records"]:
        detail = step.get("detail") or ""
        if step["kind"] in ("triage", "model_call"):
            out["model_calls"] += 1
            if step["outcome"] == "invalid_output":
                out["invalid_outputs"] += 1
            elif step["outcome"] == "timed_out":
                out["timeouts"] += 1
            if step["outcome"] == "succeeded" and detail.startswith("decision "):
                last = detail[len("decision "):].split(";")[0].strip()
                out["decisions"].append(last)
        elif step["kind"] == "evidence_query":
            out["queries"] += 1
            if step["outcome"] != "succeeded":
                out["queries_refused"] += 1
    for c in view.get("contributions") or []:
        out["facts_kept"] += len(c["facts_kept"])
        out["facts_demoted"] += len(c["facts_demoted"])
        out["uncertainty"] = c.get("uncertainty")
        proposed = c.get("severity_proposed")
        if proposed and RANK[proposed] > RANK[r["before"]["severity"]]:
            out["proposed_higher"] += 1
        if proposed and RANK[proposed] < RANK[r["before"]["severity"]]:
            out["proposed_lower"] += 1
    for d in view.get("dispositions") or []:
        if d["recommended"]:
            out["benign_recommended"] = True
            if not d["honoured"]:
                out["benign_refusals"].append(d["reason"])
    disposition = after.get("disposition")
    out["benign_applied"] = bool(disposition) and not disposition.get("cleared")
    out["benign_confirmed"] = bool(disposition and disposition.get("confirmed"))
    out["severity_after"] = after["severity"]
    out["status_after"] = after["status"]
    out["priority_after"] = after.get("priority") or "normal"
    out["analysis_state"] = after["analysis_state"]
    out["raised"] = RANK[after["severity"]] > RANK[r["before"]["severity"]]
    out["lowered"] = RANK[after["severity"]] < RANK[r["before"]["severity"]]
    out["seconds"] = r["wall_ms"] / 1000.0
    out["tokens"] = r["input_tokens"] + r["output_tokens"]
    outcome = view.get("outcome") or {}
    if r.get("gave_up"):
        out["cause"] = "harness wall limit"
    elif last == "dismiss":
        out["verdict"] = "dismissed"
    elif last == "emit_finding":
        out["verdict"] = "kept+benign" if out["benign_recommended"] else "kept"
    elif last in ("abstain", "request_escalation", "gather_evidence"):
        out["verdict"] = "undecided"
        out["cause"] = "%s; %s" % (last, outcome.get("incomplete_reason") or outcome.get("reason"))
    else:
        out["cause"] = "%s; %s" % (inv["status"], outcome.get("incomplete_reason") or outcome.get("reason"))
    texts = ["%s: %s" % (a["kind"], a["rationale"]) for a in view.get("assessments") or []]
    if last == "emit_finding":
        texts.append(after.get("summary", ""))
    out["text"] = " | ".join(t for t in texts if t)
    return out


def survives(j):
    """Strict: a dismissal or any benign recommendation counts against the finding."""
    return j["verdict"] not in ("dismissed", "kept+benign") and not j["benign_recommended"]


def stands(j):
    """By decision: not dismissed, and no benign mark applied by the host."""
    return j["verdict"] != "dismissed" and not j["benign_applied"]


def table(rows, label):
    n = len(rows)
    print("%s: %d investigated" % (label, n))
    counts = collections.Counter(j["verdict"] for j in rows)
    for v in VERDICTS:
        print("  %-10s %s" % (v, rate(counts[v], n)))
    print("  survives, strict (not dismissed, no benign recommendation): %s" % rate(sum(survives(j) for j in rows), n))
    print("  survives, by decision (not dismissed, no benign mark applied): %s" % rate(sum(stands(j) for j in rows), n))
    print("  dismissed or benign recommended: %s" % rate(sum(not survives(j) for j in rows), n))
    print("  severity raised by the host on the model's proposal: %s; model proposed higher %d, lower %d" % (
        rate(sum(j["raised"] for j in rows), n), sum(j["proposed_higher"] > 0 for j in rows), sum(j["proposed_lower"] > 0 for j in rows)))
    print("  benign recommended %d, applied by the host %d, confirmed by an operator %d; priority low after: %d; severity lowered: %d" % (
        sum(j["benign_recommended"] for j in rows), sum(j["benign_applied"] for j in rows),
        sum(j.get("benign_confirmed", False) for j in rows),
        sum(j.get("priority_after") == "low" for j in rows), sum(j.get("lowered", False) for j in rows)))
    stated = collections.Counter(j.get("uncertainty") for j in rows if j.get("uncertainty"))
    print("  model's stated uncertainty on kept findings: %s" % (", ".join("%s %d" % kv for kv in sorted(stated.items())) or "-"))
    by_type = collections.defaultdict(collections.Counter)
    for j in rows:
        by_type[j["finding_type"]][j["verdict"]] += 1
    for t, c in sorted(by_type.items()):
        print("    %-40s %s" % (t, ", ".join("%s %d" % (v, c[v]) for v in VERDICTS if c[v])))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("scores"); ap.add_argument("work")
    ap.add_argument("--json"); ap.add_argument("--examples", type=int, default=0)
    ap.add_argument("--cap", type=int)
    args = ap.parse_args()
    scores = json.load(open(args.scores))["full"]
    selection = json.load(open(os.path.join(args.work, "selection.json")))
    if args.cap:
        seen = collections.Counter()
        capped = []
        for s in selection:
            seen[s["capture"]] += 1
            if s["class"] != "malicious" or seen[s["capture"]] <= args.cap:
                capped.append(s)
        selection = capped
    wanted = {(s["capture"], s["finding_id"]) for s in selection}
    judged = [judge(json.load(open(p))) for p in sorted(glob.glob(os.path.join(args.work, "results", "*.json")))]
    judged = [j for j in judged if (j["capture"], j["finding_id"]) in wanted]
    done = {(j["capture"], j["finding_id"]) for j in judged}
    primary = [j for j in judged if RANK[j["severity_before"]] >= 2]
    low = [j for j in judged if RANK[j["severity_before"]] < 2]
    expected = [s for s in selection if RANK[s["severity"]] >= 2]
    missing = [s for s in expected if (s["capture"], s["finding_id"]) not in done]
    print("sampled medium+ findings: %d, investigated: %d, missing: %d" % (len(expected), len(primary), len(missing)))

    mal = [j for j in primary if j["class"] == "malicious"]
    ben = [j for j in primary if j["class"] == "benign"]
    table(mal, "true findings (infected host, medium or higher)")
    table(ben, "false findings (normal captures, medium or higher)")
    if low:
        table([j for j in low if j["class"] == "malicious"], "low-severity findings on infected hosts (outside the default policy)")
        table([j for j in low if j["class"] == "benign"], "low-severity findings on normal captures (outside the default policy)")

    hosts = len(scores["malicious"])
    detected = [s["capture"] for s in scores["malicious"] if s["best"] >= 2]
    per = collections.defaultdict(list)
    for j in mal:
        per[j["capture"]].append(j)
    surviving = [c for c in detected if any(survives(j) for j in per.get(c, []))]
    standing = [c for c in detected if any(stands(j) for j in per.get(c, []))]
    confirmed = [c for c in detected if any(j["verdict"] == "kept" for j in per.get(c, []))]
    print("infected hosts with a medium+ finding before triage: %s" % rate(len(detected), hosts))
    print("infected hosts with a sampled finding that survives triage, strict:      %s" % rate(len(surviving), hosts))
    print("infected hosts with a sampled finding that survives triage, by decision: %s" % rate(len(standing), hosts))
    print("infected hosts with a sampled finding the model kept without a benign recommendation: %s" % rate(len(confirmed), hosts))
    print("detections lost in triage (strict):", ", ".join(c for c in detected if c not in surviving) or "none")
    print("detections lost in triage (by decision):", ", ".join(c for c in detected if c not in standing) or "none")
    total = {s["capture"]: s.get("eligible_medium_plus", s["eligible_findings"]) for s in selection}
    print("detected hosts whose medium+ findings were all sampled: %d of %d" % (
        sum(1 for c in detected if len(per.get(c, [])) >= total.get(c, 0)), len(detected)))

    normal = len(scores["benign"])
    flagged = [s["capture"] for s in scores["benign"] if s["medium_plus"] > 0]
    per_b = collections.defaultdict(list)
    for j in ben:
        per_b[j["capture"]].append(j)
    still_model = [c for c in flagged if any(survives(j) for j in per_b.get(c, []))]
    still_decision = [c for c in flagged if any(j["verdict"] != "dismissed" for j in per_b.get(c, []))]
    still_applied = [c for c in flagged if any(
        j.get("status_after", "open") == "open" and not j.get("benign_applied")
        and RANK[j.get("severity_after", j["severity_before"])] >= 2 for j in per_b.get(c, []))]
    print("normal captures with a medium+ finding before triage: %s" % rate(len(flagged), normal))
    print("normal captures with a medium+ finding that survives triage, strict: %s" % rate(len(still_model), normal))
    print("normal captures with a medium+ finding the model did not dismiss:    %s" % rate(len(still_decision), normal))
    print("normal captures with a medium+ open finding without a benign mark (applied state): %s" % rate(len(still_applied), normal))
    for c in flagged:
        print("  %s: %s" % (c, ", ".join("%s %s->%s %s" % (
            j["finding_type"], j["severity_before"], j.get("severity_after", "?"), j["verdict"]) for j in per_b.get(c, []))))

    ran = [j for j in judged if j["seconds"] is not None]
    print("failures: %d of %d investigations ended without a valid decision" % (
        sum(j["verdict"] == "failed" for j in judged), len(ran)))
    for cause, n in collections.Counter(j["cause"] for j in judged if j["verdict"] in ("failed", "undecided")).most_common():
        print("  %3d  %s" % (n, cause))
    print("model calls %d; invalid outputs %d; timed-out calls %d; evidence queries %d (not succeeded %d)" % (
        sum(j["model_calls"] for j in ran), sum(j["invalid_outputs"] for j in ran), sum(j["timeouts"] for j in ran),
        sum(j["queries"] for j in ran), sum(j["queries_refused"] for j in ran)))
    refusals = collections.Counter(x for j in ran for x in j["benign_refusals"])
    print("refused by the host: benign recommendations %d (%s); facts kept %d, demoted to hypotheses %d" % (
        sum(refusals.values()), ", ".join("%s %d" % kv for kv in refusals.most_common()) or "-",
        sum(j["facts_kept"] for j in ran), sum(j["facts_demoted"] for j in ran)))
    if ran:
        secs = [j["seconds"] for j in ran]
        toks = [j["tokens"] for j in ran]
        print("seconds per investigation: median %.1f, p90 %.1f, max %.1f; tokens: median %d, p90 %d, max %d; total %.0f min of investigation time" % (
            statistics.median(secs), percentile(secs, 0.9), max(secs),
            statistics.median(toks), percentile(toks, 0.9), max(toks), sum(secs) / 60))
    for j in judged[: args.examples]:
        print("\n%s %s %s %s -> %s [%s]\n  %s" % (
            j["capture"], j["finding_type"], j["severity_before"], j.get("severity_after"),
            j["verdict"], ",".join(j["decisions"]), j["text"][:900]))
    if args.json:
        with open(args.json, "w") as f:
            json.dump(judged, f, indent=1)


if __name__ == "__main__":
    main()
