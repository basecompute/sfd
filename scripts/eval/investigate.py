"""Runs the investigation stage on findings of replayed captures, with a local model server.

usage: investigate.py <scores.json> <reports dir> <work dir> [--cap N] [--jobs N] [--low]
                      [--as-of creation|end] [--only capture,...] [--select-only]

<scores.json>   written by score.py --json for the split (names each capture's infected host).
<reports dir>   <capture>/full.report.json and <capture>/full.state.db, from replay.sh with
                KEEP_STATE=1.
<work dir>      selection.json and results/<capture>__<finding>.json are written here; a result
                that exists is not run again.

Sample: per malware capture, the --cap (default 3) highest-severity findings on the infected
host (ties: earliest first observation, then finding id); per normal capture, every finding.
Findings below medium are not investigated under the default enqueue policy; --low runs those
instead, which needs SFD_EVAL_CONFIG='investigations: {enqueue: {min_severity: low}}'.

State: a replay keeps only its final state. With --as-of creation (default) each investigation
runs on a copy cut back to one minute after the finding was created, which is when the daemon
would investigate it: later findings, observations, evidence and entities are removed,
findings revised later are put back to their revision of that time, and entities lose their
later observation references. Detector state is left as it is. With --as-of end the final
state is used unchanged.

Environment: SFD_MODEL_ENDPOINT (default http://127.0.0.1:8453), SFD_MODEL (default: the first
model the server lists), SFD_PROVIDER_TYPE (superfluid or openai-compatible; the second
declares the model and turns streaming off, as model_proxy.py needs),
TRIAGE_EVAL (the built example, default target/release/examples/triage_eval),
SFD_EVAL_CONFIG (extra YAML appended to the generated configuration).
"""
import argparse
import concurrent.futures
import datetime
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request

RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def hosts(finding):
    return [e.partition(":")[2] for e in finding["entities"] if e.startswith("host:")]


def select(scores, reports, cap):
    chosen = []
    for cls in ("malicious", "benign"):
        for cap_row in scores["full"][cls]:
            name = cap_row["capture"]
            report = os.path.join(reports, name, "full.report.json")
            if not os.path.exists(report):
                print("no report, skipped:", name, file=sys.stderr)
                continue
            findings = json.load(open(report))["findings"]
            if cls == "malicious":
                infected = set(cap_row["infected_host"])
                findings = [f for f in findings if infected & set(hosts(f))]
            findings.sort(key=lambda f: (-RANK[f["severity"]], f["first_observed_at"], f["finding_id"]))
            total = len(findings)
            medium = sum(RANK[f["severity"]] >= 2 for f in findings)
            if cls == "malicious":
                findings = findings[:cap]
            for f in findings:
                chosen.append({
                    "capture": name, "class": cls, "finding_id": f["finding_id"],
                    "finding_type": f["finding_type"], "severity": f["severity"],
                    "entities": f["entities"], "first_observed_at": f["first_observed_at"],
                    "eligible_findings": total, "eligible_medium_plus": medium,
                })
    return chosen


def write_config(work):
    endpoint = os.environ.get("SFD_MODEL_ENDPOINT", "http://127.0.0.1:8453")
    model = os.environ.get("SFD_MODEL")
    if not model:
        with urllib.request.urlopen(endpoint + "/v1/models", timeout=10) as r:
            model = json.load(r)["data"][0]["id"]
    url = urllib.parse.urlparse(endpoint)
    port = url.port or (443 if url.scheme == "https" else 80)
    kind = os.environ.get("SFD_PROVIDER_TYPE", "superfluid")
    declared = ""
    if kind == "openai-compatible":
        declared = f"""
      stream: false
      models:
        "{model}": {{capabilities: [generation, structured-output]}}"""
    text = f"""runtime: {{tenant: eval}}
state: {{provider: sqlite, path: {work}/unused/state.db}}
stream: {{provider: in-process}}
packs:
  directory: {os.environ.get("PACKS", os.path.join(ROOT, "packs"))}
  enabled: [{{id: network-security}}]
inference:
  providers:
    local:
      type: {kind}
      endpoint: {endpoint}
      trust_zone: local
      enabled: true{declared}
  roles:
    investigator:
      primary: {{provider: local, model: "{model}"}}
egress:
  allow:
    - {{host: {url.hostname}, ports: [{port}], class: loopback}}
{os.environ.get("SFD_EVAL_CONFIG", "")}
"""
    path = os.path.join(work, "sfd.yaml")
    with open(path, "w") as f:
        f.write(text)
    return path, model


def stamp(t):
    return t.strftime("%Y-%m-%dT%H:%M:%S.%f") + "000Z"


def parse(text):
    head, _, frac = text.rstrip("Z").partition(".")
    t = datetime.datetime.strptime(head, "%Y-%m-%dT%H:%M:%S")
    return t + datetime.timedelta(microseconds=int((frac + "000000")[:6]))


def cut_back(src, dst, finding_id):
    """Copies the state store and removes what was written later than a minute after the
    finding's creation. Returns that time."""
    shutil.copyfile(src, dst)
    if os.path.exists(src + "-wal"):
        shutil.copyfile(src + "-wal", dst + "-wal")
    db = sqlite3.connect(dst)
    db.execute("PRAGMA foreign_keys = ON")
    row = db.execute("SELECT created_at FROM findings WHERE finding_id = ?", (finding_id,)).fetchone()
    if row is None:
        raise ValueError("no finding " + finding_id)
    now = stamp(parse(row[0]) + datetime.timedelta(seconds=60))
    for table, column in (("findings", "created_at"), ("finding_revisions", "revised_at"),
                          ("observations", "created_at"), ("evidence", "retrieved_at"),
                          ("entities", "first_seen")):
        bad = db.execute("SELECT count(*) FROM %s WHERE length(%s) != 30" % (table, column)).fetchone()[0]
        if bad:
            raise ValueError("unexpected timestamp format in %s.%s" % (table, column))
    db.execute("DELETE FROM findings WHERE created_at > ?", (now,))
    changed = [r[0] for r in db.execute("SELECT DISTINCT finding_id FROM finding_revisions WHERE revised_at > ?", (now,))]
    for fid in changed:
        snapshot = db.execute(
            "SELECT snapshot FROM finding_revisions WHERE finding_id = ? AND revised_at <= ? "
            "ORDER BY revision DESC LIMIT 1", (fid, now)).fetchone()
        if snapshot is None or snapshot[0] is None:
            raise ValueError("no snapshot of %s at %s" % (fid, now))
        doc = json.loads(snapshot[0])
        doc["external_refs"] = []
        wide = lambda key: stamp(parse(doc[key])) if doc.get(key) else None
        db.execute(
            "UPDATE findings SET revision = ?, title = ?, summary = ?, severity = ?, status = ?, "
            "analysis_state = ?, first_observed_at = ?, last_observed_at = ?, updated_at = ?, "
            "closed_at = ?, doc = ?, confidence_level = ?, severity_rank = ? WHERE finding_id = ?",
            (doc["revision"], doc["title"], doc["summary"], doc["severity"], doc["status"],
             doc["analysis_state"], wide("first_observed_at"), wide("last_observed_at"),
             wide("updated_at") or wide("created_at"), wide("closed_at"),
             json.dumps(doc, separators=(",", ":"), sort_keys=True, ensure_ascii=False),
             doc["confidence"]["level"], RANK[doc["severity"]], fid))
        db.execute("DELETE FROM finding_revisions WHERE finding_id = ? AND revised_at > ?", (fid, now))
        tenant = doc["tenant_id"]
        db.execute("DELETE FROM finding_evidence WHERE finding_id = ?", (fid,))
        db.executemany("INSERT OR IGNORE INTO finding_evidence (tenant_id, evidence_id, finding_id) VALUES (?, ?, ?)",
                       [(tenant, e, fid) for e in doc["evidence_refs"]])
        db.execute("DELETE FROM finding_entities WHERE finding_id = ?", (fid,))
        db.executemany("INSERT OR IGNORE INTO finding_entities (tenant_id, entity_type, entity_id, finding_id) VALUES (?, ?, ?, ?)",
                       [(tenant, e["type"], e["id"], fid) for e in doc["entities"]])
    db.execute("DELETE FROM observations WHERE created_at > ?", (now,))
    db.execute("DELETE FROM evidence WHERE retrieved_at > ?", (now,))
    db.execute("DELETE FROM entities WHERE first_seen > ?", (now,))
    kept = {r[0] for r in db.execute("SELECT observation_id FROM observations")}
    for etype, eid, last_seen, text in db.execute("SELECT entity_type, entity_id, last_seen, doc FROM entities").fetchall():
        doc = json.loads(text)
        refs = [o for o in doc.get("observation_refs", []) if o in kept]
        if refs == doc.get("observation_refs", []) and last_seen <= now:
            continue
        doc["observation_refs"] = refs
        last = min(last_seen, now)
        doc["last_seen"] = min(parse(doc["last_seen"]), parse(now)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        db.execute("UPDATE entities SET last_seen = ?, doc = ? WHERE entity_type = ? AND entity_id = ?",
                   (last, json.dumps(doc, separators=(",", ":"), sort_keys=True, ensure_ascii=False), etype, eid))
    db.commit()
    db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    db.close()
    return now


def run_one(item, config, reports, work, as_of):
    out = os.path.join(work, "results", "%s__%s.json" % (item["capture"], item["finding_id"]))
    if os.path.exists(out):
        return "kept"
    binary = os.environ.get("TRIAGE_EVAL", os.path.join(ROOT, "target/release/examples/triage_eval"))
    state = os.path.join(reports, item["capture"], "full.state.db")
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        cmd = [binary, config, state, item["finding_id"]]
        try:
            if as_of == "creation":
                cut = os.path.join(tmp, "state.db")
                cmd[2:3] = [cut]
                cmd += ["--now", cut_back(state, cut, item["finding_id"])]
            p = subprocess.run(cmd, capture_output=True, text=True)
            result = json.loads(p.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError, sqlite3.Error) as e:
            result = {"harness_error": "no result: %s" % e}
    result["sample"] = item
    with open(out + ".tmp", "w") as f:
        json.dump(result, f)
    os.replace(out + ".tmp", out)
    return "error" if "harness_error" in result else "ran"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("scores"); ap.add_argument("reports"); ap.add_argument("work")
    ap.add_argument("--cap", type=int, default=3); ap.add_argument("--jobs", type=int, default=1)
    ap.add_argument("--low", action="store_true"); ap.add_argument("--only")
    ap.add_argument("--select-only", action="store_true")
    ap.add_argument("--as-of", choices=("creation", "end"), default="creation")
    args = ap.parse_args()
    work = os.path.abspath(args.work)
    os.makedirs(os.path.join(work, "results"), exist_ok=True)
    chosen = select(json.load(open(args.scores)), args.reports, args.cap)
    with open(os.path.join(work, "selection.json"), "w") as f:
        json.dump(chosen, f, indent=1)
    todo = [c for c in chosen if (RANK[c["severity"]] < 2) == args.low]
    if args.only:
        todo = [c for c in todo if c["capture"] in args.only.split(",")]
    print("selected %d findings, %d to investigate" % (len(chosen), len(todo)), file=sys.stderr)
    if args.select_only:
        return
    config, model = write_config(work)
    print("model:", model, file=sys.stderr)
    with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
        futures = {pool.submit(run_one, c, config, args.reports, work, args.as_of): c for c in todo}
        for n, fut in enumerate(concurrent.futures.as_completed(futures), 1):
            c = futures[fut]
            print("%d/%d %s %s %s" % (n, len(todo), fut.result(), c["capture"], c["finding_id"]),
                  file=sys.stderr, flush=True)


if __name__ == "__main__":
    main()
