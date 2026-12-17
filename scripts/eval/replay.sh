#!/usr/bin/env bash
# usage: scripts/eval/replay.sh <capture output dir> [full|no-ids] [report dir]
# Replays the prepared inputs of one capture through `sfd replay run` with the zeek and
# suricata presets and the network-security pack. Writes <report dir>/<mode>.report.json
# (default: the capture output dir).
#   SFD_BIN  the sfd binary (default: target/release/sfd)
#   PACKS    the packs directory (default: packs/ of this repository)
#   KEEP_STATE=1  also keep the replay's state store as <report dir>/<mode>.state.db
#   SOURCE_CLASSIFICATION  default_classification of both inputs (default: none, i.e. unknown)
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
dir="$(cd "$1" && pwd)"; mode="${2:-full}"
reports="${3:-$dir}"; mkdir -p "$reports"; reports="$(cd "$reports" && pwd)"
bin="${SFD_BIN:-$root/target/release/sfd}"
work="$reports/replay-$mode"
rm -rf "$work"; mkdir -p "$work"
cat > "$work/sfd.yaml" <<YAML
runtime: {tenant: eval, shutdown_drain: 10s, health_log_interval: 1h}
state: {provider: sqlite, path: $work/data/state.db, durability: normal}
stream: {provider: in-process}
sources:
  - {id: zeek, type: jsonl, path: $work/none.jsonl, mode: follow, log_type_field: _path, format: {json: {preset: zeek}}}
  - {id: suricata, type: jsonl, path: $work/none.jsonl, mode: follow, expected: false, format: {json: {preset: suricata}}}
packs:
  directory: ${PACKS:-$root/packs}
  enabled: [{id: network-security}]
YAML
: > "$work/none.jsonl"
if [[ "$mode" == "no-ids" ]]; then
  grep -v '"_path":"notice"}$' "$dir/zeek.jsonl" > "$work/zeek.jsonl" || true
  : > "$work/alerts.jsonl"
else
  ln -s "$dir/zeek.jsonl" "$work/zeek.jsonl"
  ln -s "$dir/alerts.jsonl" "$work/alerts.jsonl"
fi
python3 -I - "$root" "$work" "${SOURCE_CLASSIFICATION:-}" <<'PY'
import hashlib, json, os, sys
root, work, classification = sys.argv[1], sys.argv[2], sys.argv[3]
def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()
inputs = []
for source, name, preset in (("zeek", "zeek.jsonl", "zeek"), ("suricata", "alerts.jsonl", "suricata")):
    path = os.path.join(work, name)
    if os.path.getsize(path) == 0:
        continue
    mapping = json.load(open(os.path.join(root, "crates/ingest/presets/native", preset + ".json")))
    inputs.append({"mode": "raw_fixture", "source_id": source,
                   "fixture": {"path": name, "sha256": sha(path)}, "mapping": mapping})
    if classification:
        inputs[-1]["default_classification"] = classification
json.dump({"format": 1, "tenant": "eval", "inputs": inputs, "clock": {"end": {"kind": "complete"}}},
          open(os.path.join(work, "manifest.json"), "w"))
PY
keep=()
[[ "${KEEP_STATE:-}" == 1 ]] && keep=(--keep-state "$reports/$mode.state.db")
"$bin" replay run -c "$work/sfd.yaml" --manifest "$work/manifest.json" ${keep[@]+"${keep[@]}"} \
  --out "$reports/$mode.report.json" --allow-warnings > "$reports/$mode.summary.txt" 2> "$reports/$mode.log"
rm -rf "$work"
