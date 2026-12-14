#!/usr/bin/env bash
# usage: scripts/eval-iot23.sh <dir with *.conn.log.labeled> [work dir]
#   SFD_BIN  the sfd binary (default: target/release/sfd, else target/debug/sfd)
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
data="$(cd "${1:?usage: eval-iot23.sh <dir with *.conn.log.labeled> [work dir]}" && pwd)"
work="${2:-$data/sfd-eval}"
bin="${SFD_BIN:-$root/target/release/sfd}"
[[ -x "$bin" ]] || bin="$root/target/debug/sfd"
[[ -x "$bin" ]] || { echo "no sfd binary: run cargo build --release -p sfd-daemon" >&2; exit 1; }
mkdir -p "$work"
work="$(cd "$work" && pwd)"
: > "$work/none.jsonl"
cat > "$work/sfd.yaml" <<YAML
runtime: {tenant: eval, shutdown_drain: 10s, health_log_interval: 1h}
state: {provider: sqlite, path: $work/data/state.db, durability: normal}
stream: {provider: in-process}
sources:
  - {id: zeek-conn, type: jsonl, path: $work/none.jsonl, mode: follow, log_type_field: _path, format: {json: {preset: zeek}}}
packs:
  directory: $root/packs
  enabled: [{id: network-security}]
YAML

shopt -s nullglob
for labelled in "$data"/*.conn.log.labeled; do
  name="$(basename "$labelled")"
  name="${name#*Capture-}"
  name="${name%%.*}"
  conn="$work/$name.conn.jsonl"
  [[ -s "$conn" ]] || python3 -I "$root/scripts/iot23/convert.py" "$labelled" "$conn" > /dev/null
  sha="$(shasum -a 256 "$conn" | cut -d' ' -f1)"
  cat > "$work/$name.manifest.json" <<JSON
{"format":1,"tenant":"eval","inputs":[{"mode":"raw_fixture","source_id":"zeek-conn","fixture":{"path":"$name.conn.jsonl","sha256":"$sha"},"mapping":{"kind":"network.flow","event_time":{"field":"ts","formats":["epoch_seconds"]},"entities":[{"type":"host","field":"id.orig_h","required":true},{"type":"destination","field":"id.resp_h","required":true}],"attributes":{"include":["proto","service","duration","orig_bytes","resp_bytes","conn_state","id.resp_p"]},"identity":{"basis":"native","native_id_field":"uid"}}}],"clock":{"end":{"kind":"complete"}}}
JSON
  start=$SECONDS
  "$bin" replay run -c "$work/sfd.yaml" --manifest "$work/$name.manifest.json" \
    --out "$work/$name.report.json" --allow-warnings \
    > "$work/$name.summary.txt" 2> "$work/$name.log" \
    || echo "$name: replay failed, see $work/$name.log" >&2
  echo "$name: replayed in $((SECONDS - start)) s" >&2
done
python3 -I "$root/scripts/iot23/score.py" "$data" "$work"
