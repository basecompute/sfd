#!/usr/bin/env bash
# usage: scripts/eval/run.sh <captures.tsv> <pcap root> <out root> <dev|test> [process|replay|all]
# captures.tsv: the capture list (docs/evaluation-captures.tsv). Each pcap is looked up as
# <pcap root>/<capture>/**/<file name from the list's url>. Nothing is downloaded.
#   RULES, CLASSIFICATION  Suricata rules file and classification.config
#   JOBS                   captures processed in parallel (default 4)
#   RESUME=1               skip captures that already have both replay reports
#   REPORTS                write replay reports under this directory instead of <out root>
#   MODES                  replay modes (default "full no-ids")
#   KEEP_STATE, SOURCE_CLASSIFICATION  passed on to replay.sh
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
list="$1"; pcaps="$2"; out="$3"; split="$4"; phase="${5:-all}"
mkdir -p "$out"
one() {
  name="$1"; url="$2"
  d="$out/$name"
  r="${REPORTS:-$out}/$name"
  if [[ "${RESUME:-}" == 1 ]]; then
    missing=0
    for mode in ${MODES:-full no-ids}; do [[ -f "$r/$mode.report.json" ]] || missing=1; done
    [[ "$missing" == 0 ]] && { echo "done $name"; return 0; }
  fi
  if [[ "$phase" != "replay" ]]; then
    pcap="$(find "$pcaps/$name" -type f -name "$(basename "$url")" | head -n 1)"
    [[ -n "$pcap" ]] || { echo "missing $name"; return 0; }
    bash "$here/process.sh" "$pcap" "$d" "$RULES" "$CLASSIFICATION" > /dev/null 2> "$d.process.err" \
      || { echo "process-failed $name"; return 0; }
  fi
  if [[ "$phase" != "process" ]]; then
    pids=()
    for mode in ${MODES:-full no-ids}; do
      bash "$here/replay.sh" "$d" "$mode" "$r" & pids+=($!)
    done
    for pid in "${pids[@]}"; do
      wait "$pid" || { echo "replay-failed $name"; return 0; }
    done
  fi
  echo "done $name"
}
export -f one
export here pcaps out phase
awk -F'\t' -v s="$split" 'NR > 1 && $5 == s {print $1"\t"$6}' "$list" \
  | xargs -P "${JOBS:-4}" -L 1 bash -c 'one "$0" "$1"'
