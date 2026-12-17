#!/usr/bin/env bash
# usage: scripts/eval/process.sh <pcap> <out dir> <suricata rules file> <classification.config>
# Runs Zeek and Suricata on one capture in containers without network access and writes
# <out>/zeek/*.log (JSON), <out>/suricata/eve.json and the merged replay inputs.
#   ZEEK_IMAGE, SURICATA_IMAGE  container images (defaults below)
#   HOME_NET                    Suricata HOME_NET
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
pcap="$(realpath "$1")"; out="$2"; rules="$(realpath "$3")"; classification="$(realpath "$4")"
zeek_image="${ZEEK_IMAGE:-zeek/zeek:lts}"
suricata_image="${SURICATA_IMAGE:-jasonish/suricata:latest}"
home_net="${HOME_NET:-[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,147.32.0.0/16]}"
mkdir -p "$out/zeek" "$out/suricata"
out="$(realpath "$out")"
ids="$(id -u):$(id -g)"

src="$pcap"
cleanup() { rm -f "$out/capture.pcap"; }
trap cleanup EXIT
if [[ ! -f "$out/zeek/.done" || ! -f "$out/suricata/.done" ]]; then
  if [[ "$pcap" == *.xz ]]; then
    src="$out/capture.pcap"
    xz -dc "$pcap" > "$src"
  fi
  size="$(stat -c %s "$src" 2>/dev/null || stat -f %z "$src")"
  valid="$(python3 -I "$here/pcap_valid_length.py" "$src")"
  if [[ "$valid" != "$size" ]]; then
    echo "$((size - valid)) trailing bytes are not whole packets; left out" > "$out/truncated.txt"
    head -c "$valid" "$src" > "$out/capture.tmp"
    mv "$out/capture.tmp" "$out/capture.pcap"
    src="$out/capture.pcap"
  fi
fi

if [[ ! -f "$out/zeek/.done" ]]; then
  docker run --rm --network none --user "$ids" -v "$src:/in/pcap:ro" -v "$out/zeek:/out" -w /out \
    "$zeek_image" zeek -C -r /in/pcap local LogAscii::use_json=T > "$out/zeek/stdout.txt" 2> "$out/zeek/stderr.txt"
  touch "$out/zeek/.done"
fi

if [[ ! -f "$out/suricata/.done" ]]; then
  docker run --rm --network none --entrypoint sh -e HOME_NET="$home_net" -e OWNER="$ids" \
    -v "$src:/in/pcap:ro" -v "$rules:/in/eval.rules:ro" -v "$classification:/in/classification.config:ro" \
    -v "$out/suricata:/out" "$suricata_image" -c '
      suricata -r /in/pcap -l /out -k none -S /in/eval.rules \
        --set "vars.address-groups.HOME_NET=$HOME_NET" \
        --set classification-file=/in/classification.config > /out/stdout.txt 2> /out/stderr.txt
      rc=$?; chown -R "$OWNER" /out; exit $rc'
  touch "$out/suricata/.done"
fi
cleanup

python3 -I "$here/prepare.py" "$out"
