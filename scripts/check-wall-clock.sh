#!/usr/bin/env bash
# Fails when production code reads the wall clock outside the allowlist.
# To allow a new use, add its file here with the reason.
set -euo pipefail
cd "$(dirname "$0")/.."

allow=(
  # The one place the system clock is read for logic: `SystemClock`.
  "crates/contracts/src/clock.rs"
  # A uniqueness nonce for recovery markers; never compared or used as a time.
  "crates/stream/src/ledger.rs"
)

pattern='(Utc|Local)::now\(\)|SystemTime::now\(\)'
status=0
while IFS= read -r hit; do
  file="${hit%%:*}"
  rest="${hit#*:}"
  line="${rest%%:*}"
  text="${rest#*:}"
  # Comments and doc comments.
  [[ "$text" =~ ^[[:space:]]*// ]] && continue
  skip=0
  for a in "${allow[@]}"; do
    [[ "$file" == "$a" ]] && skip=1 && break
  done
  [[ $skip -eq 1 ]] && continue
  first_test=$(grep -n '#\[cfg(test)\]' "$file" | head -1 | cut -d: -f1 || true)
  if [[ -n "${first_test:-}" && "$line" -gt "$first_test" ]]; then
    continue
  fi
  echo "wall clock read in production code: $file:$line:$text"
  status=1
done < <(grep -rnE "$pattern" crates/*/src || true)

if [[ $status -ne 0 ]]; then
  echo
  echo "Use the injected Clock (sfd_contracts::Clock), or add the file to the allowlist in $0 with a reason."
fi
exit $status
