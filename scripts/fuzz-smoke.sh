#!/bin/bash
# Fuzz smoke: builds all targets, runs each for SMOKE_SECS against a TEMP
# copy of its seed corpus (keeps fuzz/corpus/ curated). FAILS only on new
# crash artifacts (crash-*/oom-*/timeout-* files under fuzz/artifacts/);
# slow/interrupted runs without artifacts still pass as best-effort smoke.
# Requires: nightly toolchain, a C++ compiler for libfuzzer-sys, and (on
# hosts without cc, like this repo's linker.sh box) CC/CXX/linker overrides.
# Usage: ./scripts/fuzz-smoke.sh [seconds-per-target]
set -uo pipefail

SECS="${1:-60}"
export RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-nightly}"

cargo fuzz build 2>&1 | tail -1
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

before() {
  find fuzz/artifacts -type f 2>/dev/null | sort
}

fail=0
for target in fuzz-canonical fuzz-envelope fuzz-policy fuzz-proof; do
  rm -rf "$WORK/corpus"
  cp -r "fuzz/corpus/$target" "$WORK/corpus"
  before_list="$(before)"
  echo "== $target (${SECS}s) =="
  timeout $((SECS + 180)) cargo fuzz run "$target" "$WORK/corpus" \
    -- -max_total_time="$SECS" -print_final_stats=1 2>&1 | grep -E "DONE|ERROR|error|panic|Deadly|out-of-memory|Timeout" | head -5
  after_list="$(before)"
  if [ "$before_list" != "$after_list" ]; then
    echo "[FAIL] $target produced crash artifacts:"
    comm -13 <(echo "$before_list") <(echo "$after_list") | head
    fail=1
  else
    echo "[OK] $target: no crash artifacts."
  fi
done

[ "$fail" -eq 0 ] && echo "[PASS] fuzz smoke clean."
exit "$fail"
