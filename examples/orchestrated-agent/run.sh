#!/bin/bash
# Orchestrated patch-workflow demo (SPEC §37 / PLAN §18).
#
#   ORCHESTRATOR
#     +-- Research Agent -> D1
#     +-- Test Agent     -> D2 (programmatic evaluations)
#     +-- Security Agent -> D3
#     +-- Orchestrator   -> D4 (parents: D1, D2, D3)
#     +-- Approver       -> A4 (optional approval of D4)
#
# All keys are deterministic (--seed-hex) and all timestamps fixed, so every
# envelope is byte-reproducible. Default mode verifies a fresh run against
# the committed golden files in fixtures/multi-agent/.
# Regenerate goldens with: REGEN=1 ./run.sh
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
SRC="$REPO/examples/patch-selection"
GOLDEN="$REPO/fixtures/multi-agent"
DPP="$REPO/target/debug/dpp"
EVAL="$REPO/target/debug/examples/eval_decision"

cargo build --offline --quiet --manifest-path "$REPO/Cargo.toml"
cargo build --offline --quiet --manifest-path "$REPO/Cargo.toml" --example eval_decision

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
ART="$WORK/artifacts"
mkdir -p "$ART"
cp "$SRC/policy.md" "$SRC/P1.diff" "$SRC/P2.diff" "$SRC/P3.diff" \
   "$SRC/test_log.txt" "$SRC/scan.json" "$SRC/test_report.txt" "$ART/"

FRAME_TS=1760000000
APPROVE_TS=1760000100

echo "== keys =="
"$DPP" keygen --output "$WORK/fa.key"   --seed-hex "$(python3 -c "print('11'*32)")"
"$DPP" keygen --output "$WORK/d1.key"   --seed-hex "$(python3 -c "print('22'*32)")"
"$DPP" keygen --output "$WORK/d2.key"   --seed-hex "$(python3 -c "print('33'*32)")"
"$DPP" keygen --output "$WORK/d3.key"   --seed-hex "$(python3 -c "print('44'*32)")"
"$DPP" keygen --output "$WORK/d4.key"   --seed-hex "$(python3 -c "print('55'*32)")"
"$DPP" keygen --output "$WORK/appr.key" --seed-hex "$(python3 -c "print('66'*32)")"

echo "== shared frame {P1,P2,P3} =="
"$DPP" frame --policy "$ART/policy.md" \
  --candidate "$ART/P1.diff" --candidate "$ART/P2.diff" --candidate "$ART/P3.diff" \
  --key "$WORK/fa.key" --timestamp "$FRAME_TS" --output "$WORK/frame.dpp.json"

echo "== D1 research =="
"$DPP" sign --frame "$WORK/frame.dpp.json" \
  --select "$ART/P1.diff" \
  --reject "$ART/P2.diff" --reason "Out of scope for INC-4417; queue rewrite not required." \
  --unresolved "$ART/P3.diff" --note "Vendor bundle deferred to security review." \
  --key "$WORK/d1.key" --actor-type ai --artifacts "$ART" \
  --output "$WORK/d1.dpp.json"

echo "== D2 test (programmatic evaluations) =="
"$EVAL" --key "$WORK/d2.key" --frame "$WORK/frame.dpp.json" \
  --select "$ART/P1.diff" \
  --reject "$ART/P2.diff" --reason "Regression T2 failed: ABA race on ring wrap." \
  --evidence "$ART/test_log.txt" \
  --unresolved "$ART/P3.diff" --note "License posture out of test scope." \
  --eval "$ART/P1.diff:test_suite:$ART/test_report.txt" \
  --actor-type ai --output "$WORK/d2.dpp.json"

echo "== D3 security =="
"$DPP" sign --frame "$WORK/frame.dpp.json" \
  --select "$ART/P1.diff" \
  --reject "$ART/P3.diff" --reason "Vendor bundle contains unapproved copyleft payload." \
  --evidence "$ART/scan.json" \
  --unresolved "$ART/P2.diff" --note "Queue rewrite risk accepted pending test outcome." \
  --key "$WORK/d3.key" --actor-type ai --artifacts "$ART" \
  --output "$WORK/d3.dpp.json"

echo "== D4 orchestrator (parents D1,D2,D3) =="
"$DPP" sign --frame "$WORK/frame.dpp.json" \
  --parent-decision "$WORK/d1.dpp.json" \
  --parent-decision "$WORK/d2.dpp.json" \
  --parent-decision "$WORK/d3.dpp.json" \
  --select "$ART/P1.diff" \
  --reject "$ART/P2.diff" --reason "Rejected per test agent: regression T2 failed." \
  --evidence "$ART/test_log.txt" \
  --reject "$ART/P3.diff" --reason "Rejected per security agent: unapproved copyleft payload." \
  --evidence "$ART/scan.json" \
  --key "$WORK/d4.key" --actor-type ai --artifacts "$ART" \
  --output "$WORK/d4.dpp.json"

echo "== approval of D4 =="
"$DPP" approve --decision "$WORK/d4.dpp.json" --frame "$WORK/frame.dpp.json" \
  --parent "$WORK/d1.dpp.json" --parent "$WORK/d2.dpp.json" --parent "$WORK/d3.dpp.json" \
  --artifacts "$ART" --result approved --reason "Reviewed orchestrated outcome." \
  --key "$WORK/appr.key" --actor-type human --timestamp "$APPROVE_TS" \
  --output "$WORK/approval.dpp.json"

echo "== verify D4 =="
"$DPP" verify "$WORK/d4.dpp.json" --kind decision \
  --frame "$WORK/frame.dpp.json" \
  --parent "$WORK/d1.dpp.json" --parent "$WORK/d2.dpp.json" --parent "$WORK/d3.dpp.json" \
  --artifacts "$ART" 2> "$WORK/verify.txt"
cat "$WORK/verify.txt"

echo "== verify approval =="
"$DPP" verify "$WORK/approval.dpp.json" --kind approval \
  --decision "$WORK/d4.dpp.json" --frame "$WORK/frame.dpp.json" \
  --parent "$WORK/d1.dpp.json" --parent "$WORK/d2.dpp.json" --parent "$WORK/d3.dpp.json" \
  --artifacts "$ART" 2> "$WORK/verify-approval.txt"
cat "$WORK/verify-approval.txt"

if [ "${REGEN:-0}" = "1" ]; then
  echo "== regenerating golden files =="
  mkdir -p "$GOLDEN"
  for f in frame.dpp.json d1.dpp.json d2.dpp.json d3.dpp.json d4.dpp.json \
           approval.dpp.json verify.txt verify-approval.txt; do
    cp "$WORK/$f" "$GOLDEN/$f"
  done
  cp "$SRC/policy.md" "$SRC/P1.diff" "$SRC/P2.diff" "$SRC/P3.diff" \
     "$SRC/test_log.txt" "$SRC/scan.json" "$SRC/test_report.txt" "$GOLDEN/"
  rm -f "$GOLDEN/.gitkeep"
  echo "goldens written to $GOLDEN"
  exit 0
fi

echo "== golden comparison =="
fail=0
for f in frame.dpp.json d1.dpp.json d2.dpp.json d3.dpp.json d4.dpp.json \
         approval.dpp.json verify.txt verify-approval.txt; do
  if ! cmp -s "$WORK/$f" "$GOLDEN/$f"; then
    echo "[FAIL] golden mismatch: $f"
    fail=1
  else
    echo "[OK] $f matches golden"
  fi
done
[ "$fail" -eq 0 ] && echo "[PASS] multi-agent demo matches goldens."
exit "$fail"
