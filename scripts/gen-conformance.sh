#!/bin/bash
# Generates fixtures/conformance/<id>/ inputs + manifest.json.
# Deterministic: fixed seeds, fixed timestamps. Behavioral expectations
# (exit/verdict/counts) live in manifest.json, hand-maintained below.
# Usage: ./scripts/gen-conformance.sh [path-to-dpp] [path-to-counterfactual-example]
set -euo pipefail

DPP="${1:-./target/debug/dpp}"
CFEX="${2:-./target/debug/examples/counterfactual}"
OUT="fixtures/conformance"
rm -rf "$OUT"
mkdir -p "$OUT"

# manifest entries accumulate here
MANIFEST_TMP="$(mktemp)"
echo "[" > "$MANIFEST_TMP"
FIRST=1
emit() { # id, args-json-array, expect-json-object
  if [ "$FIRST" -eq 0 ]; then echo "," >> "$MANIFEST_TMP"; fi
  FIRST=0
  printf '{"id": "%s", "args": %s, "expect": %s}' "$1" "$2" "$3" >> "$MANIFEST_TMP"
}

MKD() { # id -> sets DIR; caller writes files then calls EMIT
  DIR="$OUT/$1"
  mkdir -p "$DIR/art"
  printf 'policy v1' > "$DIR/art/policy.md"
  printf 'patch one' > "$DIR/art/P1.diff"
  printf 'patch two' > "$DIR/art/P2.diff"
  "$DPP" keygen --output "$DIR/fa.key" --seed-hex "$(python3 -c "print('c1'*32)")" > /dev/null
  "$DPP" keygen --output "$DIR/da.key" --seed-hex "$(python3 -c "print('c2'*32)")" > /dev/null
  "$DPP" frame --policy "$DIR/art/policy.md" \
    --candidate "$DIR/art/P1.diff" --candidate "$DIR/art/P2.diff" \
    --key "$DIR/fa.key" --timestamp 1760000000 \
    --output "$DIR/frame.dpp.json" > /dev/null 2>&1
}
SIGN_FULL() { # $1=dir; decision selecting P1, rejecting P2 with reason+no evidence
  "$DPP" sign --frame "$1/frame.dpp.json" \
    --select "$1/art/P1.diff" \
    --reject "$1/art/P2.diff" --reason "Fails on P2." \
    --key "$1/da.key" --output "$1/decision.dpp.json" > /dev/null 2>&1
}

# --- 01 valid-frame ---
MKD 01-valid-frame
emit "01-valid-frame" \
  '["verify", "{CASE}/frame.dpp.json", "--kind", "frame", "--artifacts", "{CASE}/art"]' \
  '{"exit": 0, "valid": true, "kind": "frame"}'

# --- 02 valid-decision ---
MKD 02-valid-decision
SIGN_FULL "$DIR"
emit "02-valid-decision" \
  '["verify", "{CASE}/decision.dpp.json", "--kind", "decision", "--frame", "{CASE}/frame.dpp.json", "--artifacts", "{CASE}/art"]' \
  '{"exit": 0, "valid": true, "kind": "decision", "counts": {"candidates": 2, "selected": 1, "rejected": 1, "unresolved": 0}}'

# --- 03 valid-approval ---
MKD 03-valid-approval
SIGN_FULL "$DIR"
"$DPP" keygen --output "$DIR/ap.key" --seed-hex "$(python3 -c "print('c3'*32)")" > /dev/null
"$DPP" approve --decision "$DIR/decision.dpp.json" --frame "$DIR/frame.dpp.json" \
  --artifacts "$DIR/art" --result approved --reason "Reviewed." \
  --key "$DIR/ap.key" --timestamp 1760000001 --output "$DIR/approval.dpp.json" > /dev/null 2>&1
emit "03-valid-approval" \
  '["verify", "{CASE}/approval.dpp.json", "--kind", "approval", "--decision", "{CASE}/decision.dpp.json", "--frame", "{CASE}/frame.dpp.json", "--artifacts", "{CASE}/art"]' \
  '{"exit": 0, "valid": true, "kind": "approval"}'

# --- 04 valid-endorsement ---
MKD 04-valid-endorsement
"$DPP" keygen --output "$DIR/en.key" --seed-hex "$(python3 -c "print('c4'*32)")" > /dev/null
"$DPP" endorse --frame "$DIR/frame.dpp.json" --artifacts "$DIR/art" \
  --statement "Agree." --key "$DIR/en.key" --timestamp 1760000002 \
  --output "$DIR/endorsement.dpp.json" > /dev/null 2>&1
emit "04-valid-endorsement" \
  '["verify", "{CASE}/endorsement.dpp.json", "--kind", "endorsement", "--frame", "{CASE}/frame.dpp.json", "--artifacts", "{CASE}/art"]' \
  '{"exit": 0, "valid": true, "kind": "endorsement"}'

# --- 05 valid-counterfactual ---
MKD 05-valid-counterfactual
SIGN_FULL "$DIR"
printf 'would-have report' > "$DIR/art/report.txt"
"$DPP" keygen --output "$DIR/cf.key" --seed-hex "$(python3 -c "print('c5'*32)")" > /dev/null
"$CFEX" --key "$DIR/cf.key" --decision "$DIR/decision.dpp.json" \
  --candidate "$DIR/art/P2.diff" --operation test_suite \
  --result "$DIR/art/report.txt" --timestamp 1760000003 \
  --output "$DIR/cf.dpp.json" > /dev/null 2>&1
emit "05-valid-counterfactual" \
  '["verify", "{CASE}/cf.dpp.json", "--kind", "counterfactual", "--decision", "{CASE}/decision.dpp.json", "--frame", "{CASE}/frame.dpp.json", "--artifacts", "{CASE}/art"]' \
  '{"exit": 0, "valid": true, "kind": "counterfactual"}'

# --- 06 valid-redaction ---
MKD 06-valid-redaction
printf 'log bytes' > "$DIR/art/test_log.txt"
"$DPP" sign --frame "$DIR/frame.dpp.json" \
  --select "$DIR/art/P1.diff" \
  --reject "$DIR/art/P2.diff" --reason "Secret why." \
  --key "$DIR/da.key" --conceal "rejections[0].reason" \
  --salts-out "$DIR/salts.json" --redaction-out "$DIR/redaction.dpp.json" \
  --output "$DIR/decision.dpp.json" > /dev/null 2>&1
rm -f "$DIR/salts.json"
emit "06-valid-redaction" \
  '["verify", "{CASE}/redaction.dpp.json", "--kind", "redaction", "--decision", "{CASE}/decision.dpp.json", "--frame", "{CASE}/frame.dpp.json", "--artifacts", "{CASE}/art"]' \
  '{"exit": 0, "valid": true, "kind": "redaction"}'

# --- 07 valid-witness ---
MKD 07-valid-witness
"$DPP" transparency anchor --log "$DIR/log.jsonl" \
  --hash "sha256:a100000000000000000000000000000000000000000000000000000000000000" \
  --kind decision --timestamp 1 > /dev/null
"$DPP" keygen --output "$DIR/w.key" --seed-hex "$(python3 -c "print('c7'*32)")" > /dev/null
"$DPP" witness-cosign --log "$DIR/log.jsonl" --key "$DIR/w.key" \
  --timestamp 1760000004 --output "$DIR/witness.dpp.json" > /dev/null 2>&1
emit "07-valid-witness" \
  '["verify", "{CASE}/witness.dpp.json", "--kind", "witness", "--log", "{CASE}/log.jsonl"]' \
  '{"exit": 0, "valid": true, "kind": "witness"}'

# --- 08 policy-pass ---
MKD 08-policy-pass
SIGN_FULL "$DIR"
printf '{"policy_version":"dpp-policy/1.0","max_unresolved":0}' > "$DIR/policy.json"
emit "08-policy-pass" \
  '["policy", "--decision", "{CASE}/decision.dpp.json", "--frame", "{CASE}/frame.dpp.json", "--artifacts", "{CASE}/art", "--policy", "{CASE}/policy.json"]' \
  '{"exit": 0, "valid": true}'

# --- 09 policy-violation ---
MKD 09-policy-violation
"$DPP" sign --frame "$DIR/frame.dpp.json" \
  --select "$DIR/art/P1.diff" \
  --unresolved "$DIR/art/P2.diff" \
  --key "$DIR/da.key" --output "$DIR/decision.dpp.json" > /dev/null 2>&1
printf '{"policy_version":"dpp-policy/1.0","max_unresolved":0}' > "$DIR/policy.json"
emit "09-policy-violation" \
  '["policy", "--decision", "{CASE}/decision.dpp.json", "--frame", "{CASE}/frame.dpp.json", "--artifacts", "{CASE}/art", "--policy", "{CASE}/policy.json"]' \
  '{"exit": 3, "valid": true}'

# --- 10 unresolved-warns ---
MKD 10-unresolved-warns
"$DPP" sign --frame "$DIR/frame.dpp.json" \
  --select "$DIR/art/P1.diff" \
  --unresolved "$DIR/art/P2.diff" \
  --key "$DIR/da.key" --output "$DIR/decision.dpp.json" > /dev/null 2>&1
emit "10-unresolved-warns" \
  '["verify", "{CASE}/decision.dpp.json", "--kind", "decision", "--frame", "{CASE}/frame.dpp.json", "--artifacts", "{CASE}/art"]' \
  '{"exit": 0, "valid": true, "kind": "decision", "counts": {"candidates": 2, "selected": 1, "rejected": 0, "unresolved": 1}, "warnings": ["unresolved"]}'

# --- 11 tampered-signature ---
MKD 11-tampered-signature
SIGN_FULL "$DIR"
python3 - "$DIR/decision.dpp.json" <<'EOF'
import json,sys
p=sys.argv[1]
env=json.load(open(p))
env["signatures"][0]["sig"]="QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQQ=="
json.dump(env,open(p,"w"))
EOF
emit "11-tampered-signature" \
  '["verify", "{CASE}/decision.dpp.json", "--kind", "decision", "--frame", "{CASE}/frame.dpp.json", "--artifacts", "{CASE}/art"]' \
  '{"exit": 1, "valid": false}'

# --- 12 accounting-hole ---
# A decision verified against a frame with an extra candidate: the extra
# candidate is missing from all status buckets.
MKD 12-accounting-hole
printf 'patch three' > "$DIR/art/P3.diff"
"$DPP" frame --policy "$DIR/art/policy.md" \
  --candidate "$DIR/art/P1.diff" --candidate "$DIR/art/P2.diff" --candidate "$DIR/art/P3.diff" \
  --key "$DIR/fa.key" --timestamp 1760000000 --output "$DIR/bigframe.dpp.json" > /dev/null 2>&1
SIGN_FULL "$DIR"
emit "12-accounting-hole" \
  '["verify", "{CASE}/decision.dpp.json", "--kind", "decision", "--frame", "{CASE}/bigframe.dpp.json", "--artifacts", "{CASE}/art"]' \
  '{"exit": 1, "valid": false}'

# --- 13 missing-parent ---
# Root references a parent that is never supplied.
MKD 13-missing-parent
"$DPP" sign --frame "$DIR/frame.dpp.json" \
  --select "$DIR/art/P1.diff" \
  --reject "$DIR/art/P2.diff" --reason "r" \
  --key "$DIR/da.key" --output "$DIR/child.dpp.json" > /dev/null 2>&1
"$DPP" sign --frame "$DIR/frame.dpp.json" \
  --parent-decision "$DIR/child.dpp.json" \
  --select "$DIR/art/P1.diff" \
  --reject "$DIR/art/P2.diff" --reason "r" \
  --key "$DIR/da.key" --output "$DIR/decision.dpp.json" > /dev/null 2>&1
emit "13-missing-parent" \
  '["verify", "{CASE}/decision.dpp.json", "--kind", "decision", "--frame", "{CASE}/frame.dpp.json", "--artifacts", "{CASE}/art"]' \
  '{"exit": 1, "valid": false}'

# --- 14 kind-mismatch ---
MKD 14-kind-mismatch
emit "14-kind-mismatch" \
  '["verify", "{CASE}/frame.dpp.json", "--kind", "decision", "--frame", "{CASE}/frame.dpp.json"]' \
  '{"exit": 2}'

# --- 15 missing-kind ---
MKD 15-missing-kind
emit "15-missing-kind" \
  '["verify", "{CASE}/frame.dpp.json"]' \
  '{"exit": 2}'

# --- 16 dangling-reason ---
MKD 16-dangling-reason
emit "16-dangling-reason" \
  '["sign", "--frame", "f.json", "--select", "P1", "--reason", "x", "--key", "k", "--output", "o"]' \
  '{"exit": 2}'

# --- 17 transparency-inclusion ---
MKD 17-transparency-inclusion
SIGN_FULL "$DIR"
read DH FH <<< "$(python3 - "$DIR" <<'EOF'
import json,subprocess,sys,os
d=sys.argv[1]
bpp=os.environ.get("DPP", "./target/debug/dpp")
out=subprocess.run([bpp, "verify", d+"/decision.dpp.json", "--kind", "decision",
                    "--frame", d+"/frame.dpp.json", "--artifacts", d+"/art",
                    "--format", "json"],
                   capture_output=True, text=True)
rep=json.loads(out.stdout)
print(rep["decision_hash"], rep["frame_hash"])
EOF
)"
for H in $DH $FH; do
  "$DPP" transparency anchor --log "$DIR/log.jsonl" --hash "$H" --kind decision --timestamp 1 > /dev/null
done
printf '{"policy_version":"dpp-policy/1.0","max_unresolved":0}' > "$DIR/policy.json"
emit "17-transparency-inclusion-norule" \
  '["verify", "{CASE}/decision.dpp.json", "--kind", "decision", "--frame", "{CASE}/frame.dpp.json", "--artifacts", "{CASE}/art"]' \
  '{"exit": 0, "valid": true, "kind": "decision"}'

# --- 18 consistency ---
MKD 18-consistency
"$DPP" transparency anchor --log "$DIR/log.jsonl" \
  --hash "sha256:b200000000000000000000000000000000000000000000000000000000000000" \
  --kind decision --timestamp 1 > /dev/null
"$DPP" transparency anchor --log "$DIR/log.jsonl" \
  --hash "sha256:c300000000000000000000000000000000000000000000000000000000000000" \
  --kind decision --timestamp 2 > /dev/null
R2=$(mktemp -d)
"$DPP" transparency anchor --log "$R2/log.jsonl" \
  --hash "sha256:b200000000000000000000000000000000000000000000000000000000000000" \
  --kind decision --timestamp 1 > /dev/null
OLDROOT=$("$DPP" transparency root --log "$R2/log.jsonl" | awk '{print $2}')
rm -rf "$R2"
"$DPP" transparency consistency --log "$DIR/log.jsonl" \
  --old-root "$OLDROOT" --old-size 1 \
  --output "$DIR/cproof.json" > /dev/null 2>&1
emit "18-consistency" \
  "[\"transparency\", \"consistency\", \"--log\", \"{CASE}/log.jsonl\", \"--old-root\", \"$OLDROOT\", \"--old-size\", \"1\", \"--proof\", \"{CASE}/cproof.json\"]" \
  '{"exit": 0}'

echo "" >> "$MANIFEST_TMP"
echo "]" >> "$MANIFEST_TMP"
python3 -c "import json;json.load(open('$MANIFEST_TMP'))"
mv "$MANIFEST_TMP" "$OUT/manifest.json"
echo "conformance fixtures generated: $(ls "$OUT" | wc -l) cases"
