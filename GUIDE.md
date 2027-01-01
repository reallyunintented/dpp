# DPP User Guide

A practical how-to for the DPP/1.2 reference implementation (`dpp`).
For protocol rationale see `README.md`; for normative rules see `SPEC.md`.

DPP answers one narrow question:

> What decision state did this actor cryptographically commit to,
> relative to a signed bounded Frame?

It does **not** prove correctness, truthfulness, Frame completeness,
causality, or authorization. Keep the [Frame-origin limitation](#8-frame-origin-read-this) in mind before designing around DPP.

---

## 1. Install

Prerequisites: Rust toolchain 1.98.1 (`rust-toolchain.toml` pins it).
Dependencies are vendored, so a clean checkout builds with no network:

```bash
cargo build --offline
./target/debug/dpp --help
```

Install the binary onto `PATH`:

```bash
cargo install --offline --path .
dpp --help
```

Tagged releases (`v*`) also ship a Linux binary with `SHA256SUMS` plus a
DPP frame/decision build receipt over the binary — verify with
`dpp verify release-decision.dpp.json --kind decision --frame
release-frame.dpp.json --artifacts .` (the receipt attests *that CI built
those bytes*, under an ephemeral key — not any authority).

Implementing DPP elsewhere? `fixtures/conformance/` is the machine-readable
contract: per-case inputs plus expected exit/verdict/counts. See its
README for the stability promise (message strings and internal categories
are explicitly unstable — don't assert on them).

Shell completions live in `completions/{bash,zsh,fish}/`, man pages in
`man/`. Both are generated (`cargo run --offline --example gen_shell`);
note `dpp sign` has no generated page — it documents itself via
`dpp sign --help` (ordered grammar, see §5).

The binary is `dpp` with subcommands `keygen`, `frame`, `sign` (`dpp sign`
has its own ordered grammar — see §5), `approve`, `verify`, `policy`,
`transparency`, `witness-cosign`, `frame-propose`, `frame-sign`, `endorse`,
and `disclose`.

---

## 2. Concepts in five minutes

- **Frame** — a signed commitment to a *candidate universe*: the exact set of
  files under consideration, identified by SHA-256 digests (`policy_hash`,
  `input_set`, `candidate_set`), plus a timestamp and an authority identity.
- **Decision** — a signed resolution of one Frame: exactly one candidate
  `selected`, the rest each `rejected` (with a reason, optional evidence) or
  explicitly `unresolved`. Optionally links parent decisions.
- **Approval** — an optional signed `approved`/`rejected` verdict on one
  exact Decision hash.
- **Identity** — offline Ed25519 `did:key` (e.g. `did:key:z6Mk…`). No network,
  no registry. The actor `type` (`human`/`ai`/`system`) is descriptive only.
- **Digests, not paths** — predicates contain `sha256:<hex>` digests only.
  Filenames are never serialized. Two files with identical bytes are the same
  candidate.

---

## 3. Tutorial: your first signed decision

Work in a scratch directory with three files:

```bash
mkdir -p demo/art && cd demo
printf 'policy v1' > art/policy.md
printf 'patch one' > art/P1.diff
printf 'patch two' > art/P2.diff
```

### 3.1 Generate keys

```bash
dpp keygen --output frame_authority.key --type ed25519
# prints: did:key:z6Mk…  (this identity will appear in the Frame)

dpp keygen --output decision_actor.key --type ed25519
```

Keys are PKCS#8 PEM, written with owner-only (`0600`) permissions.
Loading refuses group/other-readable key files — `chmod 600` them if you
moved them around. Deterministic fixture keys: add
`--seed-hex <64-hex-chars>`. Encrypted keys: add `--encrypt` (prompts with
echo disabled; see §15).

### 3.2 Create the Frame

```bash
dpp frame \
  --policy art/policy.md \
  --candidate art/P1.diff \
  --candidate art/P2.diff \
  --key frame_authority.key \
  --authority-type system \
  --output frame.dpp.json
# [OK] frame signed: sha256:<frame-hash>
```

Rules that bite beginners:

- Every `--policy`/`--input`/`--candidate` must be a **regular, non-symlink
  file**. Symlinks are refused.
- At least one `--candidate` is required.
- Repeating the same candidate path is an error, as are two different paths
  with identical bytes (content-addressed identity would collapse them).
- Duplicate input digests are rejected.
- Order doesn't matter: sets are sorted before hashing, so reordered flags
  produce byte-identical output (try it).

### 3.3 Sign a Decision

```bash
dpp sign \
  --frame frame.dpp.json \
  --select art/P1.diff \
  --reject art/P2.diff --reason "Test T2 failed." \
  --key decision_actor.key \
  --actor-type ai \
  --output decision.dpp.json
# [OK] decision signed: sha256:<decision-hash>
```

Accounting is **exhaustive**: every Frame candidate must land in exactly one
of `selected` / `rejected` / `unresolved`. With two candidates, selecting one
and rejecting the other covers the universe. A third candidate would need an
explicit `--reject` or `--unresolved` — omitting it is an error, not a
default. (`--select` appears once; `--reject`/`--unresolved` repeat.)

The `--reject … --reason … [--evidence …]` **order matters**: each `--reject`
opens a record that its `--reason` (exactly one, required) and `--evidence`
files attach to. `--evidence` must immediately follow its `--reason`.
Dangling flags are usage errors (exit 2). Full grammar in §5.

### 3.4 Verify it

```bash
dpp verify decision.dpp.json \
  --kind decision \
  --frame frame.dpp.json \
  --artifacts art
```

`--kind` is mandatory and must agree with the file's authenticated type.
On success you get the `[OK]` chain, candidate counts, and:

```text
[PASS] DPP Decision Attestation is authentic and internally consistent.
```

`--artifacts art` makes the directory a **closed set**: every digest referenced
by the decision (and its frame) must be present. Without it you get
structural verification plus
`[WARN] No --artifacts supplied; artifact availability not asserted.`
Extra files in the directory are fine — they warn with a count and are
ignored. Symlinks, hidden files, and subdirectories are skipped, not indexed.

Exit codes: `0` valid · `1` verification failure · `2` malformed input, usage
error, or resource-limit refusal.

---

## 4. Evidence and unresolved

Attach committed evidence to a rejection:

```bash
printf 'T2 output' > art/test_log.txt

dpp sign \
  --frame frame.dpp.json \
  --select art/P1.diff \
  --reject art/P2.diff --reason "Test T2 failed." --evidence art/test_log.txt \
  --key decision_actor.key \
  --output decision.dpp.json
```

Verification with `--artifacts art` now also checks `test_log.txt`'s bytes
against the committed digest. Same filename with different bytes fails.
A rejection with no `--evidence` is a *signed assertion without committed
artifact* — valid, but the verifier will never call it evidence-backed.

Mark candidates you are not judging:

```bash
dpp sign \
  --frame frame.dpp.json \
  --select art/P1.diff \
  --unresolved art/P2.diff --note "Deferred to security review." \
  --key decision_actor.key \
  --output decision.dpp.json
```

This verifies cleanly (`unresolved` ≠ `rejected`) with a warning that one
candidate carries no evaluation/rejection claim. High unresolved counts are a
policy concern for *your* tooling, not a cryptographic failure.

> The v1.2 CLI has no flags for `evaluations` or `execution_context`. Those
> wire-format fields are emitted programmatically (see
> `examples/eval_decision.rs`, used by the multi-agent demo).

---

## 5. The `dpp sign` grammar (read before scripting)

`dpp sign` is order-sensitive:

```text
dpp sign --frame <file> --select <path>
  [--reject <path> --reason <text> [--evidence <path> ...]]
  [--unresolved <path> [--note <text>]]
  [--parent-decision <file> ...] [--parent <file> ...]
  [--frame-context <file> ...] [--artifacts <dir>]
  --key <file> [--actor-type ai|human|system] [--timestamp <u>]
  --output <file>
```

- `--frame` is singular and required: the Frame this Decision binds to.
- `--parent-decision <file>` **creates** a parent reference (hash recorded in
  the new predicate). Repeatable.
- `--parent <file>` only **supplies** material to verify already-referenced
  parents. It never creates a reference. (Same split exists at verify time:
  `--frame-context` supplies ancestor Frames.)
- `--timestamp` on `sign` is accepted but **never serialized** (decisions
  carry no timestamp); it exists for reproducible diagnostics.
- Every `--reject` needs exactly one `--reason`; `--evidence` must directly
  follow its `--reason`; `--note` must directly follow its `--unresolved`.

Before signing, `dpp sign` **fully re-verifies** the Frame and every declared
parent (recursively, at full depth). If a dependency doesn't verify, nothing
is signed.

---

## 6. Approvals: human sign-off on a Decision

```bash
dpp keygen --output approver.key --type ed25519

dpp approve \
  --decision decision.dpp.json \
  --frame frame.dpp.json \
  --artifacts art \
  --result approved \
  --reason "Reviewed orchestrated outcome." \
  --key approver.key \
  --actor-type human \
  --output approval.dpp.json

dpp verify approval.dpp.json \
  --kind approval \
  --decision decision.dpp.json \
  --frame frame.dpp.json \
  --artifacts art
```

Approval verifies the whole referenced Decision graph first, then binds to
the exact Decision hash. It proves the approver signed *that result for that
hash* — not that they read the evidence, understood it, or were authorized.

---

## 7. Multi-agent pattern: parent decisions

Sub-agent decisions become provenance inputs to an orchestrator decision:

```bash
# D1..D3 each bind the same shared frame (or their own frames)
dpp sign --frame frame.dpp.json --select art/P1.diff \
  --reject art/P2.diff --reason "Out of scope." \
  --key research.key --output d1.dpp.json
# ... d2.dpp.json, d3.dpp.json ...

# D4 consumes them as parents
dpp sign --frame frame.dpp.json \
  --parent-decision d1.dpp.json \
  --parent-decision d2.dpp.json \
  --parent-decision d3.dpp.json \
  --select art/P1.diff \
  --reject art/P2.diff --reason "Per test agent: T2 failed." --evidence art/test_log.txt \
  --key orchestrator.key \
  --output d4.dpp.json

dpp verify d4.dpp.json --kind decision \
  --frame frame.dpp.json \
  --parent d1.dpp.json --parent d2.dpp.json --parent d3.dpp.json \
  --artifacts art
```

Every parent is verified with the **same** rules as the root (signature,
Frame binding, accounting, evidence, and its own parents). Missing parents,
missing parent Frames, or cycles fail. Supplied-but-unreferenced files warn
and are ignored. Parent links are provenance, not authority: DPP has no
voting, quorum, or trust weights — the orchestrator decides what parents mean.

A complete runnable version (research/test/security → orchestrator →
approval, with programmatic `evaluations` on the test agent) lives in
`examples/orchestrated-agent/run.sh`; golden outputs are in
`fixtures/multi-agent/`.

---

## 8. Policy gates: `dpp policy`

Verification answers "is this attestation authentic?" — organizational
acceptance ("zero unresolved?", "evidence on every rejection?", "human
sign-off?") belongs to a separate command layered above it:

```bash
cat > policy.json <<'JSON'
{"policy_version": "dpp-policy/1.0",
 "max_unresolved": 0,
 "require_evidence_for_rejections": true,
 "require_human_approval": true}
JSON

dpp policy \
  --decision decision.dpp.json \
  --frame frame.dpp.json \
  --artifacts art \
  --policy policy.json \
  --approval approval.dpp.json
```

How it works: the decision graph is fully verified first (failures propagate
unchanged: exit 1 crypto failure, exit 2 usage). Only then are the three
rules evaluated — any violation is **exit 3** with `[POLICY-FAIL]` lines
(`--format json` emits a versioned `dpp-policy-report/1.0` summary). Each
rule is optional; an absent rule is unchecked:

- `max_unresolved` — unresolved count must not exceed it.
- `require_evidence_for_rejections` — every rejection must carry evidence.
- `require_human_approval` — `--approval` must be supplied and must itself
  verify with `result: approved` by a `human` actor (binary rule: missing,
  invalid, non-approved, or non-human approval all violate).

The policy command never relaxes verification: cryptographically invalid
input never reaches rule evaluation.

### Anchored graphs (`dpp-policy/1.3`)

```bash
cat > anchored.json <<'JSON'
{"policy_version": "dpp-policy/1.3",
 "require_transparency_inclusion": true}
JSON

dpp policy --decision d4.dpp.json --frame frame.dpp.json \
  --parent d1.dpp.json --artifacts art --policy anchored.json \
  --transparency-log audit-log.jsonl
```

The decision hash, its frame hash, and every transitively referenced parent
and parent-frame hash must each appear in the supplied log — one
`transparency-inclusion-missing` violation per absent hash. No log supplied
is itself a violation (the policy demands evidence you didn't bring), not a
usage error. What it proves: each hash existed in *that log file* — nothing
about log integrity or who anchored what.

### Trust: who may speak (`dpp-policy/1.1`)

Quality gates ask *what* is acceptable; trust rules ask *who* is acceptable.
The wire format carries no roles, so roles are bound in the policy file and
matched against actors in the verified graph:

```bash
cat > trust.json <<'JSON'
{"policy_version": "dpp-policy/1.1",
 "authorized_frame_authorities": ["did:key:z6Mk…"],
 "authorized_decision_actors": ["did:key:z6Mk…"],
 "authorized_parent_actors": ["did:key:z6Mk…"],
 "roles": {"security": ["did:key:z6Mk…"]},
 "required_roles": ["security"],
 "approval_quorum": {"count": 2, "actor_type": "human"}}
JSON

dpp policy --decision d4.dpp.json --frame frame.dpp.json \
  --parent d1.dpp.json --parent d2.dpp.json \
  --artifacts art --policy trust.json \
  --approval appr1.dpp.json --approval appr2.dpp.json
```

- `authorized_*` lists check the bound frame's authority, the root decision
  actor, and **every transitively referenced parent actor** (by content hash;
  supplied-but-unreferenced files never count).
- `required_roles` need one member DID each among parent and approval actors.
- `approval_quorum` counts **distinct approver DIDs** (one actor signing
  twice counts once); every counted approval must verify, be `approved`, and
  match `actor_type` when given. `--approval` is repeatable.
- `dpp-policy/1.0` files keep working unchanged; trust fields under `1.0`
  are a parse error. A committed example is
  `fixtures/policy/trust-strict.json`, evaluated against the multi-agent
  goldens in CI.

### Threshold agreement (`dpp-policy/1.2`)

Independent agreement on the *universe* (not just the decision) is exhibited
by frame endorsements and enforced by quorum:

```bash
dpp endorse --frame frame.dpp.json --artifacts art \
  --statement "CI enumerated the universe." \
  --key endorser1.key --output end1.dpp.json
# ... endorser2 likewise ...

cat > quorum.json <<'JSON'
{"policy_version": "dpp-policy/1.2",
 "endorsement_quorum": {"count": 2,
   "authorized_endorsers": ["did:key:z6Mk…", "did:key:z6Mk…"]}}
JSON

dpp policy --decision d4.dpp.json --frame frame.dpp.json \
  --parent d1.dpp.json --artifacts art --policy quorum.json \
  --endorsement end1.dpp.json --endorsement end2.dpp.json
```

- Each endorsement fully verifies against the bound frame (failures close
  the run with exit 1 — including endorsements bound to a *different*
  frame, which is treated as operator error, never silently skipped).
- Counting is over **distinct endorser DIDs**; self-endorsements (endorser
  == frame authority) verify but never count — otherwise the threshold is
  theater. `authorized_endorsers` is optional; absent means any verified
  endorser counts. A committed example is
  `fixtures/policy/quorum-strict.json` with golden endorsements
  `endorse-1/2.dpp.json`.

### Witness quorum (`dpp-policy/1.5`)

Threshold agreement over *sightings*: at least two witnesses must have seen
the *same* log state.

```bash
dpp witness-cosign --log audit-log.jsonl --key wit1.key --output w1.dpp.json
# ... wit2 likewise ...

cat > wquorum.json <<'JSON'
{"policy_version": "dpp-policy/1.5",
 "witness_quorum": {"count": 2,
   "authorized_witnesses": ["did:key:z6Mk…", "did:key:z6Mk…"]}}
JSON

dpp policy --decision d4.dpp.json --frame frame.dpp.json \
  --parent d1.dpp.json --artifacts art --policy wquorum.json \
  --transparency-log audit-log.jsonl \
  --witness w1.dpp.json --witness w2.dpp.json
```

- Every witness fully verifies against the supplied log first: stale roots,
  wrong sizes, and cross-log replays fail closed (exit 1).
- Counting is over distinct witness DIDs **per identical
  `(log-id, root, size)` state**: two valid witnesses of *different* roots
  prove nothing jointly. No log supplied (or no witnesses) with the rule
  set is a violation, not a usage error. A committed example is
  `fixtures/policy/witness-quorum-strict.json` with golden witnesses
  `witness-1/2.dpp.json`.

## 9. Transparency log: `dpp transparency`

An optional local append-only log that timestamps *which content hashes
existed at which positions*, with Merkle inclusion proofs:

```bash
dpp transparency anchor --log log.jsonl --attestation decision.dpp.json
# [OK] anchored sha256:<…> at index 0

dpp transparency prove --log log.jsonl --hash sha256:<…> --output proof.json
dpp transparency verify --log log.jsonl --hash sha256:<…> --proof proof.json
dpp transparency root --log log.jsonl
# root sha256:<…> size 3
```

- Anchoring requires a *parseable* envelope but deliberately not a *valid*
  one: timestamping a claim and judging it are separate operations.
  Approvals carry no content hash — anchor the decision instead. You can
  also anchor a raw hash (`--hash sha256:… --kind frame|decision`).
- Proofs bind to a tree size: after further appends, regenerate the proof;
  stale proofs fail. Exit codes: `0` included · `1` not-included or
  proof-invalid · `2` usage/malformed.
- **Trust model, stated plainly:** the log gives tamper-evidence *against a
  pinned root or proof*, plus ordering. A log checked only against itself
  cannot detect a value-level rewrite (the rewritten file is self-consistent)
  — keep proofs/roots somewhere the log operator cannot rewrite, or this is
  just an ordered notebook. File integrity remains the operator's job.

### Consistency: proving history only grew

```bash
dpp transparency consistency --log log.jsonl \
  --old-root sha256:<…> --old-size 3 --output cproof.json
dpp transparency consistency --log log.jsonl \
  --old-root sha256:<…> --old-size 3 --proof cproof.json
```

Without `--proof` the command emits a proof (after validating the old root
against the log prefix — a wrong old root fails instead of proving a lie);
with `--proof` it verifies. Proofs bind exact sizes: after further appends,
regenerate. Any fork, rewrite, or truncation of the first `old_size`
entries fails verification.

### Witnesses: signed sightings of a log state

```bash
dpp witness-cosign --log log.jsonl --key witness.key \
  --statement "Quarterly cosign." --output w.dpp.json

dpp verify w.dpp.json --kind witness --log log.jsonl
```

The witness binds a genesis-derived log-id, the root, and the size — so a
stale root, a wrong size, or a replay against another log all fail closed.
Witnesses say nothing about entry *validity*. Several witnesses = several
attestations; quorum over them is policy's business, not the log's.

## 10. External authorities: propose, sign, countersign

A frame authority never shares its private key. Instead, a keyless proposer
emits the exact predicate bytes for a named DID, and the authority signs
them elsewhere:

```bash
# Proposer (no keys): the candidate universe, addressed to an authority
dpp frame-propose --policy policy.md --candidate P1.diff \
  --authority-did did:key:z6Mk… --authority-type system \
  --output manifest.json

# Authority (holds the key): sign, optionally re-hashing every digest
dpp frame-sign --manifest manifest.json --key authority.key \
  --artifacts ./artifacts --output frame.dpp.json
```

`frame-sign` refuses a key that doesn't derive to the manifest's requested
DID (exit 2). With `--artifacts`, every digest is re-hashed and compared
before signing — a substituted manifest fails closed (exit 1) and nothing
is signed. Without it, signing proceeds with an explicit warning that
digests were taken on trust (remote authorities often lack the files).

Independence is exhibited by countersignature: a second system signs
agreement with the exact frame hash:

```bash
dpp endorse --frame frame.dpp.json --artifacts ./artifacts \
  --statement "CI run #4417 enumerated the universe." \
  --key endorser.key --output endorsement.dpp.json

dpp verify endorsement.dpp.json --kind endorsement --frame frame.dpp.json
```

Endorsement proves the endorser signed *agreement with that hash* — never
that two operators hold the keys, that the universe was recomputed, or that
it is complete. Self-endorsement (endorser == authority) warns as vacuous.
A worked three-DID example (propose → sign → countersign) is covered by
`tests/authority.rs` with goldens in `fixtures/authority/`.

## 11. Counterfactuals: signed alternate executions

A counterfactual is a signed claim of the form *"had `operation` run
against `candidate`, it would have produced `result`"*, bound to one exact
Decision. Emission is **programmatic-only** — no CLI command or flag
produces counterfactuals (a deliberate ban, SPEC §45/§49); the sanctioned
path is the library (`CounterfactualInput` + `build_counterfactual`) as
demonstrated by `examples/counterfactual.rs` (run from the repo checkout,
so the offline build configuration applies):

```bash
cd /path/to/dpp && cargo run --offline --example counterfactual -- \
  --key /path/to/cf.key --decision /path/to/decision.dpp.json \
  --candidate /path/to/art/P2.diff --operation test_suite \
  --result /path/to/art/test_report.txt \
  --note "Would have failed on the ABA race." \
  --output /path/to/cf.dpp.json

dpp verify cf.dpp.json --kind counterfactual \
  --decision decision.dpp.json --frame frame.dpp.json \
  --artifacts art
```

Verification fully verifies the referenced decision graph first, then binds
the hash, checks the premise candidate belongs to the bound Frame, and
resolves `result` under `--artifacts`. A counterfactual never satisfies
accounting and never moves a candidate between buckets.

**Causality warning:** a verified counterfactual proves only that the claim
was signed. It is not evidence for the rejection, not a causal proof, and
implementations must never present it as either.

## 12. Selective disclosure: hide fields, prove statements

Sometimes the decision must verify publicly while reasons stay private.
Concealment is declared **at signing** over a closed field list
(`rejections[i].reason`, `unresolved[i].note`, `evaluations[i].operation`,
`execution_context.model_id`):

```bash
dpp sign --frame frame.dpp.json --select art/P1.diff \
  --reject art/P2.diff --reason "Vendor embargo details." \
  --key actor.key --output decision.dpp.json \
  --conceal 'rejections[0].reason' \
  --salts-out salts.json --redaction-out redaction.dpp.json
```

This signs the decision normally and additionally emits a `redaction/v1`
attestation committing to `SHA256(salt ‖ value)` plus a Pedersen
commitment per field. `salts.json` holds salts *and* blinding factors —
treat it like a private key (`0600`, never shared wholesale, never
committed). A wrong key, a dangling field path, or a substituted manifest
digest refuses to sign.

The holder exhibits a chosen subset and optionally proves zero-knowledge
statements (Schnorr openings, cross-attestation DLEQ equality — e.g.
linking one hidden reason across a pruned parent graph):

```bash
dpp disclose --redaction redaction.dpp.json --salts salts.json \
  --decision decision.dpp.json \
  --reveal 'rejections[0].reason' \
  --prove-open 'rejections[0].reason' \
  --output package.json

dpp verify package.json --kind disclosure \
  --decision decision.dpp.json --frame frame.dpp.json \
  --artifacts art
```

Disclosing nothing is valid (the package then proves only the redaction
attestation). Cross-graph linkage adds `--linked red2.dpp.json
--linked-salts s2.json --linked-decision d2.dpp.json` with
`--dleq 'rejections[0].reason=<decision-hash>/rejections[0].reason'`;
linked redactions verify standalone (signature, binding) without their
decision graphs — that is the pruning point. The report names who signed each
linked redaction; check that DID yourself, because nothing ties it to the
linked decision's real actor.

Verification compares every revealed value with the decision you supply, and
only accepts a redaction signed by that decision's own actor.

**What the proofs buy — and don't.** An opening proof binds the prover to
*some* hidden content; a DLEQ proof binds two hidden contents as *equal*.
Neither reveals anything, and neither proves a hidden parent graph
verified, a result truthful, or anything causal. Salt reuse across fields,
low-entropy salts, or leaking `salts.json` destroys hiding completely —
tooling warns, discipline does the rest.

## 13. Revocation and freshness: compromise response

Signatures made by a compromised key stay mathematically valid forever —
revocation is a *policy* judgment, never a cryptographic one.

### Revoking

A revocation authority (typically an offline root named in policy) signs
the compromised DIDs:

```bash
dpp revoke --revoke did:key:z6Mk… --reason "Exfiltrated in INC-5520." \
  --key root.key --output rev-2026-09.dpp.json

dpp policy --decision d.dpp.json --frame f.dpp.json … \
  --policy p.json --revocation rev-2026-09.dpp.json
```

Policy (`dpp-policy/1.4`):

```json
{"policy_version": "dpp-policy/1.4",
 "revocation_authorities": ["did:key:z6Mk…root…"],
 "max_anchor_depth": 1000,
 "require_transparency_inclusion": true}
```

- Only lists from **listed** authorities count; others are ignored (not
  errors). Multiple files union by DID. Revocations are monotonic — no
  expiry, no un-revoke.
- Every DID in the verified graph is checked: frame authority, decision
  actor, transitive parents, approvers, counted endorsers. Hits yield
  `revoked-actor` naming the DID (exit 3).
- Self-revocation by the compromised key is meaningless and doesn't exist
  as a mechanism. A forged or broken list fails closed (exit 1).

### Freshness without trusted time

`max_anchor_depth` counts *positions*, never timestamps: the root
decision's anchor must be within the last N log entries
(`log_size - index <= N`). Backdating a position requires rewriting
history, which consistency proofs detect. No wall-clock `max_age` exists
anywhere — asserted timestamps can't honestly support expiry. The rule
needs the same `--transparency-log`; a missing log is a violation
(`stale-anchor`), not a usage error. Only the root anchor is depth-checked;
old-but-valid ancestors are covered by inclusion, not depth.

### Compromise runbook

1. Confirm scope: which DIDs, which attestations they signed.
2. Authority signs a revocation list (reason + incident reference).
3. Distribute the list to every verifier deployment (it travels as a file,
   like keys — freshness of revocation *data* is your distribution
   problem; say so in your incident notes).
4. Rotate: generate a new DID, update every authorized list, anchor the new
   DID's first appearance for first-seen evidence.
5. Remember: old attestations remain valid history. Revocation is not
   erasure — never present it as such.

## 14. Frame-origin — read this

A signed Frame can omit candidates, and no verifier can detect that:

```text
actual universe:  A B C D
signed Frame:     A B C     <- verifier can only confirm THIS claim
```

DPP is strongest when something independent constrains the universe — a CI
system, fuzzer, solver, or workflow engine that enumerates candidates. If
your Frame authority is "whatever the agent felt like listing," DPP still
gives you tamper-evidence and accounting *relative to that list*, and nothing
more. Design your Frame-generation step as carefully as your verification
step.

---

## 15. Key management

| Form | Notes |
|---|---|
| Raw 32-byte seed file | Accepted on load. `0600` enforced. |
| Hex seed (64 chars) | Accepted on load; `--seed-hex` on keygen for fixtures. |
| PKCS#8 PEM, unencrypted | Default `keygen` output. |
| PKCS#8 PEM, encrypted | `keygen --encrypt`, or load: prompts on `/dev/tty` (no echo). |

Non-interactive fallback: `DPP_KEY_PASSPHRASE` (warns on every use, never
logged). Prefer the TTY prompt; treat the env var as CI-only.

There is no key rotation protocol: identities *are* keys, so rotation means a
new `did:key` appearing as a new actor. Authorize actor lists in your own
policy layer above the verifier.

---

## 16. Machine-readable output

```bash
dpp verify decision.dpp.json --kind decision --frame frame.dpp.json \
  --artifacts art --format json
# stdout: {"report_version": "dpp-report/1.0", "valid": true, ...}
# stderr: human-readable diagnostics (stdout stays empty in text mode)
```

The JSON report follows `schema/verification-report.json` (`dpp-report/1.0`).
Warnings never flip `valid`. Fields that don't apply (`counts` for frames,
`frame_hash` for approvals…) are omitted, not nulled.

---

## 17. Troubleshooting

| Symptom | Likely cause |
|---|---|
| `key file … must be owner-only` | `chmod 600` the key file. |
| `refusing symlink` / `not a regular file` | Pass real files; DPP hashes raw bytes and never follows links. |
| `dangling --reason/--evidence/--note` (exit 2) | Scoping order wrong — see §5. |
| `predicateType … does not match --kind` (exit 2) | Wrong `--kind` for the file (e.g. `--kind decision` on a frame). |
| `missing frame <hash>` (exit 1) | Supply the Frame via `--frame` (and ancestors via `--frame-context`). |
| `missing parent <hash>` (exit 1) | Supply the parent file via `--parent`. |
| `candidates missing from status buckets` (exit 1) | Every Frame candidate needs `--reject` or `--unresolved`. |
| `missing artifact <hash>` (exit 1) | `--artifacts` dir lacks a referenced file (or has same-name-different-bytes). |
| `signature verification failed` (exit 1) | File tampered, wrong key, or actor/key mismatch. |
| `payload is not RFC 8785 canonical` (exit 1) | Hand-edited JSON; re-sign instead of editing. |
| `duplicate property key` (exit 2) | Malformed JSON; signers must emit canonical bytes. |
| `resource limit exceeded` (exit 2) | >100 supplied attestations, >10 MiB envelope, oversized artifacts, or depth >100. Rebuild with raised limits (compile-time constants). |

General rule: **never hand-edit an attestation**. Rebuild and re-sign from
source files; verification is byte-strict by design.

---

## 18. Reproducibility

- `--timestamp <unix-seconds>` on `frame`/`approve` overrides wall-clock time
  for fixtures. (`sign` accepts it but never serializes it.)
- `--seed-hex` on `keygen` makes keys deterministic.
- With fixed keys, timestamps, and file bytes, envelopes are
  byte-reproducible — the committed fixtures prove it (see
  `examples/orchestrated-agent/run.sh`, which diffs fresh output against
  golden files byte-for-byte).

## 19. Property and fuzz testing

Beyond the hand-written suites, invariants are checked two ways:

- **proptest** (`tests/props.rs`, stable toolchain, runs in `cargo test`):
  JCS fixpoint/ordering, duplicate-scanner agreement, Merkle inclusion and
  consistency over random sizes, ZK proofs over random scalars, and
  no-panic parsing of every document type over arbitrary JSON and bytes.
  Tune with `PROPTEST_CASES=N` (default 256).
- **libFuzzer** (`fuzz/`, nightly + C++ toolchain required):
  `fuzz-canonical`, `fuzz-envelope`, `fuzz-policy`, `fuzz-proof` assert
  no-panic/no-hang over raw bytes, with committed seed corpora in
  `fuzz/corpus/`. Run `./scripts/fuzz-smoke.sh [seconds]` (default 60 per
  target; fuzzes temp copies so the committed corpus stays curated, fails
  only on new crash artifacts). CI runs the same script on ubuntu-latest.
  New crashes go to `fuzz/artifacts/` (gitignored) — minimize, fix, and add
  the regression as a unit test, not as corpus bloat.

## 20. Command quick reference

```bash
dpp keygen  --output <key> [--seed-hex <64hex>] [--type ed25519] [--encrypt]
dpp frame   --policy <f> [--input <f> ...] --candidate <f> ... --key <k>
            [--authority-type system|ai|human] [--timestamp <u>] --output <f>
dpp sign    # ordered grammar — see §5
dpp approve --decision <f> [--frame <f> ...] [--parent <f> ...]
            [--artifacts <dir>] --result approved|rejected [--reason <t>]
            --key <k> [--actor-type human|ai|system] [--timestamp <u>]
            --output <f>
dpp verify  <file> --kind frame|decision|approval [--frame <f> ...]
            [--frame-context <f> ...] [--parent <f> ...]
            [--decision <f>] [--artifacts <dir>] [--format text|json]
dpp policy  --decision <f> [--frame <f> ...] [--parent <f> ...]
            [--artifacts <dir>] --policy <f> [--approval <f> ...]
            [--format text|json]
dpp transparency anchor --log <f> (--attestation <f> | --hash <h> --kind ...)
dpp transparency prove --log <f> --hash <h> --output <f>
dpp transparency verify --log <f> --hash <h> [--proof <f>]
dpp transparency root --log <f>
dpp frame-propose --policy <f> [--input <f> ...] --candidate <f> ... \
            --authority-did <did> [--authority-type ...] [--timestamp <u>] \
            --output <f>
dpp frame-sign --manifest <f> --key <k> [--artifacts <dir>] --output <f>
dpp endorse --frame <f> [--artifacts <dir>] [--statement <t>] --key <k>
            [--endorser-type ...] [--timestamp <u>] --output <f>
dpp disclose --redaction <f> --salts <f> --decision <f>
            [--linked <f> --linked-salts <f> --linked-decision <f>]
            [--reveal <field> ...] [--prove-open <field> ...]
            [--dleq <A=B> ...] --output <f>
dpp revoke --revoke <did> ... [--reason <t>] --key <k>
            [--authority-type ...] [--timestamp <u>] --output <f>
```
