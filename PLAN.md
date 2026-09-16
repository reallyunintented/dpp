# DPP/1.2 — Reference Implementation Plan (Consolidated)

**Status:** Implementation-ready
**Target:** `/home/buntu/Desktop/projects/oc/auto/aiv` (empty workspace; init as `dpp/` repo root)
**Language:** Rust (stable), offline-first
**Build order:** verifier → signer → multi-agent fixture → adversarial suite
**License:** MIT
**Sources:** `SPEC(1).md` (frozen), `README (1).md`, plus two prior plans (merged and refined here)

---

## 0. How to read this document

- **§1 Executive summary** — the one-paragraph thesis.
- **§2 Resolved decisions** — 30 explicit choices that close ambiguities in the SPEC. These are load-bearing; if you change one, you are changing the protocol or the reference profile.
- **§3 Flagged relaxations** — six places where the two prior plans disagreed or were too strict; these are the resolutions.
- **§4 Repository layout.**
- **§5 Dependencies and vendoring.**
- **§6 Data model** (wire format).
- **§7 Module breakdown.**
- **§8 CLI contract.**
- **§9 Verification algorithm.**
- **§10 Canonicalization.**
- **§11 Crypto and identity.**
- **§12 Parent graph.**
- **§13 Schemas.**
- **§14 Fixtures and examples.**
- **§15 Phased build plan (with day estimates).**
- **§16 Test plan.**
- **§17 JCS conformance.**
- **§18 Multi-agent demo.**
- **§19 Risks.**
- **§20 Definition of Done.**
- **§21 Open points.**
- **§22 Immediate next actions.**

---

## 1. Executive summary

DPP/1.2 is a **decision-provenance semantics layer** for single-agent and multi-agent workflows. It records a decision against a **signed Bounded Decision Frame** and makes the resulting claim independently verifiable. It answers exactly one narrow question:

> What decision state did this actor cryptographically commit to, relative to a signed bounded Frame?

It does **not** prove correctness, truthfulness, genuine consideration, execution, human presence, causal necessity, fairness, authorization, or legal validity. The Frame-origin limitation (a signed Frame is not an objectively complete universe) is first-class and appears prominently in the README.

The cryptographic stack is deliberately borrowed, not invented:

```
DPP predicate
  → in-toto Statement v1
  → RFC 8785 JCS (+ DPP application ordering)
  → DSSE payload (UTF-8 canonical bytes, base64-encoded in envelope)
  → DSSE PAE
  → Ed25519 (did:key identity binding; SHA-256 content IDs)
```

The reference implementation is a Rust CLI (`dpp frame | sign | approve | verify`), plus an experimental pre-1.0 library, with strict JSON parsing, deterministic canonicalization, full-depth parent-DAG verification, closed-content-addressed artifact lookup, resource limits, and a adversarial suite covering every normative failure and invariance case in SPEC §35 plus reference-profile clarification cases.

---

## 2. Resolved implementation decisions

These decisions are part of this plan. They close ambiguities the SPEC left open. Do not silently change them.

1. **Target:** new Rust crate and `dpp` binary in the empty workspace.
2. **Scope:** full DPP/1.2 surface — Frame, Decision, Approval, CLI, experimental library API, recursive verification, fixtures, adversarial suite.
3. **Documents:** copy `SPEC(1).md → SPEC.md`, `README (1).md → README.md`. Preserve `/v1` semantics. Add a versioned "DPP/1.2 reference-profile clarifications" section documenting the decisions in this plan. Do not alter predicate semantics.
4. **License:** MIT.
5. **Toolchain:** current stable Rust. Record tested `rustc`/`cargo` versions in `README.md`.
6. **Dependencies:** use maintained crates for crypto, DSSE, RFC 8785, strict JSON, base64, CLI, and did:key. Commit `Cargo.lock`. Vendor dependencies under `vendor/` for offline clean-checkout builds. Do not implement custom primitives, PAE, DSSE, canonical JSON, or did:key codecs.
7. **Identity:** strict offline Ed25519 `did:key` only — multicodec `0xed01`, 32-byte pubkey, multibase base58btc `z…`. No network resolution. No other DID methods or key types.
8. **Private keys:** raw 32-byte Ed25519 seeds and Ed25519 PKCS#8 PEM (encrypted or unencrypted). Reject unrelated algorithms, malformed keys, and unsafe file permissions. On Unix, key files MUST be owner-only (`0600` or stricter). Passphrases are read from a no-echo TTY prompt, with `DPP_KEY_PASSPHRASE` as an explicitly documented non-interactive fallback. Never log passphrase material.
9. **CLI file arguments:** candidate, policy, input, and rejection-evidence arguments are filesystem paths. All file arguments MUST be regular, non-symlink files hashed as raw bytes with SHA-256. Never serialize paths or filenames into predicates. Evaluation result artifacts are reachable only through the library/programmatic path because the v1.2 CLI exposes no `evaluations` flags.
10. **Artifact lookup (`--artifacts <dir>`):** scan direct children only. Index by SHA-256 of file contents. Symlinks, non-regular files, and hidden files (leading `.`) are ignored. Unreferenced files in the directory produce a warning with a count; they do not fail verification. Missing referenced digests fail verification when `--artifacts` is supplied.
11. **Artifact scope:** when `--artifacts` is supplied, verify every digest referenced by the loaded graph — Frame policy/input/candidate artifacts, rejection evidence, evaluation result artifacts, and execution-context runtime hashes. When `--artifacts` is not supplied, structural verification is performed, artifact availability is explicitly reported as *not asserted*, and the output MUST say so.
12. **`--artifacts` at signing time:** required only when the signer is locally producing digests for the predicate it is about to sign (candidate files, evidence files, policy files it is hashing). Not required merely to re-verify an ancestor Frame whose candidate files the signer does not hold. See §3.1.
13. **Canonicalization:** strict wire form. Signers sort DPP-defined arrays, apply RFC 8785 JCS to the complete in-toto Statement, and sign those exact bytes. Verifiers require byte-for-byte JCS canonicality and reject reordered arrays, non-canonical number forms, non-canonical object ordering, duplicate properties, invalid UTF-8, non-I-JSON values, and prohibited `null`s. Reordering invariance belongs to signer/canonicalizer tests, not verifier acceptance.
14. **Unknown fields:** reject unknown fields in `/v1` Statements and predicates. Publish JSON Schemas with `additionalProperties: false`. Runtime enforcement uses strict typed Rust parsers with duplicate-key detection; schemas are normative documentation and CI cross-checks. This is deliberately stricter than SPEC §43's permissive allowance for semantically-inert unknown fields; the reference profile chooses hard rejection to avoid implementations disagreeing about which unknown fields are safe to ignore.
15. **Digest representations:** predicate hash fields use `sha256:<64-lowercase-hex>`. `subject.digest.sha256` uses bare `<64-lowercase-hex>`. Exactly one subject per Statement. No additional digest algorithms.
16. **DSSE:** strict JSON envelope with exactly `payloadType`, `payload`, `signatures`. `payloadType` is exactly `application/vnd.in-toto+json`. Payload is padded RFC 4648 base64. `signatures` is non-empty; each entry contains exactly `keyid` and `sig`. Multiple signatures are allowed only as redundant signatures under the same actor key: every `keyid` MUST exactly equal the predicate actor DID; every signature MUST independently verify with that Ed25519 key; no additional actor binding is created.
17. **Actor metadata:** `type` is required for every Frame authority, Decision actor, and Approval actor; value MUST be one of `human`, `ai`, `system`. Descriptive only. Never proves category, humanity, authority, or presence.
18. **Timestamps:** Frame and Approval predicates require non-negative Unix seconds. Current time is the default; `--timestamp <u>` enables reproducible fixtures. Decision predicate has no timestamp field; `dpp sign --timestamp` is accepted only as diagnostic CLI metadata and is never serialized.
19. **Decision collections:** `rejections`, `unresolved`, `evaluations`, `parent_decisions`, and `execution_context` are optional. Omission and empty are distinct. When present, all fields are strictly typed. An empty `execution_context` object is valid (both inner fields optional). `rejection.supporting_evidence` is a required array that MAY be empty. `operation` is arbitrary non-empty text. `runtime_hash`, when present, is a valid DPP SHA-256 digest.
20. **Duplicate values:** reject duplicates in uniqueness-required collections (`input_set`, `candidate_set`, `parent_decisions`) and in cross-bucket accounting. No candidate identifier may occur more than once within `rejections` or `unresolved`. `evaluations` is not a status bucket; a candidate MAY have multiple evaluation entries with different `operation`/`result` values. Exact duplicate `(candidate, operation, result)` tuples within `evaluations` MUST be rejected. Duplicate `supporting_evidence` entries are not silently deduplicated (reject). Different candidate paths hashing to the same digest are **rejected at signing time**. Candidate identity is content-addressed; silently collapsing distinct candidate paths would change the user's intended decision universe. `input_set` follows the same uniqueness rule.
21. **Graph inputs:** index supplied Frames by computed `frame_hash`, supplied parent Decisions by computed `decision_hash`. Each supplied attestation MUST independently pass full verification before its content hash is compared to any other supplied file. Multiple independently-valid envelopes resolving to the same content hash are semantically equivalent for graph resolution; deduplicate and warn. A content-hash collision between genuinely different predicates is outside the protocol's threat model. Repeated identical paths are rejected. Unreferenced well-formed parents/Frames warn and are ignored. Malformed extra inputs fail.
22. **Resource limits (defaults, documented, configurable only by rebuild):** at most 100 supplied attestations, 10 MiB per encoded/decoded attestation, 100 MiB per artifact, 10,000 artifact-directory entries and 1 GiB total artifact bytes, 10,000 graph-node visits, parent depth 100. Fail with structured `ResourceLimitError`, which maps to public exit code `2`.
23. **Signing dependencies:** `dpp sign` requires singular `--frame <file>` for the new Decision's binding Frame and accepts repeatable `--frame-context`, `--parent-decision`, `--parent`, and `--artifacts`. `dpp approve` accepts repeatable `--frame`, `--parent`, and `--artifacts` as dependency material because Approval has no `frame_hash` field of its own. Both fully recursively verify the referenced graph before signing. On `dpp sign`, each `--parent-decision <file>` is read, verified, hashed, and recorded as a parent reference; it does not require a duplicate `--parent` referent. `--parent` never adds a parent reference to the newly signed Decision; it only supplies transitive dependency material needed to verify references already created with `--parent-decision`.
24. **Unresolved CLI:** `dpp sign` supports repeated `--unresolved <path>` with optional `--note` binding. Unresolved is explicit, visible, and never treated as rejected.
25. **Output contract:** stable text output plus explicit `--format json`. In text mode, all human-readable diagnostics (`[OK]`, `[WARN]`, `[NOTE]`, `[PASS]`, `[FAIL]`) go to **stderr**; stdout is empty. In JSON mode, only the JSON summary goes to **stdout**; human-readable diagnostics continue on stderr. JSON warnings are structured data and do not change a valid exit code. JSON is a versioned summary object, not a second wire protocol.
26. **Exit codes:** `0` valid; `1` verification failure; `2` malformed input, CLI usage error, or resource-limit refusal. Internal structured categories (`ParseError`, `UnsupportedError`, `SignatureError`, `CanonicalityError`, `SchemaError`, `IdentityBindingError`, `HashBindingError`, `FrameBindingError`, `CandidateAccountingError`, `ParentGraphError`, `EvidenceError`, `SubjectProjectionError`, `ResourceLimitError`) exist for diagnostics but never expand the public contract. `ResourceLimitError` maps to exit code `2`.
27. **Library:** expose an experimental public Rust API (pre-1.0) for predicate construction, key loading, signing, verification, hashing, canonicalization, and graph traversal. A function named `verify` MUST perform full recursive verification when graph inputs are supplied; low-level envelope parsing lives under explicitly named functions.
28. **Keygen helper:** provide `dpp keygen --output <path> [--seed-hex <64hex>] [--type ed25519]` producing PKCS#8 PEM (unencrypted by default; `--encrypt` prompts for passphrase). Prints derived `did:key` to stdout. Non-normative convenience; the SPEC does not require it, but this removes a real UX cliff.
29. **`DPP_KEY_PASSPHRASE`:** document as a non-interactive CI fallback for encrypted keys. Emit a warning to stderr when used. Do not make it the default. Never echo, log, or include in error messages.
30. **Ambiguity resolution protocol:** per SPEC §45 — write failing test, identify ambiguity, resolve explicitly, update `SPEC.md`, make test pass. This plan's Resolved Decisions are pre-emptive instances of that protocol; further ambiguities must be resolved the same way. If this plan ever conflicts with normative `SPEC.md`, stop and apply the ambiguity-resolution protocol; the plan MUST NOT silently override the specification.

---

## 3. Flagged relaxations (differences from the two prior plans)

These are the six places where the two plans disagreed, or where Plan 1 was too strict for practical use. The resolutions below are what this plan implements.

### 3.1 `--artifacts` at signing time is conditional, not unconditional

Plan 1 said signing fails without `--artifacts` whenever any digest is referenced. That collides with legitimate confidential workflows where a signer holds a Frame but not the Frame's underlying artifacts (e.g., the Frame authority kept them private).

**Resolution:**
- Signing a **Frame** requires artifacts for the files it is hashing (policy, inputs, candidates). Always.
- Signing a **Decision** requires artifacts for its own candidate paths, its own rejection evidence, and any files it must hash to produce the predicate. It does **not** require artifacts for ancestor Frames' artifacts unless `--artifacts` is supplied.
- If `--artifacts` **is** supplied during signing, then all referenced digests of the loaded graph MUST be present, or signing fails.
- Approving requires artifacts only if `--artifacts` is supplied (Approval has no file-hashing of its own).

This preserves the confidentiality use case while keeping the "if you supply the directory, it's a closed set" discipline.

### 3.2 Unreferenced files in `--artifacts` warn, not fail

Plan 1 said extra unreferenced files fail. In practice users have many artifacts in one directory and verify one Decision at a time.

**Resolution:** unreferenced files are counted and reported as `[WARN] Artifact directory contains N unreferenced files; ignored.` They do not affect exit code.

### 3.3 `dpp keygen` is included

Neither plan decided cleanly. Without it, users must hand-generate PKCS#8 PEM with `openssl` or a small Rust snippet, which is a real UX cliff.

**Resolution:** include `dpp keygen` as a non-normative convenience. Document it as such. It has no cryptographic novelty — it is a thin wrapper over `ed25519-dalek` + `pkcs8`.

### 3.4 `DPP_KEY_PASSPHRASE` is opt-in and warns

The env-var fallback is a real convenience for CI and a real security trade-off (env leaks via `/proc/<pid>/environ`, core dumps, child processes).

**Resolution:** keep it, but emit `[WARN] Passphrase loaded from environment; consider removing DPP_KEY_PASSPHRASE after use.` on every use. Document the trade-off in README. Never the default; TTY prompt is always preferred.

### 3.5 JSON output must be schema-versioned

Plan 2 didn't specify a JSON contract. Plan 1 named fields but not types. If `--format json` is exposed, downstream consumers will depend on it and drift will break them.

**Resolution:** publish `schema/verification-report.json` (Draft 2020-12) and include a top-level `"report_version": "dpp-report/1.0"` field. Fields: `report_version`, `valid`, `kind`, `predicate_type`, `predicate_hash`, `actor` (`{id, type}`), `frame_hash` (nullable), `decision_hash` (nullable), `counts` (`{candidates, selected, rejected, unresolved}`), `warnings` (`[{code, message, context}]`), `errors` (`[{code, message, context}]`), `artifacts_verified` (boolean). Nullable fields are omitted (not null) when not applicable, per §2.19.

### 3.6 Unified DFS "visiting" set across Frames and Decisions

Neither plan explicitly unified cycle detection across the two node types. In practice Frames do not reference Decisions, so a Decision→Frame→Decision cycle cannot occur. But defense-in-depth costs nothing.

**Resolution:** the DFS "visiting" set contains both `frame_hash` and `decision_hash` entries. Any re-entry is a cycle failure regardless of node type.

Additionally, graph indexing compares semantic content hashes only after each supplied attestation has independently passed full verification. Multiple independently-valid envelopes with the same computed content hash are deduplicated with a warning.

---

## 4. Repository layout

Per SPEC §40, rooted at the empty workspace:

```
dpp/
├── README.md
├── SPEC.md
├── plan.md                    # this file
├── LICENSE                    # MIT
├── Cargo.toml
├── Cargo.lock                 # committed
├── .cargo/
│   └── config.toml            # offline source configuration
├── vendor/                    # vendored dependencies (offline builds)
├── rust-toolchain.toml        # pin stable channel
├── .gitignore
├── .github/workflows/ci.yml
├── src/
│   ├── main.rs                # dispatch + exit codes
│   ├── lib.rs                 # experimental public API
│   ├── cli.rs                 # clap v4 derive; reject-scope grammar
│   ├── canonical.rs           # app-order normalize + JCS + strict rejects
│   ├── crypto.rs              # SHA-256, key load, sign/verify helpers
│   ├── dsse.rs                # envelope + PAE
│   ├── intoto.rs              # Statement v1
│   ├── identity.rs            # did:key codec + binding
│   ├── model.rs               # common types (Digest, SubjectDigest, Actor)
│   ├── frame.rs               # Frame validation + frame_hash
│   ├── decision.rs            # Decision validation + decision_hash + accounting
│   ├── approval.rs            # Approval validation
│   ├── projection.rs          # subject projections
│   ├── graph.rs               # DAG index + traversal + cycle detection
│   ├── verify.rs              # 19-step orchestrator + reports
│   ├── sign.rs                # frame/sign/approve signers
│   └── errors.rs              # structured categories → exits
├── schema/
│   ├── frame.json
│   ├── decision.json
│   ├── approval.json
│   └── verification-report.json
├── fixtures/
│   ├── jcs/                   # official RFC 8785 vectors (verbatim)
│   ├── dpp/                   # golden valid/invalid attestations
│   └── multi-agent/           # D1..D4 + frames + artifacts + expected output
├── tests/
│   ├── canonicalization.rs
│   ├── dsse.rs
│   ├── identity.rs
│   ├── frame.rs
│   ├── decision.rs
│   ├── approval.rs
│   ├── projection.rs
│   ├── graph.rs
│   ├── verification.rs
│   ├── cli.rs
│   └── adversarial.rs
└── examples/
    ├── patch-selection/
    └── orchestrated-agent/
```

---

## 5. Dependencies and vendoring

Per SPEC §41: prefer maintained libraries. Project code covers DPP semantics, validation, projections, graph handling, verification, CLI, tests.

| Need | Crate (pin in `Cargo.lock`) | Notes |
|---|---|---|
| CLI | `clap` v4, `derive` | Scoped `--reject/--reason/--evidence` grammar |
| JSON | `serde` + `serde_json` | **Add manual duplicate-key and non-I-JSON rejection**; serde drops dups silently — top risk |
| JCS (RFC 8785) | `serde_json_canonicalizer` (preferred) | Verify against official vectors before lock |
| SHA-256 | `sha2` | Streaming file hashing |
| Ed25519 | `ed25519-dalek` v2 + `pkcs8`, `pem-rfc7468` | Pure Rust; PEM/PKCS8 support |
| base64 | `base64` | Padded RFC 4648 |
| base58btc | `bs58` | did:key multibase |
| Errors | `thiserror` | Structured categories |
| Keygen RNG | `rand_core` / `getrandom` | Only for `dpp keygen` |
| Schema validation | hand-rolled validators | Prefer explicit Rust for accounting/closure errors; schemas are docs + CI cross-check |

**Vendoring:**
- Commit `Cargo.lock`.
- Run `cargo vendor vendor/` and commit `vendor/`.
- Write `.cargo/config.toml` redirecting to the vendored source.
- CI runs `cargo build --offline` and `cargo test --offline` from a clean checkout.
- No network at runtime; verification with networking disabled MUST pass for self-contained fixtures.

**Do not implement:** custom cryptographic primitives, custom PAE, custom DSSE envelopes, custom canonical JSON, custom did:key codecs.

---

## 6. Data model — exact wire format

### 6.1 Hash profile

- SHA-256 for all content IDs and artifact commitments.
- Canonical form: `sha256:<64-lowercase-hex>` in predicate fields.
- Bare `<64-lowercase-hex>` inside `subject.digest.sha256`.
- SHA3-256 not insecure; simply not the v1.2 profile.

### 6.2 Identity profile

- Strict offline Ed25519 `did:key`, e.g. `did:key:z6Mk…`.
- Construction: `0xed 0x01 || 32-byte pubkey` → base58btc → prepend `z`.
- Actor `type` ∈ `human | ai | system`; descriptive only.
- Every attestation: declared actor `id` MUST correspond to the DSSE-verifying key, else FAIL.

### 6.3 Predicate identifiers (never dereferenced)

```
https://github.com/reallyunintended/dpp/predicate/frame/v1
https://github.com/reallyunintended/dpp/predicate/decision/v1
https://github.com/reallyunintended/dpp/predicate/approval/v1
```

Breaking semantics requires `/v2`. `/v1` semantics are frozen. Unknown security-significant fields FAIL.

### 6.4 Frame predicate

```json
{
  "policy_hash": "sha256:<hex>",
  "input_set": ["sha256:<hex>"],
  "candidate_set": ["sha256:<hex>"],
  "timestamp": 1760000000,
  "frame_authority": {"id": "did:key:z6Mk...", "type": "system"}
}
```

Rules:
- `policy_hash` identifies exact policy/context artifact; SHA-256 syntax.
- `input_set` MAY be empty; unique; lex-sorted before canonicalization.
- `candidate_set` MUST have ≥1; unique; lex-sorted; defines bounded universe.
- `timestamp` non-negative integer (asserted Unix seconds; not time proof).
- `frame_authority.id` binds to signing key.

### 6.5 Frame hash

```
frame_hash = "sha256:" + hex(SHA256(JCS(frame_predicate)))
```

No `frame_hash` inside the predicate. Content ID, distinct from envelope identity. No attestation-artifact digest defined in v1.2.

### 6.6 Frame Statement

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [{"name": "decision-frame", "digest": {"sha256": "<frame-hex-bare>"}}],
  "predicateType": "https://github.com/reallyunintended/dpp/predicate/frame/v1",
  "predicate": { "...frame predicate..." }
}
```

Verifier MUST check `subject` equals deterministic projection.

### 6.7 Decision predicate

```json
{
  "frame_hash": "sha256:<frame-hash>",
  "decision_actor": {"id": "did:key:z6Mk...", "type": "ai"},
  "outcome": {"selected": "sha256:<candidate>"},
  "rejections": [
    {"candidate": "sha256:<c>", "reason": "Test T2 failed.", "supporting_evidence": ["sha256:<e>"]}
  ],
  "unresolved": [
    {"candidate": "sha256:<c>", "note": "Not evaluated."}
  ],
  "evaluations": [
    {"candidate": "sha256:<c>", "operation": "test_suite", "result": "sha256:<r>"}
  ],
  "execution_context": {"model_id": "optional", "runtime_hash": "sha256:<hex>"},
  "parent_decisions": ["sha256:<decision-hash>"]
}
```

### 6.8 Decision hash

```
decision_hash = "sha256:" + hex(SHA256(JCS(decision_predicate)))
```

Content ID, not envelope identity. Approval references this.

### 6.9 Candidate resolution invariant

```
C = candidate_set, S = selected (|S| == 1), R = rejected, U = unresolved
C = S ∪ R ∪ U; S∩R = ∅; S∩U = ∅; R∩U = ∅
```

- Every Frame candidate in exactly one bucket.
- No candidate identifier may occur more than once within `rejections` or `unresolved`.
- `evaluations` is not a status bucket and does not satisfy candidate accounting. A candidate MAY have multiple evaluation entries with different `operation`/`result` values. Exact duplicate `(candidate, operation, result)` tuples within `evaluations` MUST be rejected.
- Selected MUST be in Frame, not in R or U.
- Rejection: signed assertion; `supporting_evidence` MAY be empty (not evidence-backed); when present, verifier MUST verify hashes.
- Unresolved: accounted-for, no evaluation/rejection claim; `note` optional; NOT a crypto failure.
- CLI MUST distinguish accounting-complete from evaluation-complete:

```
[INFO] Candidates: 8
[INFO] Selected:   1
[INFO] Rejected:   3
[INFO] Unresolved: 4
[WARN] Four candidates have no evaluation/rejection claim.
```

### 6.10 Evaluations (wire-only)

Attested claim that a named operation produced a committed result artifact. Verifier checks: signed, candidate ∈ Frame, result digest matches. Does NOT check whether operation occurred, result truthful, method appropriate, or signer inspected. v1.2 CLI has no `--evaluate`; only the library/programmatic path emits them.

### 6.11 Parent decisions

- Provenance links, not causal proofs.
- `parent_decisions`: unique, lex-sorted, all refs MUST verify, graph MUST be acyclic.
- Missing ref → FAIL. Extra supplied-but-unreferenced → WARN and ignore.
- CLI naming intentional: `sign --parent-decision <file>` creates the ref; `verify --parent <file>` supplies the referent. During `dpp sign`, `--parent` only supplies transitive dependency material and never creates a new reference.
- Full-depth: a parent Decision is subject to the same algorithm as the root, including Frame binding, closure, accounting, subject, evidence, and recursive parents. No ancestor-lite, no partial mode.

### 6.12 Approval

```json
{
  "decision_hash": "sha256:<decision-hash>",
  "approval_actor": {"id": "did:key:z6Mk...", "type": "human"},
  "result": "approved",
  "reason": "Reviewed by operator.",
  "timestamp": 1760000000
}
```

`result ∈ {approved, rejected}`. `reason` optional. Establishes only that the actor signed the result for the exact Decision hash at the asserted timestamp.

### 6.13 Subject projections

- Frame: `{"name": "decision-frame", "digest": {"sha256": "<frame-hash-bare>"}}`
- Decision: `{"name": "decision", "digest": {"sha256": "<decision-hash-bare>"}}`
- Approval: `{"name": "decision", "digest": {"sha256": "<referenced-decision-hash-bare>"}}`
- Verifier MUST compare actual vs deterministic projection. MUST NOT project every candidate.

### 6.14 Versioning

Predicate versions explicit. Breaking changes require new version. Unknown security-significant fields FAIL. Unknown optional fields MAY be tolerated only if their semantics cannot alter interpretation. v1.2 verification is frozen.

---

## 7. Module breakdown

| File | Responsibility | Key items |
|---|---|---|
| `main.rs` | Dispatch, exit codes | `fn main() -> ExitCode` |
| `lib.rs` | Experimental public API | Re-exports; high-level `verify_*`, `sign_*` |
| `cli.rs` | clap v4 derive; subcommands + reject-scope grammar | `Cli, FrameArgs, SignArgs, ApproveArgs, VerifyArgs, KeygenArgs` |
| `canonical.rs` | App-order normalize + JCS + strict rejects | `normalize_statement`, `jcs_bytes`, `check_no_duplicates`, `is_canonical` |
| `crypto.rs` | SHA-256 + key I/O + sign/verify | `sha256_file`, `sha256_bytes`, `load_signing_key`, `sign_pae` |
| `dsse.rs` | Envelope + PAE | `Envelope`, `pae`, `encode`, `decode`, `verify` |
| `intoto.rs` | Statement type | `Statement`, `validate_type` |
| `identity.rs` | did:key | `parse_did_key`, `format_did_key`, `actor_matches_key` |
| `model.rs` | Common types | `Digest`, `SubjectDigest`, `Actor` |
| `frame.rs` | Frame rules + hash | `FramePredicate`, `validate`, `frame_hash` |
| `decision.rs` | Decision rules + accounting | `DecisionPredicate`, `validate(frame)`, `decision_hash` |
| `approval.rs` | Approval rules | `ApprovalPredicate`, `validate` |
| `projection.rs` | Subjects | `expected_frame_subject`, `expected_decision_subject`, `check` |
| `graph.rs` | DAG index + traverse + cycle | `FrameIndex`, `ParentIndex`, `verify_dag` |
| `verify.rs` | 19-step orchestrator + reports | `verify_frame/decision/approval`, `Report` |
| `sign.rs` | Signers | `build_frame`, `build_decision`, `build_approval` |
| `errors.rs` | Categories → exits | `VerifyError::{…}` |

---

## 8. CLI contract

### 8.1 `dpp keygen`

```bash
dpp keygen --output frame_authority.key [--seed-hex <64hex>] [--type ed25519] [--encrypt]
```

Produces PKCS#8 PEM. Prints derived `did:key` to stdout. Non-normative convenience.

### 8.2 `dpp frame`

```bash
dpp frame \
  --policy policy.md \
  --input repo.tar \
  --candidate P1.diff \
  --candidate P2.diff \
  --candidate P3.diff \
  --key frame_authority.key \
  [--authority-type system|ai|human] \
  [--timestamp <unix-seconds>] \
  --output frame.dpp.json
```

Behavior:
1. Read only regular, non-symlink files.
2. Hash policy, inputs, candidates as raw bytes.
3. Reject duplicate input digests, duplicate candidate paths, and candidate paths that hash to the same digest.
5. Sort sets, build predicate → Statement → JCS → DSSE → write.
6. Current time default; `--timestamp` for fixtures.
7. Default `--authority-type system`.

### 8.3 `dpp sign`

`--frame <file>` is singular and REQUIRED: it identifies the Frame that the new Decision binds to. `--frame-context <file>` is repeatable and supplies only additional Frames required to recursively verify ancestor Decisions; it never contributes a Frame reference to the new Decision.

```bash
dpp sign \
  --frame frame.dpp.json \
  [--frame-context parent-frame.dpp.json ...] \
  --parent-decision d1.dpp.json \
  [--parent-decision d2.dpp.json ...] \
  [--parent d1.dpp.json ...] \
  [--artifacts ./artifacts] \
  --select P1.diff \
  --reject P2.diff --reason "Test T2 failed." --evidence test_log.txt \
  --reject P3.diff --reason "Security scan failed." --evidence scan.json \
  [--unresolved P4.diff --note "Not evaluated."] \
  --key decision_actor.key \
  [--actor-type ai|human|system] \
  [--timestamp <unix-seconds>] \
  --output decision.dpp.json
```

Behavior:
1. Fully recursively verify the root Frame and every declared parent Decision using the supplied dependency set before signing.
2. `--frame <file>` is the singular Frame bound by the Decision being created; `--frame-context <file>` is repeatable and supplies additional Frames only for recursive verification of ancestor Decisions. Frame resolution is by computed `frame_hash`, never by filename or argument position.
3. Each `--parent-decision` read, verified, hashed, and recorded; no duplicate `--parent` referent required.
4. Parent hashes unique, lex-sorted in the resulting predicate.
5. `--artifacts` required whenever the signer must hash files locally for the predicate it is producing (candidates, evidence, policy). Not required merely to re-verify ancestor Frames (§3.1).
6. Each `--reject` opens a record; subsequent `--reason` and `--evidence` attach to it until next `--reject` / `--unresolved` / end.
7. `--parent` during `dpp sign` supplies only dependency material required to verify already-referenced parent Decisions; it never creates a new parent reference. `--parent-decision` creates the new parent reference.
8. Each `--reject` MUST be followed by exactly one `--reason`. `--evidence` MAY be required to immediately follow its `--reason`; enforce adjacency for determinism.
9. Dangling `--reason` / `--evidence` / `--note` → usage error exit `2`.
10. Hash candidate paths; reject duplicate candidate digests; require selected/rejected/unresolved candidates to occur in the Frame.
11. Enforce exactly one selected; exhaustive disjoint accounting; evaluations do not satisfy accounting and exact duplicate evaluation tuples fail.
12. Sort all DPP arrays; construct canonical Statement; sign; write.
13. `--timestamp` diagnostic-only for Decision; never serialized.
14. Default `--actor-type ai`.
15. Evaluations and `execution_context` are NOT producible from CLI in v1.2.

### 8.4 `dpp approve`

```bash
dpp approve \
  --decision decision.dpp.json \
  [--frame frame.dpp.json ...] \
  [--parent d1.dpp.json ...] \
  [--artifacts ./artifacts] \
  --result approved \
  [--reason "Reviewed by operator."] \
  --key approval_actor.key \
  [--timestamp <unix-seconds>] \
  [--actor-type human|ai|system] \
  --output approval.dpp.json
```

Behavior:
- Fully recursively verify the referenced Decision graph before signing.
- `--artifacts` optional; if supplied, all referenced digests of loaded graph MUST be present (§3.1).
- Default `--actor-type human`.
- Serialize only the specified Approval predicate fields.

### 8.5 `dpp verify`

```bash
# Frame:
dpp verify frame.dpp.json \
  --kind frame \
  [--artifacts ./artifacts] \
  [--format text|json]

# Decision:
dpp verify decision.dpp.json \
  --kind decision \
  --frame frame.dpp.json \
  [--frame-context parent-frame.dpp.json ...] \
  --parent d1.dpp.json \
  [--parent d2.dpp.json ...] \
  [--artifacts ./artifacts] \
  [--format text|json]

# Approval:
dpp verify approval.dpp.json \
  --kind approval \
  --decision decision.dpp.json \
  [--frame frame.dpp.json ...] \
  [--parent d1.dpp.json ...] \
  [--artifacts ./artifacts] \
  [--format text|json]
```

Rules:
- `--kind` REQUIRED every invocation. MUST agree with authenticated `predicateType`, else FAIL. Never inferred from filename.
- `--frame` is singular for the root Decision binding; `--frame-context` is repeatable for ancestor Frame dependencies; `--parent` is repeatable for Decision dependencies. Resolution is by computed content hash, never filename or position.
- No partial verification mode.
- Missing referenced parent or its required Frame → FAIL.
- Extra well-formed unreferenced parents/Frames → WARN and ignore.
- Unreferenced artifact files → WARN with count, ignore.
- Missing referenced artifact files (when `--artifacts` supplied) → FAIL.

### 8.6 Output contract

**Text mode:** `[OK]/[WARN]/[NOTE]/[PASS]/[FAIL]` lines to **stderr**; stdout empty.

Success example:

```
[OK] DSSE envelope valid
[OK] payload type valid
[OK] in-toto Statement valid
[OK] DPP predicate type valid
[OK] DSSE signature valid
[OK] actor identity matches signing key
[OK] Statement is RFC 8785 canonical
[OK] predicate hash valid
[OK] subject projection valid
[OK] Frame binding valid
[OK] candidate closure valid
[OK] candidate accounting complete
[OK] status buckets disjoint
[OK] parent decision graph valid
[OK] evidence hashes valid

[INFO] Candidates: 3
[INFO] Selected:   1
[INFO] Rejected:   2
[INFO] Unresolved: 0

[PASS] DPP Decision Attestation is authentic and internally consistent.

[NOTE] This verifies signed provenance claims.
[NOTE] It does not prove decision correctness, truthfulness, Frame completeness, or causality.
```

Variants:
- Unresolved: `[WARN] N candidates are unresolved; no evaluation/rejection claim is made for them.`
- Extra parent/frame: `[WARN] Ignored unreferenced parent: extra.dpp.json` (same for frame).
- Extra artifacts: `[WARN] Artifact directory contains N unreferenced files; ignored.`
- Structural-only (no `--artifacts`, digests present): `[WARN] No --artifacts supplied; artifact availability not asserted.`

**JSON mode:** single JSON object to stdout. Schema in `schema/verification-report.json`.

```json
{
  "report_version": "dpp-report/1.0",
  "valid": true,
  "kind": "decision",
  "predicate_type": "https://github.com/reallyunintended/dpp/predicate/decision/v1",
  "predicate_hash": "sha256:<hex>",
  "actor": {"id": "did:key:z6Mk...", "type": "ai"},
  "frame_hash": "sha256:<hex>",
  "decision_hash": "sha256:<hex>",
  "counts": {"candidates": 3, "selected": 1, "rejected": 2, "unresolved": 0},
  "warnings": [],
  "errors": [],
  "artifacts_verified": true
}
```

Nullable fields are omitted when not applicable (§2.19). Warnings never change `valid`.

### 8.7 Exit codes

```
0 = valid
1 = verification failure
2 = malformed input / CLI usage error
```

Internal categories only. No semantic-quality exit codes. `ResourceLimitError` is exit code `2`. Future policy command out of scope.

---

## 9. Verification algorithm

Implement in `verify.rs` in SPEC §30 order. Applied to the root and every recursively loaded parent Decision.

1. **Parse DSSE envelope.** Strict JSON. Reject duplicate properties, malformed base64, malformed envelope.
2. **Check payload type.** Require `application/vnd.in-toto+json`.
3. **Decode payload.** Strict padded base64 → valid UTF-8.
4. **Strict Statement parse.** Reject duplicate properties and unknown fields.
5. **Check `_type`.** Require `https://in-toto.io/Statement/v1`.
6. **Check `predicateType`.** Require type implied by `--kind`. Both MUST agree. Never infer from filename.
7. **Verify DSSE signature.** Verify over PAE. Every entry in `signatures[]` MUST independently verify against the bound actor key; not merely at least one. Resolve actor from the relevant predicate field. Verify `id ↔ key`.
8. **Check canonicality.** Recompute `JCS(Statement)`. Require byte-for-byte equality with decoded payload.
9. **Validate schema.** Strict typed validation of the predicate.
10. **Compute predicate hash.** Frame hash or Decision hash as specified.
11. **Verify subject projection.** Compare actual subject vs deterministic projection.
12. **Resolve Frame (Decision/Approval).** Resolve `frame_hash` from supplied Frame set by computed hash. Verify Frame signature, hash, predicate, subject.
13. **Candidate closure.** Every selected/rejected/unresolved/evaluated candidate ∈ Frame.
14. **Candidate accounting.** Every Frame candidate exactly once across selected/rejected/unresolved. No intra-bucket duplicates.
15. **Conflict checks.** No cross-bucket overlap.
16. **Parent Decisions.** Recurse over supplied transitive graph with full root rules. Reject missing parents, missing parent Frames, invalid signatures, hash mismatches, cycles.
17. **Evidence.** When `--artifacts` supplied, verify every committed digest against directory contents.
18. **Approval binding.** For Approval: load, verify, hash the referenced Decision; compare.
19. **Verdict.** PASS only if all required checks succeed.

---

## 10. Canonicalization

- **JCS mandatory.** Apply RFC 8785 to the complete Statement, not only the predicate. Reject duplicate properties, invalid UTF-8, non-I-JSON values, non-canonical bytes. Use a maintained RFC 8785 crate; test official vectors.
- **Null/empty/omitted.** Optional fields MAY be omitted. Unless schema permits `null`, `null` MUST NOT be used. Empty arrays ≠ omitted. Never coerce among them before hashing. Model as `Option<Vec<T>>` with `skip_serializing_if`.
- **Application ordering (before JCS).** Lex-sort `input_set`, `candidate_set`, `parent_decisions`, `supporting_evidence`. Sort `rejections by candidate`, `unresolved by candidate`, `evaluations by (candidate, operation, result)`, `subject by digest`. Equivalent logic → identical bytes and hashes.
- **Numbers/Unicode.** ECMAScript number serialization (incl. `-0`, exponents). UTF-16 code-unit property sort. Lone surrogates / invalid Unicode → error.
- **Signer invariance vs verifier strictness.** Reordering equivalent logical input produces identical canonical bytes at signer time. A verifier MUST reject a reordered noncanonical payload.

---

## 11. Crypto and identity

- **DSSE.** `payloadType = application/vnd.in-toto+json`. Payload bytes = `UTF-8(JCS(Statement))`. Envelope base64-encodes payload. Signature over PAE:
  ```
  PAE = "DSSEv1" SP len(payloadType_dec) SP payloadType SP len(payload_dec) SP payload
  ```
  Never sign base64 directly. Never invent another message.
- **Ed25519.** `ed25519-dalek` v2. Sign/verify PAE bytes.
- **Keys.** `--key` is PKCS#8 PEM private key. Load via `pkcs8` feature. Derive `VerifyingKey`. Format did:key. Embed as actor `id` at sign time. Verify at verify time.
- **Key permissions (Unix).** Reject keys whose mode allows group or other read/write (`mode & 0o077 != 0`).
- **Encrypted keys.** Prompt no-echo TTY. Fall back to `DPP_KEY_PASSPHRASE` env with warning (§3.4). Never log.
- **did:key codec.** `0xed 0x01 || 32-byte pubkey` → base58btc → `z`. Reverse: base58btc decode, check prefix, check length 34. Reject anything else.
- **SHA-256.** Streaming for files. `sha256:<hex>` in predicates. Compare as strings; constant-time not required for content hashes (not secret-dependent).
- **No network.** All parsing local. No did resolution.

---

## 12. Parent graph

- Index every `--frame` by computed `frame_hash`; every `--parent` by computed `decision_hash`.
- Root `frame_hash` → lookup. Each `parent_decisions[i]` → lookup. DFS with `visiting`/`visited` sets spanning both node types (§3.6).
- For each loaded Decision: full checks — signature, canonicality, schema, hash, subject, Frame resolve+verify, closure, accounting, disjointness, evidence, recursion.
- Missing ref / missing transitive / missing Frame → FAIL.
- Unreferenced supplied → WARN and ignore.
- Byte-identical repeated files deduplicate with WARN. Conflicting files with same hash → FAIL.
- No filesystem search beyond explicit args. No depth cap beyond §22 resource limits. No partial mode.

---

## 13. Schemas

Author JSON Schema Draft 2020-12:

- `schema/frame.json`, `schema/decision.json`, `schema/approval.json` — mirror §§6.4/6.7/6.12. Patterns: digest `^sha256:[0-9a-f]{64}$`, did:key `^did:key:z[1-9A-HJ-NP-Za-km-z]+$`, timestamp `type: integer, minimum: 0`, `candidate_set minItems: 1`. `additionalProperties: false`. Optional fields are absent, not null.
- `schema/verification-report.json` — JSON report contract (§8.6).

Rust validators are authoritative at runtime. Schemas are normative documentation and CI cross-checks.

---

## 14. Fixtures and examples

- `fixtures/jcs/` — official RFC 8785 vectors (verbatim). No substitutes.
- `fixtures/dpp/` — golden valid Frame/Decision/Approval envelopes + expected canonical bytes + hashes + invalid mutations for adversarial suite.
- `fixtures/multi-agent/` — D1–D4 + all frames + artifacts + expected verify output.
- `examples/patch-selection/` — first runnable demo (SPEC §37).
- `examples/orchestrated-agent/` — script harness for the multi-agent demo (§18).

---

## 15. Phased build plan

Effort estimates assume one experienced solo developer.

### Phase 0 — Scaffold (0.5 day)

- `cargo init --bin`, `Cargo.toml` (edition 2021, pinned deps), `Cargo.lock`.
- Create `src/*.rs` stubs, `schema/`, `fixtures/{jcs,dpp,multi-agent}`, `tests/`, `examples/`.
- Copy `SPEC(1).md → SPEC.md`, write `README.md` (proves/not-proves + Frame-origin prominent + CLI examples + scope boundary), `LICENSE`, `.gitignore`, `.github/workflows/ci.yml`.
- `cargo vendor`, `.cargo/config.toml`.

**Accept:** `cargo build --offline` clean; `cargo test --offline` runs (empty).

### Phase 1 — Verifier core (3–5 days, largest)

- `errors.rs` — 13 categories + exit mapping.
- `canonical.rs` — normalization + JCS + dup/UTF-8/I-JSON/noncanonical rejects.
- `crypto.rs` + `identity.rs` — hashing, PKCS8 load, did:key codec, binding.
- `dsse.rs` + `intoto.rs` — envelope, PAE, payloadType gate.
- `model.rs` + `frame.rs` + `decision.rs` + `approval.rs` + `projection.rs` — validation, hashes, subjects.
- `graph.rs` + `verify.rs` — steps 1–19 + text/JSON reports + exits.

**Accept:** hand-made valid Frame/Decision verify; any tampered byte fails.

### Phase 2 — Signer (2–3 days)

- `dpp keygen`.
- `dpp frame`.
- `dpp sign` — dependency verification, path→digest hashing, `--parent-decision` hashing, reject-scope grammar.
- `dpp approve`.
- Determinism: reordered inputs → identical hash and canonical bytes.

**Accept:** sign→verify roundtrip; reorder → same hash.

### Phase 3 — Multi-agent fixture/demo (1–2 days)

- Build patch-selection artifacts + D1–D4.
- Programmatic `evaluations` fixture (CLI cannot emit).
- Harness script + golden expected output; offline green.

**Accept:** DoD demo items green.

### Phase 4 — Adversarial + conformance (2–3 days)

- `tests/adversarial.rs` mutation helpers + all SPEC §35 cases.
- RFC 8785 vectors wired into CI.

**Accept:** all adversarial, invariance, and conformance cases pass; `cargo test` green.

### Phase 5 — Hardening + DoD (1 day)

- Walk §20 checklist.
- Offline / network-disabled end-to-end run.
- Dependency review; documentation freeze.

**Total estimate:** ~10–15 working days solo.

---

## 16. Test plan

Mutation helpers:
- `mutate_without_resign` — hits signature/canonicality/binding.
- `mutate_and_resign` — hits semantic layer.
- `drop_field`, `flip_byte`, `swap_digest`, `reorder_array`.

| Group | IDs | Expected |
|---|---|---|
| Integrity | 1–8 | crypto/binding FAIL |
| Frame | 9–13 | Frame/closure FAIL |
| Accounting | 14–17, 18, 18a/b/c | 14–17 FAIL; 18 PASS+WARN; 18a/b FAIL; 18c FAIL |
| Evidence | 19–21 | FAIL |
| Canonicalization rejection | 22–23 | FAIL |
| Canonicalization invariance | 24–28 | PASS + identical hash |
| JCS edges | 29, 30, 30a/b | RFC-conform; null reject; omitted ≠ empty |
| Subject | 31–33 | projection FAIL |
| DSSE | 34–37 | FAIL |
| Parent DAG | 38–43a | 38–42/39a-b FAIL; 43/43a WARN |
| Approval | 44–46 | FAIL |
| CLI | 47–50 | exit 2 |
| Full-depth check | dedicated | parent runs Frame/candidate/subject/evidence/recursion |
| Semantic-envelope dedupe | dedicated | two independently-valid envelopes with same content hash resolve as equivalent; warn, no failure |

Files: `tests/canonicalization.rs`, `dsse.rs`, `identity.rs`, `frame.rs`, `decision.rs`, `approval.rs`, `projection.rs`, `graph.rs`, `verification.rs`, `cli.rs`, `adversarial.rs`.

---

## 17. JCS conformance

- Store official RFC 8785 vectors verbatim in `fixtures/jcs/`.
- Cover duplicate keys, Unicode, escaping, nesting, numbers, `-0`, exponents, ordering.
- Do not invent substitutes.
- Add DPP-schema canonical fixtures per predicate.
- CI runs both.

---

## 18. Multi-agent demo design

First meaningful demo MUST be an orchestrated patch workflow (SPEC §37):

```
ORCHESTRATOR
  +-- Research Agent → D1
  +-- Test Agent     → D2
  +-- Security Agent → D3
  +-- Orchestrator   → D4 (parents: D1, D2, D3)
Final Frame: P1 P2 P3 → P1 selected, P2/P3 rejected
```

Steps:
1. `dpp keygen` ×5 (frame-authority, 3 agents, orchestrator; approver optional).
2. Craft `P1.diff`, `P2.diff`, `P3.diff`, `policy.md`, `test_log.txt`, `scan.json`.
3. `dpp frame` ×4 (one shared Frame is acceptable for the demo — decided below).
4. `dpp sign` D1 / D2 / D3.
5. `dpp sign` D4 with `--parent-decision d1/d2/d3`.
6. Optional `dpp approve`.
7. `dpp verify` D4 with `--frame <shared or per-agent> --parent d1 d2 d3 --artifacts`.

**Frame design decision for the demo:** a **single shared Frame** containing `{P1, P2, P3}` is simplest and most plausible. Each sub-agent Decision resolves a subset or resolves aspects of that same Frame. D4's Frame is the same shared Frame.

---

## 19. Risks and mitigations

| Risk | Mitigation |
|---|---|
| `serde_json` drops duplicate keys | Raw-byte pre-scan for dups before deserialization; dedicated test |
| Re-serialized ≠ raw bytes | Retain raw payload; byte-compare recomputed JCS |
| Number/`-0`/exponent/Unicode drift | Lock JCS crate against official vectors; reject non-I-JSON |
| Null vs omitted vs empty conflation | `Option<Vec<T>>` + `skip_serializing_if`; tests 30a/b |
| did:key mis-parse | Strict prefix+length; fuzz malformed inputs |
| Temptation of partial verification | No depth flag; missing → FAIL |
| Path-vs-digest confusion | Index artifacts by content hash; tests 19–20 |
| Evaluations satisfying accounting | Explicit check; test 18c |
| JCS crate deviation | Vet candidate crates against official vectors before locking |
| Env passphrase leak | Warn on use; document trade-off; never default |
| Artifact directory symlink escape | Ignore symlinks; explicit path resolution |
| Orphaned or mis-specified artifact directory | Explicit "closed set when supplied" rule; unreferenced → WARN not FAIL |

---

## 20. Definition of Done

Mirrors SPEC §44. Implementation is complete when:

- [ ] Frame/Decision/Approval schemas exist and are enforced by strict typed validation.
- [ ] Official RFC 8785 vectors pass.
- [ ] DSSE interop + PAE golden tests pass.
- [ ] Ed25519 signatures + offline did:key binding pass.
- [ ] SHA-256 content addressing + deterministic Frame/Decision hashes pass.
- [ ] Subject projections are exact and verified.
- [ ] Candidate closure, exhaustive accounting, disjoint buckets, intra-bucket duplicates rejected, evaluation non-accounting enforced.
- [ ] `unresolved` visibly distinct from `rejected`.
- [ ] Parent Decisions recursively verified at full depth with Frame binding and cycle detection.
- [ ] Missing parents/Frames fail; extra well-formed parents/Frames warn; conflicting duplicate inputs fail.
- [ ] Artifacts verified under the exact `--artifacts` contract, including unreferenced-file warnings.
- [ ] Approval binding works.
- [ ] Omitted/null/empty representation rules enforced.
- [ ] Canonicalization invariance tested at signer; noncanonical verifier inputs fail.
- [ ] All adversarial tests pass.
- [ ] Multi-agent fixtures pass end to end.
- [ ] `--kind` mandatory; kind/predicateType mismatch fails.
- [ ] Rejection CLI binding deterministic; dangling options exit 2.
- [ ] `dpp keygen` works; PKCS#8 PEM + encrypted PEM + raw seed loading works.
- [ ] Clean checkout builds offline from vendored dependencies.
- [ ] Verification succeeds with networking disabled.
- [ ] No hidden runtime network dependency exists.
- [ ] CLI exit codes and text/JSON output contracts stable, including `ResourceLimitError` → exit code `2`.
- [ ] `schema/verification-report.json` published and validated by tests.
- [ ] README states exactly what DPP proves and does not prove, Frame-origin prominent.
- [ ] No tracing, orchestration, memory, correctness, fairness, causal, or legal-liability subsystem added.

---

## 21. Open points

- **`--key` format.** PKCS#8 PEM only (plus raw seed acceptance on read). No separate pubkey file. did:key derived at sign time.
- **Timestamp source.** Signer wall-clock at creation. No notary.
- **Actor type defaults.** Frame: `system`; Decision: `ai`; Approval: `human`. Descriptive only.
- **`--frame` / `--frame-context`.** `--frame` is the singular Decision root binding; `--frame-context` supplies ancestor Frame dependencies. All resolution is content-hash based.
- **Resource-limit configurability.** Defaults in §22. Configurable only by rebuild (no CLI flags) in v1.2.
- **Reference-profile clarifications section.** Add to `SPEC.md` documenting §§2–3 of this plan. Do not alter `/v1` predicate semantics.

When ambiguity appears: write failing test → identify ambiguity → resolve explicitly → update `SPEC.md` → make pass (SPEC §45).

---

## 22. Immediate next actions

1. **Scaffold** the repo (§4 layout, §15 Phase 0). `cargo init`, `Cargo.toml`, `.cargo/config.toml`, `rust-toolchain.toml`, CI workflow.
2. **Vendor** dependencies: `cargo vendor vendor/`; commit `vendor/`.
3. **Land foundation with vectors:** `canonical.rs` + `dsse.rs` + `identity.rs` with official RFC 8785 fixtures and PAE golden vectors. Tests green before moving on.
4. **Land read-only verification:** `verify --kind frame` first. Then `--kind decision` with Frame resolution. Then `--kind approval`. Then parent graph. This ordering matches SPEC §45 (verifier first) and surfaces ambiguities early.
5. **Land signers:** `keygen`, `frame`, `sign`, `approve`. Assert sign→verify roundtrip and determinism (reordered input → identical hash).
6. **Build the multi-agent fixture:** D1–D4 with the shared-Frame design in §18. Wire into `examples/orchestrated-agent/`.
7. **Adversarial suite:** all SPEC §35 cases, plus the flagged relaxations in §3.
8. **Harden and freeze:** walk §20 DoD. Confirm offline build from clean checkout with networking disabled.

> **Build the verifier. Break the receipts. Then make the protocol stronger.** (SPEC §45)