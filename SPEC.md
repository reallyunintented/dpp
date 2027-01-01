# DPP/1.2 — Decision Provenance Protocol
## Final Reference-Implementation Specification

**Status:** Frozen reference specification (implementation-ready)
**Protocol:** Decision Provenance Protocol (DPP)
**Version:** 1.2
**Primary artifact:** DSSE-wrapped in-toto Statement carrying a DPP predicate
**Reference implementation:** Rust CLI, offline-first
**Build order:** verifier → signer → multi-agent fixture → adversarial tests

---

# 0. Executive Decision

Build this.

DPP is a **decision-provenance semantics layer** for single-agent and multi-agent workflows.

It is intentionally not:

- an agent tracing platform,
- an observability stack,
- an orchestration framework,
- a memory layer,
- a provenance database,
- a blockchain,
- a causal inference system,
- a correctness engine,
- a fairness engine,
- a legal-liability system.

The implementation must establish one narrow property well:

> Given a signed DPP Frame Attestation, a signed DPP Decision Attestation, and the referenced artifacts, an independent verifier can establish that the attestations are authentic, canonical, internally consistent, bound to the same bounded decision frame, and that candidate accounting, parent-decision references, and committed evidence hashes are valid.

DPP does not establish that the signed claims are objectively true.

---

# 1. Why This Exists

Orchestrated AI systems increasingly look like:

```text
                    ORCHESTRATOR
                         |
          +--------------+--------------+
          |              |              |
          v              v              v
      research        testing        security
       agent           agent           agent
          |              |              |
        DPP D1         DPP D2         DPP D3
          \              |              /
           +-------------+-------------+
                         |
                         v
                  ORCHESTRATOR D4
```

A conventional trace can record:

- prompts,
- tool calls,
- messages,
- model runs,
- memory operations,
- process events.

That is useful but does not necessarily provide a compact, standardized representation of the **decision checkpoint** itself.

DPP focuses on that checkpoint.

The key object is the:

> **Bounded Decision Frame**

A Frame commits to the exact candidate universe claimed to be under consideration.

The Decision then records how that universe was resolved:

```text
candidate
   ↓
selected
rejected
unresolved
```

This is decision provenance, not full execution tracing.

---

# 2. Core Thesis

A DPP Decision is interpreted relative to a signed Frame:

```text
FRAME
--------------------------------
policy/context
inputs
candidate universe
timestamp
authority
--------------------------------
        |
        v
DECISION
--------------------------------
selected
rejected
unresolved
evaluations
parent decisions
execution context
actor
--------------------------------
```

The Frame establishes:

> what candidate universe the authority committed to.

The Decision establishes:

> how the decision actor signed that universe as resolved.

The protocol does not claim that the Frame was objectively complete.

---

# 3. Problem Boundary: Frame-Origin

This is a first-class limitation.

A malicious or mistaken Frame authority may omit a candidate before signing:

```text
actual universe:
A B C D

signed Frame:
A B C
```

A correct verifier can establish:

> The Frame authority signed a candidate universe containing A, B, and C.

It cannot establish:

> A, B, and C were the objectively complete universe.

Therefore DPP is strongest when Frames are generated or constrained by an independent system:

```text
CI system
    ↓
candidate universe

fuzzer
    ↓
candidate universe

solver
    ↓
feasible candidate universe

workflow engine
    ↓
allowed action universe
```

DPP v1.2 supports independent Frame authorities but does not require them.

This limitation MUST appear in the README and MUST NOT be presented as a footnote.

---

# 4. Standards Strategy

DPP deliberately does not invent cryptographic plumbing.

The stack is:

```text
DPP predicate
      ↓
in-toto Statement v1
      ↓
RFC 8785 JCS
      ↓
DSSE payload
      ↓
DSSE PAE
      ↓
Ed25519
```

Responsibilities:

### DPP

Defines:

- Frame semantics,
- Decision semantics,
- Approval semantics,
- candidate accounting,
- parent decision references,
- decision-specific verification rules.

### in-toto

Provides the statement/predicate attestation model.

### JCS

Provides deterministic JSON canonicalization.

### DSSE

Provides the signature envelope and Pre-Authentication Encoding.

### Ed25519

Provides digital signatures.

DSSE/in-toto are used because they are the established attestation substrate associated with the ecosystem DPP is intended to be legible to.

This is an interoperability/engineering choice, not a cryptographic necessity.

A raw Ed25519 signature over canonical JSON could implement the same basic cryptographic property, but DPP v1.2 intentionally does not create another custom attestation envelope.

---

# 5. Hash Profile

DPP v1.2 uses:

```text
SHA-256
```

for DPP content identifiers and artifact commitments.

Canonical digest representation:

```text
sha256:<lowercase-hex>
```

This is chosen for interoperability with surrounding in-toto/Sigstore conventions.

SHA3-256 is not considered insecure; it is simply not the selected DPP v1.2 profile.

---

# 6. Identity Profile

The reference implementation uses:

```text
did:key
```

with Ed25519 public keys.

No network resolution is permitted.

DPP semantically requires only that the actor identity be cryptographically bindable to the signing key.

The reference profile supports Ed25519 `did:key`.

Actor metadata:

```text
human
ai
system
```

is descriptive only.

`type` MUST NOT be treated as proof of the actor category.

For every DPP attestation, the declared actor identity MUST correspond to the public key that verifies the DSSE signature.

---

# 7. Predicate Types

Reference namespaces:

```text
https://github.com/reallyunintended/dpp/predicate/frame/v1
https://github.com/reallyunintended/dpp/predicate/decision/v1
https://github.com/reallyunintended/dpp/predicate/approval/v1
```

These strings are identifiers.

The verifier MUST NOT dereference them.

---

# 8. Attestation Types

DPP v1.2 defines:

```text
Frame Attestation
Decision Attestation
Approval Attestation
```

Approval is optional and is not required for the core Frame/Decision workflow.

Suggested files:

```text
frame.dpp.json
decision.dpp.json
approval.dpp.json
```

All are DSSE JSON envelopes carrying canonical in-toto Statements.

---

# 9. Frame Predicate

The Frame predicate is:

```json
{
  "policy_hash": "sha256:<hex>",
  "input_set": [
    "sha256:<hex>"
  ],
  "candidate_set": [
    "sha256:<hex>"
  ],
  "timestamp": 1760000000,
  "frame_authority": {
    "id": "did:key:z6Mk...",
    "type": "system"
  }
}
```

Rules:

`policy_hash`
- MUST identify the exact policy/context artifact.
- MUST use SHA-256 digest syntax.

`input_set`
- MAY be empty.
- MUST contain unique digests.
- Is unordered.
- MUST be sorted lexicographically before canonicalization.

`candidate_set`
- MUST contain at least one digest.
- MUST contain unique digests.
- Is unordered.
- MUST be sorted lexicographically before canonicalization.
- Defines the bounded candidate universe.

`timestamp`
- MUST be a non-negative integer.
- Is an asserted Unix timestamp in seconds.
- Is not external time proof.

`frame_authority`
- MUST contain actor identity and type.
- Identity MUST correspond to the signing key.

---

# 10. Frame Hash

The Frame predicate contains no `frame_hash` field.

Compute:

```text
frame_hash =
    "sha256:" +
    SHA-256(
        JCS(frame_predicate)
    )
```

This is a semantic/content identifier for the Frame predicate.

It is deliberately distinct from the identity of a particular DSSE envelope.

DPP/1.2 does not define an attestation-artifact digest. `frame_hash` and `decision_hash` identify predicate content only. Exact signed-envelope identity is outside the DPP/1.2 identifier model.

There is no self-referential hashing.

---

# 11. Frame in-toto Statement

Example:

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [
    {
      "name": "decision-frame",
      "digest": {
        "sha256": "<frame-hash-hex>"
      }
    }
  ],
  "predicateType": "https://github.com/reallyunintended/dpp/predicate/frame/v1",
  "predicate": {
    "policy_hash": "sha256:<hex>",
    "input_set": [
      "sha256:<hex>"
    ],
    "candidate_set": [
      "sha256:<hex>"
    ],
    "timestamp": 1760000000,
    "frame_authority": {
      "id": "did:key:z6Mk...",
      "type": "system"
    }
  }
}
```

The `subject` represents the Frame attestation as the attested object.

The candidate universe belongs in the DPP predicate because candidates are decision inputs, not output products.

The verifier MUST verify that the subject equals the defined deterministic projection.

---

# 12. Decision Predicate

The Decision predicate is:

```json
{
  "frame_hash": "sha256:<frame-hash>",
  "decision_actor": {
    "id": "did:key:z6Mk...",
    "type": "ai"
  },
  "outcome": {
    "selected": "sha256:<candidate>"
  },
  "rejections": [
    {
      "candidate": "sha256:<candidate>",
      "reason": "Test T2 failed.",
      "supporting_evidence": [
        "sha256:<evidence>"
      ]
    }
  ],
  "unresolved": [
    {
      "candidate": "sha256:<candidate>",
      "note": "Not evaluated."
    }
  ],
  "evaluations": [
    {
      "candidate": "sha256:<candidate>",
      "operation": "test_suite",
      "result": "sha256:<result-artifact>"
    }
  ],
  "execution_context": {
    "model_id": "optional",
    "runtime_hash": "sha256:<hex>"
  },
  "parent_decisions": [
    "sha256:<decision-hash>"
  ]
}
```

There is no `decision_hash` inside the predicate.

---

# 13. Decision Hash

Compute:

```text
decision_hash =
    "sha256:" +
    SHA-256(
        JCS(decision_predicate)
    )
```

The Decision hash is a semantic/content identifier.

It is NOT the identity of a particular DSSE envelope.

DPP/1.2 does not define an attestation-artifact digest. As with `frame_hash`, `decision_hash` identifies predicate content only.

An Approval in v1.2 references `decision_hash`.

---

# 14. Candidate Resolution

Every Frame candidate MUST occur in exactly one status bucket:

```text
selected
rejected
unresolved
```

Formal invariant:

```text
C = candidate_set
S = selected
R = rejected
U = unresolved

|S| = 1
C = S ∪ R ∪ U
S ∩ R = ∅
S ∩ U = ∅
R ∩ U = ∅
```

No candidate identifier MAY occur more than once within any individual status collection.
An `evaluations` entry does not constitute a candidate status assignment and MUST NOT satisfy candidate accounting.

This prevents silent omission of Frame candidates.

It does NOT prove the Frame was complete.

It does NOT prove the signer evaluated every candidate.

---

# 15. Selected

Exactly one candidate MUST be selected.

The candidate MUST exist in the Frame.

The selected candidate MUST NOT appear in rejected or unresolved.

---

# 16. Rejected

A rejection is a signed assertion:

> The signer attests that this candidate was explicitly rejected.

Example:

```json
{
  "candidate": "sha256:<candidate>",
  "reason": "Security scan failed.",
  "supporting_evidence": [
    "sha256:<scan>"
  ]
}
```

Evidence MAY be empty.

When evidence is supplied, the verifier MUST verify the referenced artifact hashes.

CLI evidence paths are local lookup conveniences only. Filesystem paths and filenames have no semantic authority and MUST NOT be serialized into the DPP predicate as artifact identity; artifact identity is determined solely by the committed digest.

An empty evidence list means:

> signed rejection assertion with no committed supporting artifact.

The verifier MUST NOT call it evidence-backed.

---

# 17. Unresolved

An unresolved entry means:

> The candidate is accounted for as part of the Frame, but this Decision makes no claim that the candidate was evaluated or rejected.

Example:

```json
{
  "candidate": "sha256:<candidate>",
  "note": "Not evaluated."
}
```

`note` is optional.

No rejection reason is required.

No evidence is required.

Unresolved is intentionally not a cryptographic failure.

The CLI MUST distinguish:

```text
complete candidate accounting
```

from:

```text
complete evaluation
```

Example:

```text
[INFO] Candidates: 8
[INFO] Selected:   1
[INFO] Rejected:   3
[INFO] Unresolved: 4
[WARN] Four candidates have no evaluation/rejection claim.
```

High unresolved ratios are an application-policy concern, not a universal DPP cryptographic rule.

---

# 18. Evaluations

An evaluation is an attested claim that a named operation produced a committed result artifact.

Example:

```json
{
  "candidate": "sha256:<candidate>",
  "operation": "test_suite",
  "result": "sha256:<result>"
}
```

The verifier establishes:

- the evaluation claim was signed,
- the candidate belongs to the Frame,
- the result artifact matches its digest.

The verifier does NOT establish:

- the operation actually occurred,
- the result is truthful,
- the evaluation method was appropriate,
- the signer actually inspected the result.

Trusted execution systems MAY issue their own attestations and those attestations MAY be referenced as evidence.

The v1.2 CLI does not provide flags for producing arbitrary evaluations. The field is part of the wire format and MAY be emitted programmatically or by future tooling.

---

# 19. Parent Decisions

`parent_decisions` links a Decision to earlier DPP Decisions whose outputs were consumed as inputs to the current decision process.

Example:

```text
research Decision D1
testing Decision D2
security Decision D3
         ↓
orchestrator Decision D4
```

D4 may contain:

```json
"parent_decisions": [
  "sha256:<D1>",
  "sha256:<D2>",
  "sha256:<D3>"
]
```

Rules:

- hashes MUST be unique,
- hashes MUST be sorted lexicographically,
- every referenced parent MUST be independently verifiable,
- the parent graph MUST be acyclic,
- parent links are provenance links, not causal proofs.

A missing referenced parent is a verification failure.

An unrelated extra parent file supplied to the CLI is not part of the graph; the CLI SHOULD report it as ignored input.

### 19.1 CLI naming for parent references

The CLI uses two intentionally different flags:

```text
dpp sign   --parent-decision <file>
dpp verify --parent <file>
```

`--parent-decision` reads the referenced parent attestation, computes its Decision hash, and records that hash in the new predicate's `parent_decisions` list. It creates a reference.

`--parent` supplies an attestation file against which a referenced hash is resolved and verified. It supplies a referent.

The names differ intentionally. One declares a reference; the other provides its referent.

A Decision is fully verified only when its own referenced Frame is available and verified. This rule applies recursively to every parent Decision. A parent Decision MUST NOT be treated as a reduced or "ancestor-lite" verification class.

---

# 20. Multi-Agent Semantics

DPP explicitly supports:

```text
orchestrator
   |
   +-- research agent → Decision D1
   +-- test agent     → Decision D2
   +-- security agent → Decision D3
   |
   +-- orchestrator   → Decision D4
```

D4 can reference D1/D2/D3 through `parent_decisions`.

The orchestrator may:

- select a sub-agent result,
- reject a sub-agent result,
- leave a result unresolved,
- use sub-agent decisions as evidence.

A parent Decision is not automatically authoritative.

The current Decision actor decides how those parent decisions are incorporated.

DPP does not define:

- agent trust weights,
- voting,
- quorum,
- authority hierarchies,
- consensus,
- conflict resolution.

Those belong to an external policy layer.

---

# 21. Parent Graph Verification

The CLI MUST accept parent Decision attestations and referenced Frame attestations explicitly.

Example:

```bash
dpp verify decision.dpp.json \
  --kind decision \
  --frame frame.dpp.json \
  --frame d1-frame.dpp.json \
  --frame d2-frame.dpp.json \
  --frame d3-frame.dpp.json \
  --parent d1.dpp.json \
  --parent d2.dpp.json \
  --parent d3.dpp.json \
  --artifacts ./artifacts
```

`--parent` MAY be specified multiple times. `--frame` MAY be specified multiple times.

The verifier indexes every supplied Frame by its computed `frame_hash` and every supplied parent Decision by its computed `decision_hash`. A Decision's `frame_hash` resolves to one of the supplied Frames; parent Decisions are resolved by the hashes in `parent_decisions`. Resolution is by content hash, not filename or argument position.

Verification rules:

### Missing referenced parent

FAIL.

### Missing referenced Frame

FAIL. A Decision cannot be fully verified without its referenced Frame. This applies to the root Decision and to every parent Decision recursively.

### Supplied but unreferenced parent

WARN and ignore.

### Supplied but unreferenced Frame

WARN and ignore.

### Parent graph traversal

The verifier recursively loads referenced parents from the supplied set. For every loaded Decision, its referenced Frame MUST also be resolved from the supplied Frame set and fully verified before that Decision is considered verified.

For recursive verification to succeed, every referenced parent Decision and every referenced Frame in the transitive graph MUST be supplied.

### Missing transitive parent

FAIL.

### Missing transitive Frame

FAIL.

### Cycle

FAIL.

### Scope

Cycle detection and recursive verification operate over the **transitively loaded parent Decision graph and its referenced Frames** for the requested Decision.

The verifier does not search an external universe of files.

---

# 22. Parent-Graph Complexity

The parent graph may be a DAG:

```text
D1 ─┐
    ├──> D4
D2 ─┤
    └──> D5
D3 ─────────> D4
```

Verification is therefore proportional to the loaded graph size.

The CLI MUST prevent unbounded filesystem traversal.

It only verifies attestations explicitly supplied through `--parent` and `--frame`, plus recursively referenced parents and Frames that are available from those supplied sets.

Do not add a depth-limited "partially verified" mode in v1.2.

A referenced but unavailable parent or Frame is simply a verification failure.

There is no reduced verification mode for ancestor Decisions. A parent Decision is subject to the same verification rules as the requested root Decision, including Frame binding, candidate closure, candidate accounting, subject projection, evidence verification, and recursive parent verification.

---

# 23. Approval Attestation

Approval is optional and is intended for sequential flows:

```text
AI proposes
    ↓
human approves/rejects
```

Predicate:

```json
{
  "decision_hash": "sha256:<decision-hash>",
  "approval_actor": {
    "id": "did:key:z6Mk...",
    "type": "human"
  },
  "result": "approved",
  "reason": "Reviewed by operator.",
  "timestamp": 1760000000
}
```

`result` MUST be:

```text
approved
rejected
```

`reason` MAY be omitted.

No interactive signing protocol is required.

Approval is non-core for the initial demo and may be omitted from a minimal deployment.

---

# 24. Approval Semantics

Approval establishes only:

> The approval actor signed this approval result for this exact Decision hash at the asserted timestamp.

It does NOT establish:

- the signer reviewed all evidence,
- the signer understood the decision,
- the decision was correct,
- the signer was legally authorized,
- the signer was actually human.

---

# 25. Subject Projection

DPP uses in-toto `subject` as an interoperability projection, not as the place where DPP decision semantics live.

## Frame

```json
{
  "name": "decision-frame",
  "digest": {
    "sha256": "<frame-hash-hex>"
  }
}
```

## Decision

```json
{
  "name": "decision",
  "digest": {
    "sha256": "<decision-hash-hex>"
  }
}
```

## Approval

```json
{
  "name": "decision",
  "digest": {
    "sha256": "<decision-hash-hex>"
  }
}
```

The verifier MUST compare actual `subject` to the deterministic projection.

The protocol MUST NOT project every candidate into `subject`.

Candidate roles remain DPP predicate semantics.

---

# 26. Canonicalization

RFC 8785 JCS is mandatory.

The complete in-toto Statement is canonicalized:

```text
Statement object
      ↓
application-level set normalization
      ↓
RFC 8785 JCS
      ↓
UTF-8 canonical bytes
      ↓
DSSE payload
```

JCS MUST be applied to the complete Statement, not merely its predicate.

The implementation MUST reject:

- duplicate properties,
- invalid UTF-8,
- non-I-JSON values,
- non-canonical payload bytes.

Use a maintained RFC 8785 implementation when practical.

Optional object fields MAY be omitted. Unless a schema explicitly permits `null`, `null` MUST NOT be used. Empty arrays are distinct from omitted fields and MUST NOT be normalized into omission. Implementations MUST NOT silently convert among omitted, `null`, and empty representations before hashing.

Test against official RFC vectors.

Do not invent a DPP canonicalization scheme.

---

# 27. Application-Level Ordering

JCS does not reorder arrays.

DPP therefore defines semantic ordering before JCS.

Sort lexicographically:

```text
input_set
candidate_set
parent_decisions
supporting_evidence
```

Sort collections:

```text
rejections   by candidate
unresolved   by candidate
evaluations  by candidate, operation, result
subject      by digest
```

Equivalent logical content MUST produce identical canonical Statements.

---

# 28. DSSE

Use:

```text
payloadType =
application/vnd.in-toto+json
```

The raw payload bytes are:

```text
UTF-8(
    JCS(complete in-toto Statement)
)
```

The DSSE envelope base64-encodes those bytes.

The signature is computed over DSSE's specified PAE.

Do not sign the base64 representation directly.

Do not invent another signature message.

DPP relies on DSSE for its signature envelope rather than creating a second custom one.

---

# 29. Actor-Key Binding

Frame:

```text
frame_authority.id
```

MUST correspond to the verifying key.

Decision:

```text
decision_actor.id
```

MUST correspond to the verifying key.

Approval:

```text
approval_actor.id
```

MUST correspond to the verifying key.

`type` is metadata only.

Malformed or unsupported reference-profile `did:key` values MUST fail verification.

No network dependency is permitted.

---

# 30. Complete Verification Algorithm

For every attestation:

## 1. Parse DSSE envelope

Reject:
- malformed JSON,
- duplicate properties,
- malformed base64,
- malformed envelope.

## 2. Check payload type

Require:

```text
application/vnd.in-toto+json
```

## 3. Decode payload

Base64-decode.

Require valid UTF-8.

## 4. Parse Statement strictly

Reject duplicate properties.

## 5. Check Statement type

Require in-toto Statement v1.

## 6. Check predicate type

Require the predicate type implied by `--kind`.

`--kind` is a semantic validation profile selector, not a cryptographic security mechanism. The authenticated `predicateType` remains the authoritative statement of what the object claims to be. The verifier MUST require both to agree.

Do not infer predicate type from filename.

## 7. Verify DSSE signature

Verify the DSSE signature.

Resolve the actor identity from the appropriate predicate field.

Verify actor/key correspondence.

## 8. Verify canonicality

Recompute JCS over the complete Statement.

Require byte-for-byte equality with the decoded DSSE payload.

## 9. Validate schema

Validate DPP-specific structure.

## 10. Calculate predicate hash

Compute Frame hash or Decision hash as specified.

## 11. Verify subject projection

Compare actual subject to expected projection.

## 12. Verify Frame

For a Decision:
- resolve `frame_hash` against the explicitly supplied Frame set,
- verify the referenced Frame signature,
- compute the Frame hash,
- compare with `frame_hash`,
- verify the complete Frame predicate and subject projection.

Resolution MUST be by computed content hash, not filename or argument position.

## 13. Candidate closure

Every selected/rejected/unresolved/evaluated candidate MUST belong to the Frame.

## 14. Candidate accounting

Every Frame candidate MUST occur exactly once in selected/rejected/unresolved.

## 15. Conflict checks

No candidate may occur in multiple status buckets.

## 16. Parent Decisions

Recursively verify the explicitly supplied transitive parent graph. Every parent Decision is verified using the same Decision verification rules as the requested root Decision, including resolution and verification of its referenced Frame.

Reject:
- missing parents,
- missing referenced parent Frames,
- invalid parent signatures,
- parent hash mismatches,
- parent Frame hash mismatches,
- cycles.

## 17. Evidence

Verify every supplied referenced artifact against its committed SHA-256 digest.

## 18. Approval binding

For Approval:
- load Decision,
- verify it,
- compute Decision hash,
- compare.

## 19. Verdict

PASS only if all required checks succeed.

---

# 31. Verification Meaning

A successful verification establishes:

```text
AUTHENTIC
CANONICAL
INTERNALLY CONSISTENT
CRYPTOGRAPHICALLY BOUND
```

It does NOT establish:

```text
CORRECT
TRUTHFUL
FAIR
OBJECTIVELY COMPLETE CANDIDATE UNIVERSE
CAUSALLY NECESSARY
HONESTLY EVALUATED
LEGALLY VALID
```

Verification does establish exhaustive candidate accounting **relative to the signed Frame's candidate universe**. It does not establish that the Frame itself contains every objectively relevant candidate.

---

# 32. CLI

## 32.1 Frame

```bash
dpp frame \
  --policy policy.md \
  --input repo.tar \
  --candidate P1.diff \
  --candidate P2.diff \
  --candidate P3.diff \
  --key frame_authority.key \
  --output frame.dpp.json
```

## 32.2 Decision

```bash
dpp sign \
  --frame frame.dpp.json \
  --select P1 \
  --reject P2 \
    --reason "Test T2 failed." \
    --evidence test_log.txt \
  --reject P3 \
    --reason "Security scan failed." \
    --evidence scan.json \
  --key decision_actor.key \
  --output decision.dpp.json
```

### Rejection binding grammar

`--reject <candidate>` opens a new rejection record. Subsequent `--reason` and `--evidence` flags apply to that rejection until the next `--reject`, the next `--unresolved`, or the end of the command.

Implementations MUST require each `--reject` to be followed by exactly one `--reason`, and MAY require any `--evidence` flags to immediately follow their `--reason`. Dangling `--reason` or `--evidence` options with no active `--reject` scope MUST be treated as a CLI usage error.

### Evaluations and execution context

The v1.2 CLI does not provide flags for producing arbitrary `evaluations` or `execution_context` entries. These fields are part of the wire format and MAY be emitted programmatically or by future tooling. The patch-selection demo MAY construct evaluation objects programmatically as a fixture.

## 32.3 Approval

```bash
dpp approve \
  --decision decision.dpp.json \
  --result approved \
  --reason "Reviewed by operator." \
  --key approval_actor.key \
  --output approval.dpp.json
```

## 32.4 Verification

Frame:

```bash
dpp verify frame.dpp.json --kind frame
```

Decision:

```bash
dpp verify \
  decision.dpp.json \
  --kind decision \
  --frame frame.dpp.json \
  --frame d1-frame.dpp.json \
  --frame d2-frame.dpp.json \
  --parent d1.dpp.json \
  --parent d2.dpp.json \
  --artifacts ./artifacts
```

Approval:

```bash
dpp verify \
  approval.dpp.json \
  --kind approval \
  --decision decision.dpp.json
```

### `--kind` is mandatory

`--kind` is REQUIRED for every `dpp verify` invocation. Accepted values:

```text
frame
decision
approval
```

`--kind` is a semantic validation profile selector. It does not itself provide cryptographic security. The authenticated `predicateType` remains the authoritative statement of what the object claims to be, and the verifier MUST require the declared kind and the authenticated predicate type to agree. A mismatch is a verification failure.

Mandatory `--kind` prevents ambiguous CLI invocation and catches role mismatches explicitly.

---

# 33. CLI Verification Output

Example:

```text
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

If unresolved exists:

```text
[WARN] 2 candidates are unresolved; no evaluation/rejection claim is made for them.
```

If an extra `--parent` file was supplied but not referenced:

```text
[WARN] Ignored unreferenced parent: extra.dpp.json
```

---

# 34. Exit Codes

Use:

```text
0 = valid
1 = verification failure
2 = malformed input / CLI usage error
```

Do not add semantic-quality exit codes to the cryptographic verifier.

Implementations SHOULD maintain structured internal verification failure categories so diagnostics can identify the failing invariant without expanding the public exit-code contract. Suggested internal categories include:

```text
ParseError
UnsupportedError
SignatureError
CanonicalityError
SchemaError
IdentityBindingError
HashBindingError
FrameBindingError
CandidateAccountingError
ParentGraphError
EvidenceError
SubjectProjectionError
```

These categories are implementation guidance, not additional protocol-level exit codes.

A separate future policy command may enforce organization-specific requirements such as maximum unresolved ratio.

---

# 35. Adversarial Test Suite

Implement unit, integration, and adversarial tests.

## Integrity

1. Modify selected candidate.
2. Remove rejection.
3. Modify rejection reason.
4. Modify timestamp.
5. Modify actor identity.
6. Modify execution context.
7. Modify Frame hash.
8. Modify parent Decision hash.

Expected: cryptographic or binding failure.

## Frame

9. Add candidate after signing.
10. Remove candidate after signing.
11. Select out-of-frame candidate.
12. Reject out-of-frame candidate.
13. Evaluate out-of-frame candidate.

Expected: Frame/closure failure.

## Accounting

14. Candidate absent from all status buckets.
15. Candidate in rejected + unresolved.
16. Candidate in selected + rejected.
17. Candidate in selected + unresolved.
18. All candidates unresolved.
18a. Duplicate candidate within rejected.
18b. Duplicate candidate within unresolved.
18c. Candidate appears only in `evaluations` and in no status bucket.

Expected:
- 14–17 FAIL.
- 18 PASS with explicit unresolved warning.
- 18a–18b FAIL.
- 18c FAIL because evaluation does not satisfy candidate accounting.

## Evidence

19. Replace evidence bytes.
20. Same filename, different bytes.
21. Missing required evidence artifact.

Expected failure.

## Canonicalization rejection tests

22. Duplicate property.
23. Non-canonical Statement bytes.

Expected: verification failure.

## Canonicalization invariance tests

24. Reorder input set.
25. Reorder candidate set.
26. Reorder parent decisions.
27. Reorder rejections.
28. Reorder supporting evidence hashes.

Expected: verification succeeds and the normalized canonical output and applicable content hash are identical.

29. JCS numeric edge cases.
30. Unicode edge cases.
30a. Prohibited `null` in a field whose schema does not permit it.
30b. Omitted optional field versus explicitly empty collection where both are schema-valid.

Expected: conform to RFC 8785 vectors and DPP canonicalization rules; invalid encodings or non-I-JSON values fail verification. `null` is rejected where prohibited, and omitted versus empty representations remain semantically distinct.

## Subject

31. Modify Frame subject.
32. Modify Decision subject.
33. Modify Approval subject.

Expected projection failure.

## DSSE

34. Modify payload.
35. Modify payload type.
36. Forge signature.
37. Actor/key mismatch.

## Parent DAG

38. Referenced parent missing.
39. Referenced transitive parent missing.
39a. Referenced parent Frame missing.
39b. Referenced transitive parent Frame missing.
40. Parent candidate/Decision content changed.
41. Duplicate parent reference.
42. Parent cycle D1 → D2 → D1.
43. Extra supplied but unreferenced parent.
43a. Extra supplied but unreferenced Frame.

Expected:
- 38–42 FAIL.
- 39a–39b FAIL.
- 43 and 43a WARN / ignored.

Full-depth parent verification MUST exercise the same Frame binding, candidate closure, candidate accounting, subject projection, evidence verification, and recursive parent checks as root Decision verification.

## Approval

44. Approval references modified Decision.
45. Approval references unrelated Decision.
46. Invalid Approval signature.

## CLI

47. Missing `--kind` on verify.
48. `--kind` mismatched with authenticated `predicateType`.
49. Dangling `--reason` with no active `--reject`.
50. Dangling `--evidence` with no active `--reject`.

Expected: CLI usage error, exit code 2.

---

# 36. JCS Conformance

Store official RFC 8785 vectors as fixtures.

Test:

- duplicate keys,
- Unicode,
- escaping,
- nested objects,
- numbers,
- `-0`,
- exponential notation,
- property ordering.

The project MUST NOT invent new conformance vectors as a substitute for the official vectors.

Project-specific canonical fixtures SHOULD additionally cover all DPP schemas.

---

# 37. Multi-Agent Demonstration

The first meaningful demo MUST be an orchestrated software patch workflow.

```text
ORCHESTRATOR
    |
    +-- Research Agent
    |      Decision D1
    |
    +-- Test Agent
    |      Decision D2
    |
    +-- Security Agent
    |      Decision D3
    |
    +-- Orchestrator
           Decision D4
           parent_decisions:
               D1
               D2
               D3
```

Example final Frame:

```text
P1
P2
P3
```

Example final resolution:

```text
P1 selected
P2 rejected
P3 rejected
```

Sub-agent Decision outputs MAY be referenced as parent Decisions.

This demonstrates the intended role of DPP:

> a compact signed checkpoint inside an otherwise complex agent trace.

---

# 38. Trace-System Boundary

Do NOT add these to DPP core:

- token logs,
- message traces,
- tool-call schemas,
- agent spawn events,
- process telemetry,
- memory logs,
- model internals,
- browser events.

Existing observability systems may produce those artifacts.

DPP can reference their hashes as evidence or parent outputs.

DPP asks:

> What decision state was signed?

It does not ask:

> What happened during every millisecond of the agent run?

---

# 39. Security Boundary

DPP provides:

- content integrity,
- signature authenticity relative to a verification key,
- Frame binding,
- Decision binding,
- candidate closure,
- exhaustive status accounting,
- evidence commitment,
- parent Decision graph verification,
- tamper detection,
- deterministic representation.

DPP does not provide:

- objective truth,
- decision correctness,
- Frame completeness,
- genuine consideration,
- genuine execution,
- honest evidence,
- non-collusion,
- physical human presence,
- causal necessity,
- legal liability.

---

# 40. Repository Layout

```text
dpp/
├── README.md
├── SPEC.md
├── LICENSE
├── Cargo.toml
├── Cargo.lock
├── src/
│   ├── main.rs
│   ├── cli.rs
│   ├── canonical.rs
│   ├── crypto.rs
│   ├── dsse.rs
│   ├── intoto.rs
│   ├── identity.rs
│   ├── frame.rs
│   ├── decision.rs
│   ├── approval.rs
│   ├── projection.rs
│   ├── graph.rs
│   ├── verify.rs
│   └── errors.rs
├── schema/
│   ├── frame.json
│   ├── decision.json
│   └── approval.json
├── fixtures/
│   ├── jcs/
│   ├── dpp/
│   └── multi-agent/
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
│   └── adversarial.rs
└── examples/
    ├── patch-selection/
    └── orchestrated-agent/
```

---

# 41. Dependency Discipline

Prefer maintained libraries for:

- DSSE,
- RFC 8785,
- Ed25519,
- SHA-256,
- strict JSON parsing,
- did:key decoding.

Do NOT implement:

- custom cryptographic primitives,
- custom PAE,
- custom DSSE envelopes,
- custom canonical JSON.

Use project code for:

```text
DPP semantics
DPP validation
DPP projections
DPP graph handling
DPP verification
CLI
tests
```

---

# 42. Future Work

Not part of v1.2:

## External Frame Authorities

Independently establish candidate universes.

## Counterfactual Evidence

Attach signed alternate executions.

Do not call these causal proofs automatically.

## Selective Disclosure

Merkle inclusion proofs or zero-knowledge techniques.

## Transparency

Optional anchoring in transparency logs.

## Policy Layer

Application-specific requirements such as:

```text
max unresolved = 0
required evidence = true
required human approval = true
```

These belong above the cryptographic verifier.

## Trust Policies

Future policy layers MAY define:

- authorized Frame authorities,
- authorized Decision actors,
- required specialist roles,
- approval quorum,
- parent Decision authority.

---

# 43. Versioning

Predicate versions are explicit.

Breaking semantic changes require a new predicate version.

Implementations MUST NOT silently reinterpret unknown security-significant fields.

Unknown optional fields MAY be tolerated only when their semantics cannot alter interpretation.

A future protocol version may replace fields or semantics; v1.2 verification remains fixed.

The `/v1` predicate semantics defined by this specification are immutable for the duration of the v1 implementation. A verifier supporting `/v1` MUST continue to interpret those predicates according to their v1 semantics after later protocol versions are introduced.

---

# 44. Definition of Done

The reference implementation is complete when:

- [ ] Frame predicate schema exists.
- [ ] Decision predicate schema exists.
- [ ] Approval predicate schema exists.
- [ ] RFC 8785 JCS conformance passes.
- [ ] DSSE interoperability works.
- [ ] Ed25519 signatures work.
- [ ] Reference-profile did:key binding works offline.
- [ ] SHA-256 content addressing works.
- [ ] Frame hash is deterministic.
- [ ] Decision hash is deterministic.
- [ ] Subject projections are deterministic and verified.
- [ ] Candidate closure is enforced.
- [ ] Exhaustive candidate accounting is enforced.
- [ ] Duplicate candidates within a status collection are rejected.
- [ ] `evaluations` do not satisfy candidate accounting.
- [ ] `unresolved` is visibly distinct from `rejected`.
- [ ] Parent Decision references are recursively verified at full depth.
- [ ] Every parent Decision's referenced Frame is supplied and verified.
- [ ] Parent cycles are detected.
- [ ] Missing referenced parents fail verification.
- [ ] Missing referenced parent Frames fail verification.
- [ ] Extra unreferenced parents produce warnings.
- [ ] Extra unreferenced Frames produce warnings.
- [ ] Evidence hashes are independently verified.
- [ ] Approval binding works.
- [ ] Official JCS vectors pass.
- [ ] Omitted/null/empty representation rules are enforced.
- [ ] Canonicalization invariance tests pass.
- [ ] Adversarial tests pass.
- [ ] Multi-agent fixture works end-to-end.
- [ ] `--kind` is mandatory for `dpp verify`.
- [ ] `--kind` / `predicateType` mismatch fails verification.
- [ ] Rejection CLI binding is deterministic and dangling options fail.
- [ ] Clean checkout builds offline.
- [ ] CLI returns non-zero for invalid verification.
- [ ] Verification succeeds with network access disabled for all self-contained fixtures.
- [ ] No hidden network runtime dependency exists.
- [ ] README states exactly what DPP proves and does not prove.

---

# 44A. DPP/1.2 Reference-Profile Clarifications

The reference implementation applies the following resolved choices to the frozen `/v1` predicate semantics. These choices govern parsing, signing, verification, CLI behavior, and resource handling; they do not redefine the predicate fields or their meanings.

1. The target is a Rust binary crate named `dpp`, with the full Frame, Decision, Approval, CLI, experimental library, recursive verification, fixture, and adversarial-suite surface.
2. `SPEC.md` and `README.md` are the frozen protocol documents. Reference-profile clarifications are versioned here and in the implementation plan.
3. The implementation uses current stable Rust and records the tested `rustc` and `cargo` versions.
4. Maintained crates are used for CLI parsing, JSON, RFC 8785, SHA-256, Ed25519, PKCS#8, base64, base58btc, DSSE, in-toto Statement types, and did:key. Dependencies are locked and vendored for offline builds.
5. Identity is restricted to offline Ed25519 `did:key` values formed from multicodec `0xed01` and a 32-byte public key. No network resolution or other DID method is used.
6. Private keys are raw 32-byte Ed25519 seeds or Ed25519 PKCS#8 PEM. Unix key files must be owner-only. Encrypted keys use a no-echo TTY prompt, with `DPP_KEY_PASSPHRASE` only as an explicitly warned non-interactive fallback.
7. Candidate, policy, input, and evidence arguments are filesystem paths to regular, non-symlink files. Paths and filenames are never serialized into predicates.
8. `--artifacts <dir>` scans direct children only, ignores symlinks, non-regular files, and hidden files, and indexes files by raw-byte SHA-256. Unreferenced files warn; missing referenced digests fail.
9. Supplying `--artifacts` asserts every digest referenced by the loaded graph. Omitting it performs structural verification and explicitly reports that artifact availability is not asserted.
10. Signing requires artifacts only for files the signer hashes locally. Ancestor artifacts are not required unless an artifact directory is supplied.
11. Signers apply DPP array ordering and then RFC 8785 JCS to the complete Statement. Verifiers require byte-for-byte canonical payloads and reject duplicate keys, non-canonical numbers or ordering, invalid UTF-8, non-I-JSON values, and prohibited nulls.
12. Unknown fields are rejected in `/v1` Statements and predicates. JSON Schemas use `additionalProperties: false`, and runtime parsers are strict.
13. Predicate hash fields use `sha256:<64-lowercase-hex>`; `subject.digest.sha256` uses the bare 64-lowercase-hex value. Each Statement has exactly one subject and no additional digest algorithms.
14. DSSE envelopes contain exactly `payloadType`, `payload`, and `signatures`. The payload type is exactly `application/vnd.in-toto+json`, payload base64 is padded RFC 4648, and signatures are non-empty. Redundant signatures must all use the predicate actor key.
15. Every Frame authority, Decision actor, and Approval actor has a required descriptive `type` of `human`, `ai`, or `system`; it proves none of those categories.
16. Frame and Approval timestamps are non-negative Unix seconds. Decision predicates have no timestamp field; a Decision CLI timestamp is diagnostic only and is not serialized.
17. Decision collections are optional, with omission distinct from empty. `execution_context` may be empty. Rejection evidence is a required array that may be empty. `operation` is arbitrary non-empty text, and runtime hashes use the DPP SHA-256 form.
18. Uniqueness is enforced for input, candidate, parent, rejection, unresolved, evidence, and exact evaluation tuples. Candidate identity is content-addressed; distinct paths with the same digest are rejected at signing.
19. Supplied Frames and parent Decisions are independently verified before content-hash indexing. Equivalent valid envelopes with the same content hash are deduplicated with a warning; malformed extras fail.
20. Default resource limits are 100 supplied attestations, 10 MiB per attestation, 100 MiB per artifact, 10,000 artifact entries, 1 GiB total artifact bytes, 10,000 graph visits, and parent depth 100. Violations are structured resource-limit errors mapped to exit code 2.
21. `dpp sign` requires one root `--frame`; `--frame-context` supplies ancestor Frames only. `--parent-decision` creates parent references, while `--parent` supplies transitive referents only.
22. `dpp sign` supports repeated `--unresolved <path>` with an optional note. Unresolved candidates are explicit and are never treated as rejected.
23. Text diagnostics go to stderr and stdout remains empty. JSON summaries go to stdout using `dpp-report/1.0`; diagnostics remain on stderr and warnings do not change a valid exit code.
24. Public exit codes are 0 for valid, 1 for verification failure, and 2 for malformed input, CLI usage, or resource-limit refusal.
25. The experimental library exposes predicate construction, key loading, signing, verification, hashing, canonicalization, and graph traversal. High-level `verify` performs full recursive verification when graph inputs are supplied.
26. `dpp keygen` is a non-normative convenience producing Ed25519 PKCS#8 PEM and printing the derived `did:key`.
27. Use of `DPP_KEY_PASSPHRASE` emits a security warning and is never the default.
28. New ambiguities follow the SPEC §45 protocol: failing test, explicit resolution, specification update, then passing test.
29. The artifact and parent-Frame rules above preserve confidential signing workflows while keeping supplied artifact directories closed and recursively verified.
30. DFS visiting state spans both Frame and Decision node types, and multiple independently valid envelopes with the same semantic content hash are treated as equivalent with a warning.
31. `--kind` / authenticated `predicateType` mismatch (§35 case 48) was ambiguous between §30 (verification failure) and the §35 CLI table (usage error, exit 2). Resolved per §45 in favor of the explicit table: the library reports a structured kind-mismatch failure and the CLI maps it to exit code 2, since the caller selected the wrong validation profile for the file. Predicate semantics are unchanged.
32. The `dpp policy` command (§46) is layered strictly above verification: it reuses the verifier's verdict unchanged, adds exit code 3 for rule violations, and defines exactly three rules (`max_unresolved`, `require_evidence_for_rejections`, `require_human_approval`, the last binary with no recency check). Trust policies remain future work.
33. Trust extension (§46.5, `dpp-policy/1.1`): authorized authority/actor/parent DID lists, inline role bindings matched against transitive parent + approval actors, and DID-distinct approval quorum over repeatable `--approval`. Parsers accept `1.0` (three-rule files unchanged) and `1.1`; trust fields under `1.0` are a parse error. Transitive closure is by content hash; unreferenced supplied files never count.
34. Transparency log (§47, `dpp-transparency/1.0`): local append-only JSONL of content hashes with RFC 6962 Merkle inclusion proofs via `dpp transparency anchor|prove|verify|root`. Anchoring requires parseable input but not verification; proofs bind to tree size; exit 1 for not-included/invalid proof. The log gives tamper-evidence and ordering only — file integrity is the operator's job.
35. External authorities (§48): keyless `dpp frame-propose` emitting a `dpp-manifest/1.0` predicate for a named DID, `dpp frame-sign` requiring key/authority agreement (closed re-hash with `--artifacts`, warned blind signing without), and an additive `frame-endorsement/v1` predicate verified under `--kind endorsement` with the Frame subject projection. Endorsement proves agreement with a hash, never independent key custody.
36. Counterfactuals (§49, additive `counterfactual/v1`): signed alternate-execution claims (premise candidate + operation, committed result) bound to an exact Decision hash, verified under `--kind counterfactual` with premise closure and result resolution. Emission stays programmatic-only (the §45 CLI ban is reaffirmed); causal-proof labeling is prohibited.
37. Selective disclosure (§50): salted redaction transport (`redaction/v1` attestation, closed concealable-field list, salts as secret key material) plus Ristretto Schnorr/DLEQ equality proofs over a `dpp-disclosure/1.0` package, verified under `--kind disclosure`. No withheld-subgraph validity proofs, no range proofs; salt reuse or leakage destroys hiding.
38. Endorsement quorum (§46.6, `dpp-policy/1.2`): threshold agreement over fully-verified frame endorsements with DID-distinct counting, self-endorsement exclusion, and optional endorser allow-list. Threshold *signing* (`frame/v2`) is deliberately deferred with rationale recorded in-spec.
39. Revocation story (§46.8, `dpp-policy/1.4`): authority-signed revocation lists (listed authorities only; monotonic; self-revocation meaningless), whole-graph revoked-actor enforcement, log-depth freshness without wall clocks, and docs-only rotation (revocation is not erasure).
40. Witness quorum (§46.9, `dpp-policy/1.5`): threshold agreement over fully-verified witness attestations with DID-distinct counting per identical log state, allow-list, and fail-closed stale/cross-log witnesses.
39. Transparency++ (§47.5/§47.6, §46.7): RFC 6962 consistency proofs via dual-mode `dpp transparency consistency` (prefix validation on emit, exact-size binding), witness-cosigned roots (`witness/v1`, genesis log-id, stale/cross-log fail-closed), and whole-graph `require_transparency_inclusion` (`dpp-policy/1.3`, CLI-supplied log, per-missing-hash violations).

---

# 45. Final Instruction to Codex

Implement this specification exactly.

Do not expand scope.

Do not create a generic trace collector.

Do not create an orchestration framework.

Do not create a memory system.

Do not invent cryptographic primitives.

Do not replace DSSE with a custom signing format.

Do not replace JCS with custom canonicalization.

Do not infer truth from signatures.

Do not treat `unresolved` as rejected.

Do not treat candidate accounting as Frame completeness.

Do not silently repair malformed attestations.

Do not create “partial verification” semantics for missing parents.

Do not invent an attestation-artifact digest.

Do not invent CLI flags for evaluations or execution context.

Build the verifier first.

Then the signer.

Then the multi-agent demo.

Then the adversarial suite.

When ambiguity appears:

1. write the failing test,
2. identify the semantic ambiguity,
3. resolve it explicitly,
4. update `SPEC.md`,
5. make the test pass.

The verifier must be able to explain:

```text
who signed this decision
which Frame it references
what candidates the Frame contains
which candidate was selected
which candidates were rejected
which candidates remain unresolved
which evidence was committed
which parent decisions were consumed
whether those parents verify
whether the graph is acyclic
whether the cryptographic commitments remain intact
```

It must also be able to state:

```text
I do not know whether the Frame was objectively complete.
I do not know whether the signer was truthful.
I do not know whether the decision was correct.
I do not know whether the agent genuinely considered the evidence.
I do not know whether causality was established.
```

That boundary is part of DPP.

**Build the verifier. Break the receipts. Then make the protocol stronger.**
---

# 46. Policy Layer Command

The cryptographic verifier (`dpp verify`) answers only whether attestations
are authentic, canonical, and internally consistent. Application-specific
quality gates belong to a separate policy command layered above it:

```bash
dpp policy \
  --decision decision.dpp.json \
  --frame frame.dpp.json \
  --artifacts ./artifacts \
  --policy policy.json \
  [--approval approval.dpp.json]
```

## 46.1 Evaluation order

1. Fully verify the referenced Decision graph exactly as `dpp verify` would.
   Cryptographic failure propagates unchanged (exit code 1); malformed input
   or usage errors propagate unchanged (exit code 2).
2. Only if verification passes, evaluate the policy rules. Any rule
   violation is exit code 3 (`policy violation`). Exit code 3 exists only on
   this command; the verifier's 0/1/2 contract is untouched.

## 46.2 Policy file

A JSON document identified by `"policy_version": "dpp-policy/1.0"`,
parsed strictly (duplicate properties, non-I-JSON values, and unknown
fields are rejected). Exactly the three rules below are defined; each is
optional and an absent rule is unchecked:

```json
{
  "policy_version": "dpp-policy/1.0",
  "max_unresolved": 0,
  "require_evidence_for_rejections": true,
  "require_human_approval": true
}
```

- `max_unresolved` (non-negative integer): the Decision's unresolved count
  MUST NOT exceed it.
- `require_evidence_for_rejections` (boolean): when true, every rejection
  MUST carry non-empty `supporting_evidence`.
- `require_human_approval` (boolean): when true, an `--approval` attestation
  MUST be supplied and MUST itself fully verify with `result: approved` and
  approval-actor `type: human`. A missing, invalid, non-approved, or
  non-human approval is a policy violation, not a usage error. No
  timestamp-recency check is performed: asserted timestamps are not time
  proof, so the rule is binary.

## 46.3 Policy report

Text diagnostics go to stderr (`[POLICY-OK]` / `[POLICY-FAIL]` lines);
`--format json` emits a versioned `dpp-policy-report/1.0` summary to stdout,
following the same envelope conventions as the verification report.
Warnings from verification pass through unchanged and never flip the
policy verdict by themselves.

## 46.4 Boundary

The policy command MUST NOT re-interpret, relax, or bypass any verification
rule. It consumes the verifier's verdict and the verified predicate; a
cryptographically invalid input never reaches rule evaluation. Trust
policies (authorized authorities, quorums, roles) are defined in §46.5;
anything beyond that section remains future work.

## 46.5 Trust rules (`dpp-policy/1.1`)

Trust answers *who* may speak, not *what* was said. The wire format carries
no role field (actor `type` is descriptive only), so roles are bound inside
the policy document itself and matched against actors observed in the
verified graph. No predicate changes; v1 verification is untouched.

Version contract: parsers accept `dpp-policy/1.0` (the three §46.2 rules
keep working unchanged) and `dpp-policy/1.1`. Trust fields present under
`1.0` are a parse error — versions are explicit, never silently
reinterpreted.

```json
{
  "policy_version": "dpp-policy/1.1",
  "authorized_frame_authorities": ["did:key:z6Mk…"],
  "authorized_decision_actors": ["did:key:z6Mk…"],
  "authorized_parent_actors": ["did:key:z6Mk…"],
  "roles": {"security": ["did:key:z6Mk…"], "testing": ["did:key:z6Mk…"]},
  "required_roles": ["security"],
  "approval_quorum": {"count": 2, "actor_type": "human"}
}
```

- `authorized_frame_authorities` (array of did:key): the bound Frame's
  authority DID MUST be listed. Every entry MUST be wellformed offline
  Ed25519 `did:key`.
- `authorized_decision_actors` (array of did:key): the root Decision actor
  DID MUST be listed.
- `authorized_parent_actors` (array of did:key): every **transitively
  referenced** parent actor DID MUST be listed. The closure is walked from
  the root's `parent_decisions` over content hashes; supplied-but-unreferenced
  files never count for or against this rule.
- `roles` (object string→array of did:key) + `required_roles` (array of
  string): each required role MUST be defined in `roles`, and MUST have at
  least one member DID among {transitive parent actors} ∪ {approval actors}.
  An undefined required role is a parse error, not a violation.
- `approval_quorum` (object `{count, actor_type?}`): `--approval` becomes
  repeatable. Every supplied approval MUST fully verify against the
  decision; distinctness counts **approver DIDs** (one actor signing twice
  counts once); every counted approval MUST be `result: approved`, and of
  the given `actor_type` when specified. Fewer qualifying approvals than
  `count` (minimum 1) is a violation. Composes independently with
  `require_human_approval`.

Violation codes: `unauthorized-frame-authority`,
`unauthorized-decision-actor`, `unauthorized-parent-actor`,
`missing-specialist-role`, `approval-quorum-unmet`. Exit code stays 3;
§46.1–46.4 apply unchanged.

---


## 46.6 Endorsement quorum (`dpp-policy/1.2`)

Threshold *agreement* over frame endorsements (§48): a policy demands that
at least `count` distinct endorsers countersigned the bound frame. This
detects lack of independent agreement; it does not prevent unilateral
frame creation (see design note below).

```json
{
  "policy_version": "dpp-policy/1.2",
  "endorsement_quorum": {
    "count": 2,
    "authorized_endorsers": ["did:key:z6Mk…"]
  }
}
```

- `count` (integer ≥ 1, required when the object is present).
  `authorized_endorsers` (optional non-empty DID array): when present, only
  listed endorsers count. Every entry MUST be wellformed offline Ed25519
  `did:key`.
- Each counted endorsement MUST fully verify (`--kind endorsement` against
  the bound frame, artifact rules honored when `--artifacts` is supplied).
  An unverifiable endorsement fails closed (verification failure, exit 1),
  never silently uncounted. In particular, a supplied endorsement bound to
  a *different* frame is an operator error (missing-frame failure), not a
  quiet skip: explicit inputs are never silently dropped.
- Distinctness counts **endorser DIDs**: one endorser signing twice counts
  once.
- **Self-endorsement exclusion**: an endorsement whose endorser DID equals
  the frame authority DID verifies fine but MUST NOT count toward quorum —
  otherwise the threshold is theater. Excluded endorsements are reported,
  not errors.
- Version contract (same precedent as §46.5): parsers accept `1.0` and
  `1.1` unchanged; quorum fields under older versions are a parse error.
- Violation codes: `endorsement-quorum-unmet`, `unauthorized-endorser`.
  Exit code stays 3; §46.1–46.4 apply unchanged.

### Design note: agreement vs. signing

Threshold *signing* (a `frame/v2` predicate valid iff N-of-M listed
authorities co-signed) would prevent unilateral frame creation, but costs
a new predicate version, multi-signature verification, and version
negotiation — cracking the frozen-v1 discipline for a property most
deployments can get from agreement + allow-lists. This specification
chooses threshold agreement and records threshold signing as deferred, to
be revisited only if unilateral creation (rather than undetected agreement
failure) becomes the threat to kill.

## 47.5 Consistency proofs (RFC 6962 §2.1.2)

A consistency proof shows the log at `old_size` is a prefix of the log at
`new_size` — i.e. history was only appended to, never rewritten. Old trees
are reconstructible from log prefixes, so proofs compute from the log
alone:

```bash
# Emit: prove log[0..old_size) prefixes the current log
dpp transparency consistency --log log.jsonl \
  --old-root sha256:… --old-size 3 --output cproof.json
# Verify a proof document
dpp transparency consistency --log log.jsonl \
  --old-root sha256:… --old-size 3 --proof cproof.json
```

Proof document (`dpp-consistency-proof/1.0`): exactly `proof_version`,
`old_root`, `old_size`, `new_size`, `new_root`, `nodes[]` (bare hex,
leaf-to-verification order per the RFC node set). Emitting first recomputes
the prefix root and compares it to `--old-root`: a wrong old root is a
failure (exit 1), never a proof of a lie. Verification recomputes both
roots from the log and the node set and compares all four bindings
(old/new root × old/new size). Any fork, rewrite, or truncation of the
first `old_size` entries breaks verification. Proofs bind to exact sizes;
after further appends, regenerate. Exit codes follow the transparency
convention: `0` consistent · `1` inconsistent/invalid · `2` usage,
malformed input, or resource-limit refusal.

## 47.6 Witness-cosigned roots

A witness attests it saw a particular log state. New additive predicate
(`witness/v1`); v1 semantics untouched:

```json
{
  "predicateType": "https://github.com/reallyunintended/dpp/predicate/witness/v1",
  "predicate": {
    "log_id": "sha256:<genesis entry bytes>",
    "root": "sha256:<tree root>",
    "tree_size": 42,
    "witness": {"id": "did:key:z6Mk…", "type": "system"},
    "statement": "Quarterly witness cosign.",
    "timestamp": 1760000000
  }
}
```

- `log_id` is SHA256 of the first entry's canonical bytes (genesis
  binding). It kills cross-log replay with no extra flags; empty logs are
  unwitnessable by construction.
- Subject is `{name: "transparency-root", digest: {sha256: <root-hex>}}`.
  `statement` is optional, non-empty when present.

```bash
dpp witness-cosign --log log.jsonl --key witness.key \
  [--statement "..."] --output w.dpp.json

dpp verify w.dpp.json --kind witness --log log.jsonl
```

Signing recomputes root and size from the log; verification checks
signature, canonicality, schema, subject, recomputes the log-id/root/size
from the supplied `--log`, and compares all three. A witness for a stale
root, a wrong size, or another log fails closed. Witnesses say nothing
about entry *validity* — only that this witness saw that root at that
size. Multi-witness operation is multiple attestations; quorum semantics
over witnesses belong to policy, not here.

## 46.7 Transparency inclusion (`dpp-policy/1.3`)

Whole-graph anchoring as an acceptance gate: the decision hash, its frame
hash, and every transitively referenced parent and parent-frame hash MUST
each appear in the supplied transparency log.

```json
{"policy_version": "dpp-policy/1.3", "require_transparency_inclusion": true}
```

```bash
dpp policy --decision d.dpp.json --frame f.dpp.json … \
  --policy p.json --transparency-log audit-log.jsonl
```

- The rule is boolean-shaped; the log travels on the CLI (`--transparency-log`),
  not in the policy file — paths don't travel, digests do. A set rule with
  no supplied log is a violation (the policy demands evidence the caller
  didn't bring), not a usage error.
- Evaluation reuses the already-verified graph (all hashes known
  post-verify); the log is read with the standard strictness. Each missing
  hash yields a `transparency-inclusion-missing` violation; exit code stays 3.
- Version contract per precedent: `1.0`–`1.2` parse unchanged; the rule
  under older versions is a parse error.
- What it proves: each committed hash existed in that log file at verify
  time. It proves nothing about log integrity (see §47 trust statement),
  entry validity, or who anchored what.
## 46.8 Revocation and freshness (`dpp-policy/1.4`)

Compromise response without trusted time and without touching the
verifier: signatures made by a compromised key stay mathematically valid
forever — revocation is a *policy* judgment layered above verification.

### Revocation lists

New additive predicate (`revocation/v1`); v1 semantics untouched:

```json
{
  "predicateType": "https://github.com/reallyunintended/dpp/predicate/revocation/v1",
  "predicate": {
    "revocation_authority": {"id": "did:key:z6Mk…", "type": "system"},
    "revoked": ["did:key:z6Mk…", "did:key:z6Mk…"],
    "reason": "Key material exfiltrated in incident INC-5520.",
    "timestamp": 1760000000
  }
}
```

- `revoked` is a non-empty unique sorted DID array. `reason` is optional,
  non-empty when present. Subject is `{name: "revocation-list", digest:
  {sha256: <SHA256 over JCS(sorted revoked array)>}}` — content-addressed
  and deterministic.
- Trust root: policy names `revocation_authorities: [did…]`. A revocation
  attestation counts ONLY if it fully verifies AND its authority is listed.
  Self-revocation signed by the compromised key itself is meaningless (an
  attacker does not self-revoke) and is therefore not a mechanism: there is
  no special self path, only listed authorities.
- Revocations are monotonic: once revoked, always revoked. Multiple files
  union by DID. No expiry on revocation entries; freshness of revocation
  *data* (how recently the operator fetched it) is the operator's problem
  and is stated as such wherever revocations are documented.

```bash
dpp policy --decision d.dpp.json --frame f.dpp.json … \
  --policy p.json --revocation rev-2026-09.json [--revocation older.json]
```

Enforcement scope: **every DID in the verified graph** — frame authority,
decision actor, transitive parent actors, approval actors, counted
endorsers. Any hit yields a `revoked-actor` violation naming the DID
(exit 3). Unlisted-authority lists are ignored (with no error — an
organization may hold several authorities' lists and supply the relevant
subset).

### Freshness without trusted time

```json
{"policy_version": "dpp-policy/1.4",
 "require_transparency_inclusion": true,
 "max_anchor_depth": 1000}
```

The root decision's anchor index in the supplied log must satisfy
`log_size - index <= max_anchor_depth` (non-negative integer). Position,
never timestamps: the log operator controls ordering but backdating a
position requires rewriting history, which consistency proofs detect.
Applies to the root decision anchor only — depth composes badly across
old-but-valid ancestors (documented limitation, not a bug). No wall-clock
`max_age` exists anywhere in this specification, deliberately: asserted
timestamps cannot honestly support expiry. Missing log with either rule
set is a violation, not a usage error.

### Lost keys (guidance, not protocol)

Rotation is an organizational ceremony, not cryptography: generate a new
DID, update every authorized list, anchor the new DID's first appearance
in the transparency log for first-seen evidence. Old attestations remain
valid history — revocation is not erasure, and MUST NOT be presented as
such. There is deliberately no rotation attestation: pre-loss it adds
nothing over a list update, post-loss its signer is gone.

# 47. Transparency Log

An optional, local, append-only log that timestamps *which content hashes
existed at which log positions*. It provides tamper-evidence and ordering
for anchored hashes. It does NOT provide third-party trust: log-file
integrity is the operator's job, and anchoring a hash says nothing about
whether the attestation behind it verified.

## 47.1 Log file

`dpp-transparency/1.0`. One JSON object per line (JSONL), indexes dense
from 0 with no gaps:

```json
{"index": 0, "hash": "sha256:<attestation content hash>", "kind": "decision", "timestamp": 1760000000}
```

- `hash` is a Frame or Decision *content* hash (`sha256:<hex>`), stable
  across re-enveloping. `kind` is `frame` or `decision`. `timestamp` is
  asserted Unix seconds (same caveats as attestation timestamps).
- Lines are parsed strictly: valid UTF-8, duplicate properties rejected,
  unknown fields rejected, `index` MUST equal the line number.
- Resource caps: implementations refuse logs beyond their entry-count and
  file-size limits instead of reading unbounded input.

## 47.2 Merkle construction (RFC 6962 style)

- Entry bytes: JCS canonical form of the entry object.
- Leaf: `SHA256(0x00 ‖ entry_bytes)`.
- Node: `SHA256(0x01 ‖ left ‖ right)`; an odd node is promoted unchanged.
- The tree root and size identify a log state. No new primitives; domain
  separation follows RFC 6962 §2.1.

## 47.3 Commands

```bash
dpp transparency anchor --log log.jsonl (--attestation f.dpp.json | --hash sha256:…) [--kind frame|decision] [--timestamp u]
dpp transparency prove   --log log.jsonl --hash sha256:… --output proof.json
dpp transparency verify  --log log.jsonl --hash sha256:… [--proof proof.json]
dpp transparency root    --log log.jsonl
```

- `anchor` requires a parseable envelope (unparseable input is a usage
  error) but deliberately does NOT require full verification: timestamping
  a claim and judging it stay separate operations. Anchoring an already
  anchored hash appends a new entry; history is the point.
- `prove` emits `{leaf_index, tree_size, root, siblings[]}` where siblings
  run leaf-to-root. `verify` recomputes the tree, checks leaf inclusion,
  and additionally checks the proof path when supplied.
- Proofs bind to a tree size: after further appends the caller regenerates
  the proof. Stale-size proofs fail verification.
- Exit codes: `0` success/included · `1` not-included or proof invalid ·
  `2` usage, malformed input, or resource-limit refusal.

## 47.4 Proof document (`dpp-proof/1.0`)

```json
{
  "proof_version": "dpp-proof/1.0",
  "leaf_index": 1,
  "tree_size": 3,
  "root": "sha256:<hex>",
  "siblings": ["sha256:<hex>", "sha256:<hex>"]
}
```

Sibling hashes are bare 64-hex (fixed 32 bytes); `root` uses the DPP
`sha256:` form. Parsed strictly like every other document in this
specification.

---

# 48. External Frame Authorities

Verification already supports foreign frames: signatures are checked
against the declared `frame_authority.id`, and policy can allow-list
authorities. What was missing is *becoming* an authority without sharing
private keys, and exhibiting that two systems independently agreed on one
universe. This section defines both. Nothing here alters v1 predicate
semantics; the endorsement predicate is a new additive type.

## 48.1 Frame proposal (keyless handoff)

A proposer without keys emits the exact predicate bytes an authority is
asked to sign:

```bash
dpp frame-propose --policy policy.md --candidate P1.diff \
  --authority-did did:key:z6Mk… --authority-type system \
  --timestamp 1760000000 --output manifest.json
```

`manifest.json` (`dpp-manifest/1.0`) contains exactly `manifest_version`
and `predicate`; the predicate is a complete Frame predicate whose
`frame_authority.id` is pre-filled with the requested DID. It is parsed
with the same strictness as every other document in this specification
(duplicate properties, non-I-JSON values, unknown fields rejected). Path
hashing, sorting, and uniqueness rules are identical to `dpp frame`.

## 48.2 Signing a manifest

```bash
dpp frame-sign --manifest manifest.json --key authority.key \
  [--artifacts ./artifacts] --output frame.dpp.json
```

- The signing key MUST derive to the manifest's requested authority DID;
  mismatch is a usage error (exit 2).
- With `--artifacts`, every manifest digest is re-hashed from local files
  and compared before signing; any mismatch fails (exit 1) and nothing is
  signed. Without `--artifacts` the manifest is signed as-is with an
  explicit warning that no local artifact check was performed.
- Output is a standard Frame attestation, verifiable exactly like one
  produced by `dpp frame`.

## 48.3 Frame endorsement (countersignature)

An independent system countersigns a universe it agrees with:

```json
{
  "predicateType": "https://github.com/reallyunintended/dpp/predicate/frame-endorsement/v1",
  "predicate": {
    "frame_hash": "sha256:<hex>",
    "endorser": {"id": "did:key:z6Mk…", "type": "system"},
    "statement": "CI run #4417 enumerated candidates via fuzzer corpus.",
    "timestamp": 1760000000
  }
}
```

- `frame_hash` references the endorsed Frame's content hash. `endorser`
  carries identity plus descriptive `type` (same human/ai/system
  vocabulary, same guarantees: none). `statement` is optional and, when
  present, MUST be non-empty. `timestamp` is asserted Unix seconds.
- Subject is the Frame projection (`decision-frame` + frame hex): the
  endorsement is *about* that Frame. There is no endorsement content hash
  of its own, mirroring Approval.

```bash
dpp endorse --frame frame.dpp.json [--artifacts ./artifacts] \
  [--statement "..."] --key endorser.key --output endorsement.dpp.json
```

The referenced Frame is fully verified first (artifact rules honored when
supplied); failure blocks signing. Endorser DID equal to the Frame
authority DID warns (vacuous but not invalid).

## 48.4 Verifying an endorsement

```bash
dpp verify endorsement.dpp.json --kind endorsement --frame frame.dpp.json
```

`--kind` gains `endorsement`. Verification runs the standard steps 1–12:
envelope, payload type, statement, predicate type, DSSE signature with
actor/key binding against `endorser.id`, canonicality, schema,
subject-equals-frame-projection, then resolution of `frame_hash` against
the supplied Frame with full Frame verification. There is no candidate
accounting, no parents, no evidence step: endorsements carry none.
`--kind`/predicateType mismatch rules apply unchanged.

## 48.5 Non-claims

Endorsement establishes only that the endorser signed agreement with the
exact Frame hash at the asserted timestamp. It does NOT establish that
the endorser's key is held by a different operator than the authority's
(one operator can hold both keys), that the endorser independently
recomputed the universe, or that the universe is complete. Organizational
independence of key custody is checkable in principle (e.g. distinct
authorized DIDs) but is outside this command.

---

# 49. Counterfactual Evidence

A counterfactual is a signed claim about an *alternate* execution: had
`operation` run against `candidate`, the actor claims it produced `result`.
It is programmatic-only: the v1.2 CLI ban on evaluation/emission flags
(§45) is reaffirmed here, and no signing command or flag in this
specification emits counterfactuals. Libraries and future tooling MAY emit
them. Nothing here alters v1 predicate semantics; this is a new additive
predicate type.

## 49.1 Predicate

```json
{
  "predicateType": "https://github.com/reallyunintended/dpp/predicate/counterfactual/v1",
  "predicate": {
    "decision_hash": "sha256:<the decision this is counterfactual to>",
    "counterfactual_actor": {"id": "did:key:z6Mk…", "type": "ai"},
    "premise": {"candidate": "sha256:<P2>", "operation": "test_suite"},
    "result": "sha256:<result-artifact>",
    "note": "Suite would have failed on the ABA race.",
    "timestamp": 1760000000
  }
}
```

- `decision_hash` references the exact Decision this claim is counterfactual
  to. `premise.candidate` MUST belong to that Decision's bound Frame;
  a counterfactual about an out-of-frame candidate is meaningless.
- `premise.operation` is arbitrary non-empty text. `result` commits to the
  claimed alternate-execution artifact. `note` is optional and, when
  present, MUST be non-empty. `timestamp` is asserted Unix seconds.
- Subject reuses the decision binding (`name: "decision"`, digest =
  `decision_hash` hex), mirroring Approval: the counterfactual is *about*
  that Decision. There is no counterfactual content hash of its own.

## 49.2 Verification

```bash
dpp verify cf.dpp.json --kind counterfactual --decision decision.dpp.json \
  --frame frame.dpp.json --artifacts ./artifacts
```

`--kind` gains `counterfactual`. Verification mirrors the Approval path:
envelope, payload type, statement, predicate type, DSSE signature with
actor/key binding against `counterfactual_actor.id`, canonicality, schema,
subject-equals-decision-projection, then loading and fully verifying the
referenced Decision graph with hash comparison. Additionally: the premise
candidate MUST close against the bound Frame's candidate set, and `result`
MUST resolve when `--artifacts` is supplied. A counterfactual never
satisfies candidate accounting and never moves a candidate between status
buckets.

## 49.3 Causal-proof prohibition

A verified counterfactual establishes only that the actor signed this
alternate-execution claim for this Decision hash. It does NOT establish
that the operation occurred, that the result is truthful, that the signer
inspected anything, or — critically — any causal "would have" relationship.
Implementations MUST NOT label counterfactuals as causal proofs, MUST NOT
treat them as evidence backing a rejection, and MUST NOT let them satisfy
accounting. UI text stating otherwise is non-conformant.

---

# 50. Selective Disclosure

A holder exhibits part of a signed decision while keeping the rest
computationally hidden, and optionally proves zero-knowledge equality
statements about concealed fields. This section defines a salted-redaction
transport plus Ristretto Schnorr/DLEQ proofs. It does NOT define withheld-
subgraph validity proofs (proving a hidden parent graph verifies needs
SNARK circuits — see §50.5), range proofs, or any third-party ceremony.
No v1 predicate semantics change; all new types are additive.

## 50.1 Concealable fields (closed list)

Only these decision-predicate locations may be concealed, addressed by
field path:

```text
rejections[i].reason
unresolved[i].note
evaluations[i].operation
execution_context.model_id
```

Approval `reason` follows the identical scheme in a later revision; this
version scopes concealment to decision predicates.

## 50.2 Redaction attestation

`dpp sign --conceal <field-path> … --salts-out salts.json` signs the
decision normally and additionally emits a signed `redaction/v1`
attestation:

```json
{
  "predicateType": "https://github.com/reallyunintended/dpp/predicate/redaction/v1",
  "predicate": {
    "decision_hash": "sha256:<…>",
    "redactor": {"id": "did:key:z6Mk…", "type": "ai"},
    "concealed": [
      {"field": "rejections[0].reason", "digest": "sha256:<salt‖value>",
       "commitment": "<64-hex compressed Ristretto>"}
    ],
    "timestamp": 1760000000
  }
}
```

- `digest = SHA256(32-byte-salt ‖ UTF-8 field value)`. Salts are 256-bit
  from a CSPRNG, unique per field, written ONLY to `salts.json` (never into
  any attestation, log, or error message). `salts.json` is secret key
  material: owner-only permissions, same handling as private keys.
- Each concealed entry also carries a Pedersen `commitment`
  (`C = m·G + r·H` over Ristretto255, §50.4) binding the hidden value to
  the signature; the matching blinding `r` is stored ONLY in `salts.json`
  as `blind_hex`. Without the attested commitment, proofs would attest an
  unbound statement.
- Field paths MUST resolve against the signed predicate; dangling paths
  are a usage error and nothing is signed. Duplicate paths are rejected.
- Subject reuses the decision binding. The redaction attestation verifies
  under `--kind redaction` like Approval: signature, canonicality, schema,
  subject, referenced-decision graph verification, hash compare.

## 50.3 Disclosure packages (holder-side)

```bash
dpp disclose --redaction redaction.dpp.json --salts salts.json \
  --reveal rejections[0].reason [--dleq rejections[0].reason:evaluations[0].operation] \
  --output package.json
```

The package contains the redaction attestation, the revealed
`(field, salt, value)` triples, and any requested proofs. Verification
recomputes every revealed digest; unrevealed fields remain salted hashes
the verifier cannot open. Revealing nothing is valid (empty revelation
proves only the redaction attestation itself).

Package document (`dpp-disclosure/1.0`): exactly `package_version`,
`redaction` (embedded envelope), `revealed` (array of
`{field, salt_hex, value}`), `proofs` (array, possibly empty; §50.4).

## 50.4 Equality proofs (Ristretto Schnorr/DLEQ)

Curve: Ristretto255. Generators: `G` = RISTRETTO_BASEPOINT_POINT,
`H = hash_to_scalar("dpp-disclosure:v1:H") * G` (nothing-up-my-sleeve,
test-vectored). Field values map to scalars via SHA-512 hash-to-scalar of
UTF-8 bytes. Fiat-Shamir challenges are SHA-512 over canonical proof
transcript bytes. Scalars/r Scalars use SHA-512; nonces MUST be fresh
CSPRNG output in production (deterministic nonces only in test vectors).

- **Opening proof** (Schnorr): knowledge of `(value, blinding)` with
  `C = value*G + blinding*H` for the commitment published alongside the
  concealed digest. Binds the prover to the hidden content without
  revealing it.
- **Equality-to-public** (Chaum-Pedersen DLEQ): the committed value equals
  a published Ristretto point (e.g. a digest mapped into the group),
  proving "this hidden field equals that public value".
- **Cross-commitment equality** (DLEQ): two commitments in different
  attestations hide the same value (e.g. a reason repeated in a parent
  and child), proving linkage across a pruned graph without revealing
  either side.

Proof encodings are fixed-size little-endian scalars/points with a
1-byte tag; exact layouts are test-vectored in `tests/disclosure.rs`.
`dpp verify --kind disclosure` checks the redaction attestation, all
revealed digests, and every attached proof. It also enforces:

- The redactor DID MUST equal the decision actor DID (also under
  `--kind redaction`). Anyone else could commit to invented values.
- Every revealed value MUST equal that field in the supplied decision. A
  matching digest alone only shows what the redactor committed to.
- A linked redaction MUST NOT contradict an entry already present for the
  same decision and field. One for the package's own decision MUST have the
  same redactor. For any other decision, the report names the signer and the
  verifier has to judge whether to trust it: that decision is not checked.
- Field paths have exactly one spelling (`[0]`, never `[00]` or `[+0]`).

## 50.5 Explicit limits

- No withheld-subgraph validity proofs: nothing here proves a hidden
  parent graph verifies. Withhold contents and you withhold their proof;
  hashes preserve binding, not validity. A SNARK backend (Groth16 with
  ceremony, or a zkVM against the offline-first ethos) is future work with
  its own tradeoff document, not a silent extension of this section.
- No range proofs, no set-membership beyond equality, no key-rotation
  interaction: salts and blindings are per-field ephemera, unrelated to
  actor keys.
- Salt reuse across fields, low-entropy salts, or committing `salts.json`
  to any shared store destroys hiding completely. Tooling warns; discipline
  does the rest.

## 46.9 Witness quorum (`dpp-policy/1.5`)

Threshold agreement over witness-cosigned log states (§47.6): a policy
demands that at least `count` distinct witnesses saw the *same* log state.

```json
{
  "policy_version": "dpp-policy/1.5",
  "witness_quorum": {
    "count": 2,
    "authorized_witnesses": ["did:key:z6Mk…"]
  }
}
```

- `count` (integer ≥ 1, required when the object is present).
  `authorized_witnesses` (optional non-empty DID array): when present, only
  listed witnesses count. Every entry MUST be wellformed offline Ed25519
  `did:key`.
- Each counted witness attestation MUST fully verify (`--kind witness`
  against the supplied transparency log): signature, canonicality, schema,
  subject, and recomputed log-id/root/size comparison. Stale roots, wrong
  sizes, and cross-log replays fail closed (verification failure, exit 1),
  never silently uncounted.
- Distinctness counts **witness DIDs**: one witness cosigning twice counts
  once.
- **Same-state requirement**: quorum is satisfied iff some single
  `(log_id, root, tree_size)` state has at least `count` distinct
  qualifying witnesses. Two valid witnesses of *different* roots prove
  nothing jointly; a mixed set with no state reaching quorum fails with
  `witness-quorum-unmet`.
- Missing `--transparency-log` (or missing `--witness` files) with the rule
  set is a violation, not a usage error — matching the inclusion-rule
  precedent.
- Version contract per precedent: `1.0`–`1.4` parse unchanged; the rule
  under older versions is a parse error.
- Violation codes: `witness-quorum-unmet`, `unauthorized-witness`. Exit
  code stays 3; the verifier is untouched.
