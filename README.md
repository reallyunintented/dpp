# DPP — Decision Provenance Protocol

> **A signed decision checkpoint for AI and multi-agent systems.**

DPP records a decision against a **bounded candidate universe** and makes the resulting claim independently verifiable.

It does not try to understand what an AI "really thought."

It does not try to prove that a decision was correct.

It answers a smaller, much more concrete question:

> **What decision state did this actor cryptographically commit to?**

---

## Versioning and Stability

DPP/1.2 is an experimental reference specification, not a frozen industry standard.

Predicate versions are explicit. Breaking semantic changes require a new predicate version (for example `/v2`).

The `/v1` predicate semantics defined by DPP/1.2 are immutable for the duration of the v1 implementation. A verifier supporting `/v1` must continue to interpret those predicates according to their v1 semantics after later protocol versions are introduced.

The reference predicate identifiers are protocol identifiers. Implementations MUST use the exact v1 identifiers defined by the specification and MUST NOT silently reinterpret them.

Nothing in this repository should be treated as production-ready infrastructure until the reference verifier and adversarial suite both pass.

## Reference Implementation Status

This repository is the Rust reference implementation of DPP/1.2: offline-first
verifier (`dpp verify`), signer (`dpp keygen`, `dpp frame`, `dpp sign`,
`dpp approve`), multi-agent demo fixtures, RFC 8785 conformance vectors, and
the SPEC §35 adversarial suite. All five build phases are complete:
`cargo build --offline` and `cargo test --offline` pass from a clean checkout
with no network access, and verification performs zero network syscalls.

New users should start with `GUIDE.md`, a hands-on how-to covering keys,
frames, decisions, approvals, multi-agent parent graphs, and troubleshooting
(every command there is validated against the binary).

Organizational acceptance gates (max unresolved, mandatory evidence, human
sign-off) are enforced by `dpp policy`, a separate command layered above
verification — see SPEC §46 and `GUIDE.md` §8. Verification itself stays
purely cryptographic. Trust rules (authorized DIDs, inline roles, approval
quorum over repeatable `--approval`) are `dpp-policy/1.1`, also §8. Threshold
agreement over frame endorsements (DID-distinct quorum, self-endorsement
exclusion) is `dpp-policy/1.2`, same section. Witness quorum over identical
log states is `dpp-policy/1.5`. Optional
timestamping of content hashes in a local Merkle transparency log
(`dpp transparency`) is §9. Counterfactual alternate-execution claims
(programmatic-only, never causal proofs) are SPEC §49 and GUIDE §11.
Selective disclosure (salted redaction + Ristretto equality proofs,
SPEC §50, GUIDE §12) exhibits parts of a decision while keeping the rest
hidden — with no withheld-validity proofs. Compromise response is
revocation lists from policy-named authorities plus log-depth freshness
(`dpp-policy/1.4`, GUIDE §13) — signatures stay valid, revocation is policy. Transparency grows teeth:
consistency proofs, witness-cosigned roots, and a whole-graph inclusion
policy rule (`dpp-policy/1.3`). External systems become frame authorities
without sharing keys via `dpp frame-propose` / `dpp frame-sign`, and exhibit
independence by countersigning frames (`dpp endorse`, SPEC §48, GUIDE §10).

Tested toolchain:

- `rustc 1.98.1`
- `cargo 1.98.1`

The crate is experimental and pre-1.0.

---

## The Problem

Modern AI workflows increasingly look like this:

```text
                         ORCHESTRATOR
                              |
              +---------------+---------------+
              |               |               |
              v               v               v
          research          tests         security
           agent            agent           agent
              |               |               |
             D1              D2              D3
              \               |               /
               +--------------+--------------+
                              |
                              v
                           D4
```

---

## What DPP Proves

DPP provides a signed decision checkpoint relative to a **signed Bounded Decision Frame**. Verification establishes that the relevant attestations are authentic, canonical, internally consistent, bound to the same Frame, and that candidate accounting, committed evidence hashes, and parent-Decision references remain intact.

Candidate accounting is exhaustive **relative to the signed Frame**. DPP does not establish that the Frame itself contains every objectively relevant candidate.

DPP does not prove that a decision is correct, that evidence is truthful, that a signer genuinely considered the evidence, or that a causal relationship has been established.

The distinction is deliberate: DPP records **what decision state an actor cryptographically committed to**, not what the actor "really thought."

## Frame-Origin Limitation

This is a first-class limitation, not a footnote.

A malicious or mistaken Frame authority may omit a candidate before signing:

```text
actual universe:
A B C D

signed Frame:
A B C
```

A correct verifier establishes:

> The Frame authority signed a candidate universe containing A, B, and C.

It cannot establish:

> A, B, and C were the objectively complete universe.

DPP is therefore strongest when Frames are generated or constrained by an independent system (a CI system, fuzzer, solver, or workflow engine). DPP v1.2 supports independent Frame authorities but does not require them. Never treat candidate accounting as Frame completeness.

## Parent Decisions

Parent Decisions are verified at **full depth**. A parent Decision is not a reduced or "ancestor-lite" verification class. Every Decision must have its referenced Frame available and verified, including every parent Decision encountered recursively.

The verification CLI therefore accepts repeatable Frame inputs and resolves Frames by computed `frame_hash`, not by filename or argument position:

```bash
dpp verify decision.dpp.json \
  --kind decision \
  --frame frame.dpp.json \
  --frame d1-frame.dpp.json \
  --frame d2-frame.dpp.json \
  --parent d1.dpp.json \
  --parent d2.dpp.json \
  --artifacts ./artifacts
```

`--parent` supplies a parent Decision referent. `--parent-decision` on `dpp sign` creates a parent reference by computing the parent Decision hash. `--frame` MAY be repeated during verification so the verifier can resolve the root Decision and every transitively referenced parent Decision to its signed Frame.

A referenced parent or referenced Frame that cannot be resolved is a verification failure. There is no partial verification mode in v1.2.

## CLI and Wire-Format Boundaries

`--kind` is required for every `dpp verify` invocation. It selects the semantic validation profile and MUST agree with the authenticated in-toto `predicateType`; it is not itself a cryptographic security mechanism.

The v1.2 CLI does not expose flags for arbitrary `evaluations` or `execution_context` entries. Those fields are part of the wire format and MAY be emitted programmatically or by future tooling.

CLI evidence paths are local lookup conveniences only. Serialized DPP predicates identify artifacts by their committed SHA-256 digests, not by filesystem paths or filenames.

## Candidate Resolution

Every Frame candidate is accounted for exactly once in `selected`, `rejected`, or `unresolved`. An `evaluation` does not constitute a candidate status assignment and does not satisfy candidate accounting. A candidate MUST NOT occur more than once within an individual status collection.

`unresolved` is a valid signed state, not a cryptographic failure. It means the candidate is accounted for by the signed Frame while the Decision makes no claim that it was evaluated or rejected.

## CLI Contract

Generate an offline Ed25519 key:

```bash
dpp keygen --output frame_authority.key --type ed25519
```

Create a Frame from a policy, inputs, and candidate files:

```bash
dpp frame \
  --policy policy.md \
  --input repo.tar \
  --candidate P1.diff \
  --candidate P2.diff \
  --candidate P3.diff \
  --key frame_authority.key \
  --authority-type system \
  --output frame.dpp.json
```

Create a Decision against that Frame:

```bash
dpp sign \
  --frame frame.dpp.json \
  --select P1.diff \
  --reject P2.diff --reason "Test T2 failed." --evidence test_log.txt \
  --reject P3.diff --reason "Security scan failed." --evidence scan.json \
  --key decision_actor.key \
  --actor-type ai \
  --output decision.dpp.json
```

Verify a Decision with its Frame, parent Decisions, and closed artifact set:

```bash
dpp verify decision.dpp.json \
  --kind decision \
  --frame frame.dpp.json \
  --parent d1.dpp.json \
  --artifacts ./artifacts \
  --format text
```

Text diagnostics are written to stderr. JSON summaries are written to stdout with the versioned `dpp-report/1.0` schema.

## Scope Boundary

DPP is not a tracing system, orchestration framework, memory system, observability stack, correctness engine, fairness engine, causal inference system, or legal-liability system. Existing systems may provide execution traces or evidence artifacts; DPP can commit their hashes without attempting to absorb those systems into the protocol core.

