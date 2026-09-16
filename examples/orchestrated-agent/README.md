# Orchestrated-agent demo (DPP/1.2)

First meaningful demo: an orchestrated software-patch workflow (SPEC §37).

```text
ORCHESTRATOR
  +-- Research Agent -> D1 (select P1, reject P2, P3 unresolved)
  +-- Test Agent     -> D2 (select P1, reject P2 + evidence, evaluations)
  +-- Security Agent -> D3 (select P1, reject P3 + evidence, P2 unresolved)
  +-- Orchestrator   -> D4 (parents D1,D2,D3; P1 selected, P2/P3 rejected)
  +-- Approver       -> A4 (human approval of D4)
```

All four decisions bind to one shared Frame `{P1,P2,P3}` built from
`../patch-selection/`. D2's `evaluations` entry is built programmatically
(`../eval_decision.rs`) because the v1.2 CLI has no `--evaluate` flags.

Run: `./run.sh` (verifies a fresh run against golden files in
`fixtures/multi-agent/`). Regenerate goldens: `REGEN=1 ./run.sh`.
Keys are deterministic test seeds; timestamps fixed — every envelope is
byte-reproducible and the committed goldens are diffed byte-for-byte.

What this proves: the orchestrator committed to P1 relative to the signed
Frame, with rejections and evidence hashes intact, parents verified at full
depth, acyclic. What it does not prove: that the Frame listed every real
candidate (Frame-origin limitation), that the tests truly ran, or that P1
was the correct patch.
