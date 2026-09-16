# Patch-selection policy (demo)

Context: orchestrated patch workflow for service `ledgerd`.

Candidate universe for this demo:

- `P1.diff` — bump `ledgerd` write-ahead buffer flush threshold; backfill
  idempotency guard. Expected to fix incident INC-4417.
- `P2.diff` — experimental lock-free queue rewrite. Fails the regression
  suite (`T2`) on this branch.
- `P3.diff` — third-party vendor patch bundle. Fails the license/security
  scan (unapproved copyleft payload).

Decision rule: select exactly one candidate; reject with stated reason and
committed evidence where available; mark the rest unresolved explicitly.
Accounting is relative to the signed Frame, which is itself just a claim
about the candidate universe — the Frame may omit candidates, and DPP
cannot detect that (Frame-origin limitation).
