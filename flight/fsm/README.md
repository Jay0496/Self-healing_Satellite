# Flight State Machine

This module owns deterministic onboard state and transition logic. It consumes
validated detector, injector, and read-only probe events; ground connectivity
is not required to enter a no-op, recover from an installed bundle, or hold an
unresolved incident safely.

## Edge engine v1

- `policy.py` contains a bounded JSON ruleset. A rule is bound to an allowlisted
  sensor/fault pair and the fixed `recovery/<sensor_id>/recover.py` path.
  `NO_OP_STUB`, state limits, and engine code are not policy fields.
- `engine.py` correlates detector, injector, and probe records by `scenario_id`.
  An unpaired, cleared, unmapped, or below-threshold detector event uses the
  trusted `NO_OP_STUB`. A known fix runs only after the detector and injection
  sensor IDs match and a post-injection probe confirms the physical fault.
- Recovery success is not inferred from a module return value: the engine
  requires the configured number of distinct healthy probe samples before
  emitting `FIX_VERIFIED` and requesting simulated-scenario clearance.
- If no rule exists, the probe fails, or a recovery fails its postcondition,
  the engine emits `NO_SOLUTION` and sends bounded incident evidence to the
  injected ground queue. An approved bundle may retry only the same active
  incident and matching sensor/fault. A failed approved retry is reported as
  `NO_SOLUTION_AFTER_APPROVED_FIX`; generation attempts are bounded and
  exhaustion or a failed ground queue enters `SAFE_HOLD`. An approved retry
  waits for a fresh matching probe; an old pre-approval fault reading is not
  enough to execute the bundle.
- The engine accepts a `RecoveryExecutor` interface but does not dynamically
  import or execute a model-provided path. The signed bundle installer and
  fixed-path executor are separate implementation steps; callers must verify
  approval, signature, hashes, and sandbox report before activating a rule.

Run the deterministic unit tests with:

```bash
python -m pytest tests/fsm -q
```
