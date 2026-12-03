# Flight State Machine

This module owns deterministic onboard state and transition logic. It consumes
validated detector, injector, and read-only probe events; ground connectivity
is not required to enter a no-op, recover from an installed bundle, or hold an
unresolved incident safely.

## Edge engine v1

- `policy.py` contains a bounded JSON ruleset. A rule is bound to an allowlisted
  sensor/fault pair and the fixed `recovery/<sensor_id>/recover.py` path.
  `NO_OP_STUB`, the trusted retry limit, state limits, and engine code are not
  model-editable policy fields.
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
  import or execute a model-provided path. `recovery_runner.py` implements the
  fixed-path executor: it re-verifies the retained bundle, resolves only the
  signed `recovery/<sensor_id>/recover.py`, and runs it in an isolated
  subprocess with a deadline, bounded output, a minimal environment, and POSIX
  CPU/memory limits. The ground signer must sign only after human review.
- `recovery_worker.py` exposes only `read_sensor`, `read_register`, and
  `write_register`; the default hardware adapter uses the confirmed I2C
  addresses from `flight/telemetry/pi_reader.py`. The mock adapter exists only
  for the isolated simulated acceptance harness.
- `bundle_installer.py` implements the edge verification step: it accepts only a
  signed manifest and gzip tar with the exact rules/report/recovery files,
  checks the signed base version, incident, sensor/fault, source/rules hashes,
  and passing sandbox report, then atomically promotes the bundle and pointer.
  Prior approved bundles remain available for verified rollback. Installation
  and rollback never import or execute recovery source.
- `incidents.py` converts `NO_SOLUTION` details into a shared
  `IncidentPackage`, attaches locally buffered detector samples, and queues the
  package as a deduplicated priority flight event for ground store-and-forward.
- `staging_receiver.py` watches the SCP staging directory, pairs the signed
  archive and manifest, delegates verification/activation to the installer,
  quarantines rejected pairs with a reason, and leaves incomplete transfers for
  a later scan. It never executes candidate code or runs a remote command.
- `mqtt_runtime.py` subscribes to detector/injector-result topics, samples the
  real read-only probe, persists FSM events and incidents into the flight
  store-and-forward database, applies only verified bundles to matching active
  incidents, and publishes scenario-clear only after `FIX_VERIFIED`.

See `docs/GENERATED_RECOVERY_AND_HIL.md` for the generated-recovery and HIL
operating procedure.

Run the deterministic unit tests with:

```bash
python -m pytest tests/fsm -q
```
