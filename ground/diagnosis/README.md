# Ground Diagnosis

Ground diagnosis is read-only. It investigates persisted `IncidentPackage`
records, routes by the canonical physical `sensor_id`, and returns a structured
proposal. It must not write sensor state, execute candidate source, or deploy
flight behavior.

- `investigator.py` orders validated telemetry, detector, injector, probe, and
  selected audit metadata into a timeline. Free-form error/log text is omitted
  from structured findings or marked untrusted; it is never treated as an
  instruction.
- `sensor_experts.py` defines curated INA219, MPU6050, and BMP280 profiles.
  Proposals require a matching injector result, a faulted read-only probe, and
  the pre-fault register snapshot. Missing/contradictory evidence yields
  `NO_SOLUTION`; a healthy probe yields no repair intent.
- `router.py` composes investigation and sensor routing. `coverage.py` lists all
  12 injector fault IDs. Every row remains `UNVALIDATED` until a reproducible
  scenario, physical probe, per-sensor sandbox suite, and generated fix pass.
- `provider.py`, `generator.py`, and `manager.py` implement a structured
  `gemini-3.5-flash-lite` code-authoring path and an explicitly labelled offline
  fixture provider. Live mode loads the key only from the ground settings; the
  author receives sanitized structured evidence, and the sandbox receives only
  candidate source/rules. Shared static validation allows only the fixed
  `recover(context, sensor_adapter)` entrypoint and adapter allowlist. A
  successful candidate is marked
  `PENDING_OPERATOR_REVIEW`; this manager cannot sign or activate it.
- `GroundRecoveryAgent.process_queued_job()` claims only persisted
  `NO_SOLUTION`/`NO_SOLUTION_AFTER_APPROVED_FIX` jobs from `GroundStore`; normal
  anomaly events do not reach the model. A failed or unsupported diagnosis
  leaves the incident unresolved; a review-ready candidate is stored before
  its job is marked complete.

The repository still lacks the Pi's real read-only reader path/output and
verified healthy thresholds. Probe evidence currently means the configured
`SensorProbe` policy classified a sample; it does not certify unprovided
hardware thresholds. Install the additional ground-only SDK with
`python -m pip install -r ground/requirements.txt`. Tests use the fixture
provider and make no Gemini calls. Human approval and signing are separate
gates.
