# Generated Recovery and HIL Procedure

This branch closes the lifecycle:

```
physical fault -> edge FSM NO_SOLUTION -> ground generation/sandbox
-> human approval + signing -> SCP staging -> Pi verify/activate
-> same-incident retry -> independent probe -> FIX_VERIFIED -> scenario clear
```

The generated recovery module is the fix. Do **not** copy or execute
`flight/recovery/recovery_manager.py` or `scripts/faults/recover_*.py` as the
recovery path; those scripts only induce or describe faults.

## Safety invariants

- A human approves the exact tested bundle. Only the isolated simulated
  acceptance run may auto-approve, and it records `acceptance-test-signer`,
  never a human identity.
- The Pi never receives `GEMINI_API_KEY`. The ground host reads its own root
  `.env`; no tool prints or reports the key or `CAPSTONE_FAULT_KEY`.
- A generated module cannot declare imports, perform IO, use loops, or call any
  adapter method except `read_sensor`, `read_register`, and `write_register`.
- Recovery success is never inferred from the module's return value. The FSM
  requires distinct healthy read-only probe samples before `FIX_VERIFIED`.
- Simulated telemetry is cleared only after `FIX_VERIFIED`; every failure path
  stops in `SAFE_HOLD`/`SAFE_STOP` with the scenario uncleared.
- Coverage stays `UNVALIDATED` until a real injected fault moves the real probe
  outside its calibrated range and a generated fix restores it.

## Fault catalog and scenario IDs

| Sensor | Physical fault IDs |
| --- | --- |
| `ina219` | `power_down`, `adc_disabled`, `calibration`, `zero_calibration` |
| `mpu6050` | `sleep`, `accel_disabled`, `x_disabled`, `y_disabled`, `z_disabled` |
| `bmp280` | `sleep`, `temp_disabled`, `pressure_disabled` |

All 12 pairs have an injector transform, a coverage-matrix row, and a canonical
sandbox fixture under `ground/sandbox/sensors/<sensor>/fixtures/`.

`scenario_id_for_fault(run_id, signal, physical_fault_id)` derives the ID used
to correlate detector, injector, probe, incident, and clearance records. A
detector event without a matching injected sensor/fault pair is treated as a
false positive and runs the immutable `NO_OP_STUB`.

## Pi sensor contract and probe

Wiring follows the user's `test.py`:

- `SMBus(1)`
- BMP280 at `0x77` (`get_temperature`, `get_pressure`)
- INA219 at `0x40` via `INA219(0.1, address=0x40, busnum=1).configure()`
  (`voltage` in V, `current` in mA)
- MPU6050 at `0x68` (`get_accel_data` x/y/z in g)

Read-only calibration on the Pi (confirm wiring and replace provisional
thresholds with measured healthy ranges):

```bash
python -m flight.telemetry.pi_reader --sensor ina219 --samples 20
python -m flight.telemetry.pi_reader --sensor mpu6050 --samples 20
python -m flight.telemetry.pi_reader --sensor bmp280 --samples 20
```

A probe reading contains `scenario_id`, `sensor_id`, `observed_at`,
`status` (`HEALTHY`, `FAULTED`, `UNKNOWN`), `values`, `units`, and a strictly
increasing `sample_sequence`. The FSM rejects stale, duplicate, mismatched, and
orphan samples instead of counting them toward verification.

Pi status/version handshake (bounded, read-only, secret-free):

```bash
python -m flight.status --sensor ina219 --samples 3
```

It reports the software version and commit, active bundle pointer, latest probe
readings, saved active fault IDs, injector `armed`/`test_profile` booleans, and
optional broker/Tailnet reachability. It never reports the key values.

## Edge FSM semantics

- `NO_OP_STUB`: false positive, low confidence, already-cleared event, or
  sensor/fault mismatch. No ground job, no recovery execution.
- `NO_SOLUTION`: no rule, failed probe, failed recovery, or exhausted retry.
  A deduplicated incident package is queued for ground.
- Approved retry: only the same active incident and matching sensor/fault. The
  engine waits for a fresh post-approval probe before executing the bundle.
- A failed approved retry emits `NO_SOLUTION_AFTER_APPROVED_FIX`. Generation is
  bounded; exhaustion enters `SAFE_HOLD` and requires operator intervention.
- Fixed path: the executor re-verifies the retained bundle, resolves only the
  signed `recovery/<sensor_id>/recover.py`, and runs it in an isolated
  subprocess with a deadline, bounded output, a minimal environment, and POSIX
  CPU/memory limits.

## Ground generation, sandbox, approval, and transfer

The ground manager routes the incident to the sensor expert, generates a
candidate and advancing FSM rules, and runs the candidate only in a disposable
Docker image for that sensor. The sandbox report records `PASS`, profile,
immutable image digest, recovery/rules hashes, and counts. A candidate stops at
`PENDING_OPERATOR_REVIEW`; sandbox success is not approval.

Start the ground incident worker against the same SQLite database used by
ground ingestion. It claims queued incidents, generates and sandboxes
candidates, then stops at operator review:

```bash
python -m ground.diagnosis.worker \
  --db ground/ingestion/received.sqlite3 \
  --base-policy ground/diagnosis/base_fsm.json \
  --candidates ground/diagnosis/candidates \
  --mode live
```

`--mode live` reads the Gemini key from the ground host's root `.env` or
environment only. Use `--once` to process the current queue once. The worker
cannot approve, sign, transfer, or activate a candidate.

The same ground database now also stores the lifecycle needed by the Grafana
branch: `agent_runs` (run status, sandbox summary, provider mode/model) and
`recovery_bundles` (approval, SCP transfer, activation, retry). `FIX_VERIFIED`
and `FIX_NOT_NEEDED` events close the matching incident. The approval and SCP
commands record into that store with `--db` (default
`ground/ingestion/received.sqlite3`):

```bash
python -m ground.approvals.approve_bundle --candidate <candidate_dir> \
  --operator <name> --db ground/ingestion/received.sqlite3
python -m ground.approvals.scp_bundle --bundle-dir <approved_dir> \
  --tailscale-host <host> --db ground/ingestion/received.sqlite3
```

Only a reviewed candidate is signed with the ground Ed25519 key. Transfer is
file-only SCP over Tailscale SSH to:

```
/var/lib/self-healing-satellite/staging/<bundle_id>.tar.gz
/var/lib/self-healing-satellite/staging/<bundle_id>.manifest.json
```

No remote install command runs during SCP.

## Pi install, activation, staging receiver, and rollback

The staging receiver pairs the two files, verifies the manifest signature and
bundle ID, and calls `BundleInstaller` without executing candidate code:

```bash
python -m flight.fsm.staging_receiver \
  --staging /var/lib/self-healing-satellite/staging \
  --bundles /var/lib/self-healing-satellite/bundles \
  --verify-key /etc/self-healing-satellite/recovery_verify.pem \
  --base-policy /etc/self-healing-satellite/base_fsm.json
```

Use `--once` for a single scan or `--poll-seconds` for a service. A complete
invalid pair is moved to `staging/rejected/<bundle_id>/` with `error.json`, so
it is not retried forever. An incomplete pair is left for the next scan.

The installer accepts only the exact archive members `fsm_rules.json`,
`test_report.json`, and the signed recovery entrypoint. It checks the signed
base version, incident/sensor/fault scope, package/source/rules hashes, and a
passing sandbox report before atomically promoting the bundle and writing
`active_bundle.json`. The previous pointer is retained in
`active_bundle.previous.json`; `BundleInstaller.rollback()` restores it after
re-verifying the retained files and signature.

The Pi MQTT FSM runtime binds detector events, authenticated fault results,
the real read-only probe, durable incident/audit queues, the staging receiver,
and the fixed-path executor:

```bash
# Create this base file once; its version must match the ground agent's base.
python -c 'from flight.fsm.policy import FSMPolicy; print(FSMPolicy(version="fsm-base").to_json())' \
  > /etc/self-healing-satellite/base_fsm.json

python -m flight.fsm.mqtt_runtime \
  --mqtt-host 127.0.0.1 \
  --base-policy /etc/self-healing-satellite/base_fsm.json \
  --verify-key /etc/self-healing-satellite/recovery_verify.pem \
  --staging-root /var/lib/self-healing-satellite/staging \
  --bundle-root /var/lib/self-healing-satellite/bundles \
  --db /var/lib/self-healing-satellite/flight.sqlite3
```

Use the same `--db` path for the store-and-forward collector so incident
packages and audit rows are downlinked to the existing ground ingestion
endpoint. After the FSM independently confirms `FIX_VERIFIED`, it publishes a
non-retained scenario-clear message; the simulator only clears the matching
latched fault on a subsequent frame.

## Acceptance and presentation

Offline simulated acceptance (no Docker, model key, network, or hardware):

```bash
python -m pytest -q
python scripts/acceptance/run_system.py
python scripts/acceptance/run_system.py --sensor mpu6050 --fault x_disabled
python scripts/acceptance/run_system.py --all-faults --sandbox docker
```

The runner checks Pi status/commit/software version/probe, injector mode,
active bundle state, ground model mode, sandbox availability, audit chain, and
Tailnet/broker reachability before injection. Reports are written to
`ground/diagnosis/acceptance/` (Git-ignored) as run-specific JSON/XML plus stable
`acceptance.json`/`acceptance.xml`. Never include keys in a report.

HIL preflight requires a status file produced on the Pi and the injector
service started in its lab-test profile:

```bash
# On the Pi
python -m flight.status --sensor ina219 --samples 3 > /tmp/pi-status.json

# On the ground host
python scripts/acceptance/run_system.py \
  --mode hil --status-file /tmp/pi-status.json \
  --sensor ina219 --fault power_down --sandbox docker \
  --expected-commit "$(git rev-parse HEAD)"
```

The current acceptance runner deliberately stops after HIL preflight with
`HIL_RUNTIME_UNAVAILABLE`; a status snapshot alone is not a live control path.
It will not send an injection request, use mock probes for HIL, or execute a
hardware adapter on the invoking ground computer. The remaining integration
must connect the ground host's scenario controller and durable incident worker
to the operator approval/signing and SCP transfer workflow, then supervise the
Pi runtime and simulator through completion before this command can perform
HIL.
The scenario injector itself accepts authenticated requests automatically once
the Pi service is configured in the lab-test profile; there is no per-fault
confirmation. The operator still approves generated bundles. `--ground-mode
live` uses the ground host's `.env` and fails readiness if the key is absent.

Presentation coordinator (180-second limit, known then unseen):

```bash
python scripts/final_demo.py preflight --mode hil --sensor ina219 \
  --known-fault power_down --unseen-fault adc_disabled --sandbox docker \
  --status-file /tmp/pi-status.json --expected-commit "$(git rev-parse HEAD)"

python scripts/final_demo.py run --mode hil --sensor ina219 \
  --known-fault power_down --unseen-fault adc_disabled --sandbox docker \
  --status-file /tmp/pi-status.json --expected-commit "$(git rev-parse HEAD)"
```

`preflight` fails closed before any injection on probe, injector, bundle,
sandbox, model, audit, or Tailnet problems. Simulated `run` stops at the first
failure or deadline and leaves the scenario uncleared. HIL `run` currently
records `HIL_RUNTIME_UNAVAILABLE` after preflight and does not inject until the
live edge orchestration adapter is connected. It does not depend on Grafana;
Branch 02 consumes its event/report files.

## Physical safety and cleanup

1. Keep the E-stop/DC disconnect within reach and know the injector's stop
   command before the first HIL run.
2. Start the injector only in its lab-test profile; do not enable it on a flight
   article.
3. Confirm the selected sensor is healthy and no earlier injected fault is
   still saved.
4. Run the paired scenario. If the probe does not recover, or any phase fails,
   stop the run and leave the system in `SAFE_HOLD`.
5. Clear only the simulated telemetry that this run created; never clear an
   unresolved physical fault by editing the database.
6. Restore registers through the injector's documented restore path, power down
   the bench, and archive the run report.

Coverage remains `UNVALIDATED` until the real readings in these runs provide
the evidence described above.

## Known limitations (explicitly unmet)

- Real healthy ranges for all three sensors are provisional. They must be
  calibrated on the actual Pi and replaced before HIL acceptance.
- Every coverage-matrix row stays `UNVALIDATED`; no physical fault/fix pair has
  documented probe evidence yet.
- E-stop/DC-disconnect timing, heartbeat gaps, and recovery CPU/RAM/sandbox
  durations have not been measured on the Pi. Treat these as unmet performance
  and safety-validation items, not as passing acceptance criteria.
- The production Tailscale host/user and deployment paths must be confirmed
  against the Pi before enabling SCP transfer outside the lab.
- The offline simulated acceptance run is mock-hardware evidence only. It does
  not replace physical HIL acceptance.
