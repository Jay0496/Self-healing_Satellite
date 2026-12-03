# Shared Protocol

This module is for versioned message formats, packet envelopes, and protocol-level interfaces shared by flight, ground, and simulation tooling. Endpoint-specific connection behavior, keys, and runtime behavior belong with their owning component.

## Telemetry record v1

`telemetry.py` defines `TelemetryRecord`, the shared JSON representation for one sensor signal at one sample time. The simulator emits one MQTT message per record; records from the same generated sensor tick have the same `measurement_time` and distinct `sample_id`/`sequence` values.

Required fields:

| Field | Meaning |
| --- | --- |
| `schema_version` | Protocol version; currently `1`. |
| `run_id`, `sample_id`, `sequence` | Run identity and stable, ordered record identity. |
| `sensor_id`, `signal`, `value`, `unit` | Sensor-shaped signal, numeric value, and physical unit. |
| `measurement_time`, `publish_time` | Timezone-aware ISO-8601 timestamps; the simulator emits UTC. |
| `source`, `transform_id` | Generator/template source and named transform. |
| `provenance` | `generated_mock`, `derived`, `real_replay`, or reserved `fault_injected`. |
| `quality` | `observed`, `held`, `interpolated`, `missing`, or `stale`. |

`TelemetryRecord.validate()` enforces the version, finite numeric value, supported metadata values, and timezone-aware timestamps. `to_json()` produces stable compact JSON; `from_json()` validates a received JSON record. `shared/protocol/` owns this wire contract only; MQTT topic selection and broker configuration remain with the simulator/flight endpoints.

## Fault scenario, probe, incident, and bundle contracts v1

`faults.py` defines shared, JSON-safe records for coordinating one simulated
fault with one physical Pi sensor:

- `FaultScenario` binds `scenario_id`, the simulated signal/fault, canonical
  physical `sensor_id`, physical `fault_id`, trigger timestamp, and latch policy.
- `SensorProbeReading` carries timestamped read-only sensor values, units,
  sequence, health/read-error state, and the same scenario ID.
- `IncidentPackage` bounds the telemetry window, full detector and injector
  records, probe evidence, pre-fault snapshot, `NO_SOLUTION` reason, FSM/bundle
  version, attempts, and audit refs. Older v1 records without the optional full
  detector/injector records remain readable.
- `incident_event_uid(package, ground_generation)` derives a stable ID for one
  bounded ground-agent iteration; retransmitted events deduplicate while a
  failed approved-fix retry remains a distinct job under the same incident ID.
- `RecoveryBundleManifest` binds a signed package to an incident, sensor,
  physical fault, base/target FSM versions, code/test-report hashes, fixed
  sensor-specific recovery entrypoint, and approval metadata.
- `FaultInjectionResult` correlates the Pi's physical fault-injection response
  with its command/scenario ID. `FaultDetectionEvent` sends the edge FSM the
  canonical physical `sensor_id` separately from the simulator/model signal
  name; unmapped signals must not select a hardware fix.
- `scenario_id_for_fault(run_id, signal, fault_kind)` produces the stable join
  ID used by the simulator, Pi injection result, and edge detector event. The
  flight collector persists injection results locally and forwards them through
  its event/audit store-and-forward path.

Contracts enforce explicit supported sensor IDs, timezone-aware timestamps,
finite measurements, bounded windows/fields, and a fixed
`recovery/<sensor_id>/recover.py` path. They do not execute code or own
transport; endpoint-specific MQTT/SCP handling remains in `flight/` and
`ground/`.
