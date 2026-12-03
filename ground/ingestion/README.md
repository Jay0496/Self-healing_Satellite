# Ground Ingestion

The receiver validates telemetry, flight events, and fault incidents from the
store-and-forward link. MQTT/event ACKs are sent only after the SQLite
transaction commits.

## Unresolved incidents

- Flight serializes `NO_SOLUTION` and `NO_SOLUTION_AFTER_APPROVED_FIX` as a
  validated shared `IncidentPackage` inside the existing event queue. Incidents
  carry detector evidence, the injector result, read-only probe evidence,
  telemetry sample references/window, and the active FSM/bundle version.
- The receiver deduplicates each incident-generation event by its stable
  `event_uid`, stores every generation in `incident_events`, and upserts the
  latest package by `incident_id`. A delayed older generation cannot replace a
  newer one.
- Only those two unresolved event types create durable `incident_jobs`. Normal
  anomaly detections do not invoke ground diagnosis. The diagnosis worker can
  poll `pending_incident_jobs()`, claim a job once, and mark its result; a failed
  approved-fix retry creates a new generation/job under the same incident ID.
- The `/status` endpoint reports stored incidents and pending diagnosis jobs.
  Incident messages are bounded to 1 MB and prioritized in the Pi event
  store-and-forward queue.
