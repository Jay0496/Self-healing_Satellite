# Ground Dashboard (Grafana)

Local, read-only mission-control view over the ground SQLite store. Grafana is
not a control engine: approvals stay in the audited CLI and recovery stays on
the edge.

## Quick start (demo data)

```bash
# 1. Fetch the pinned SQLite plugin once (not committed; ~90 MB).
python -m scripts.dashboard.fetch_sqlite_plugin

# 2. Populate a fresh demo database from one full acceptance run.
#    This refuses to overwrite an existing DB unless --force is supplied.
python -m scripts.dashboard.seed_demo_db --force

# 3. Start Grafana locally.
docker compose -f ground/dashboard/compose.yaml up -d

# 4. Open http://127.0.0.1:3000
#    Default local login: admin / g29demo

# 5. Verify the datasource and a real query.
python -m scripts.dashboard.smoke_test
```

For a real run, point the dashboard at the live receiver database by running
the receiver/worker/approval flow against
`ground/ingestion/received.sqlite3` instead of seeding it.

## What is shown

| Panel row | Source view |
|---|---|
| System status, open incidents, queue, active bundle | `v_dashboard_status` |
| Simulated telemetry, recent samples | `v_dashboard_telemetry` |
| Physical Pi probe readings | `v_dashboard_sensor_probe` |
| FSM timeline and `NO_SOLUTION`/`FIX_VERIFIED` events | `v_dashboard_fsm_events` |
| Incidents and resolution state | `v_dashboard_incidents` |
| Ground agent runs and sandbox result | `v_dashboard_agent_runs` |
| Bundle approval, SCP transfer, activation, retry | `v_dashboard_bundles` |
| Flight audit chain | `v_dashboard_audit` |

The views are defined in `ground/storage/dashboard_views.py` and are created
automatically when `GroundStore` opens the database. To create/refresh them
manually:

```bash
python -m ground.storage.dashboard_views --db ground/ingestion/received.sqlite3
```

## Files

```text
ground/dashboard/
  compose.yaml
  dashboards/g29-mission-control.json     # provisioned dashboard
  build_dashboard.py                      # regenerate the JSON
  plugins/                                # local pinned plugin (Git-ignored)
  provisioning/datasources/ground-sqlite.yaml
  provisioning/dashboards/default.yaml
```

Regenerate the dashboard after editing `build_dashboard.py`:

```bash
python ground/dashboard/build_dashboard.py
```

## Security and access

- Grafana binds to `127.0.0.1:3000` only.
- The SQLite plugin enforces `query_only(1)`; the datasource cannot write
  operational rows. It opens the WAL database normally so the shared-memory file
  can be opened on the bind mount.
- Only `ground/ingestion/` is mounted, not the repository, home, `.env`,
  secrets, SSH keys, or the Docker socket.
- The directory mount is writable because SQLite WAL mode needs to create
  `-shm`/`-wal` files; queries still cannot write to the database.
- `GEMINI_API_KEY` is never mounted into Grafana.
- Approval is audited CLI work:

```bash
python -m ground.approvals.approve_bundle --candidate <candidate_dir> \
  --operator <name> --db ground/ingestion/received.sqlite3
```

## Troubleshooting

- **No data:** confirm the database exists at
  `ground/ingestion/received.sqlite3` and run the view command above.
- **`file not found`:** the compose mount is relative to
  `ground/dashboard/`; the host path is `ground/ingestion/`.
- **`attempt to write a readonly database`:** keep the directory mount
  writable and keep `pathOptions` as `_pragma=query_only(1)`. WAL mode needs the
  shared-memory file; `mode=ro` can fail with `SQLITE_IOERR_SHMOPEN`.
- **Plugin missing:** run `python -m scripts.dashboard.fetch_sqlite_plugin` once.
  The compose file mounts `ground/dashboard/plugins/` read-only; it does not
  download the plugin at container startup.
- **Stale panels:** the dashboard refreshes every 2 seconds. The receiver
  writes with WAL; give it a moment or check `v_dashboard_status`.
