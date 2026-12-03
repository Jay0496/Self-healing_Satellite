"""Smoke-test the local Grafana + SQLite dashboard without extra dependencies.

Run while the compose stack is up:
    python -m scripts.dashboard.smoke_test
"""

from __future__ import annotations

import argparse
import base64
import json
import time
import urllib.error
import urllib.request

DATASOURCE_UID = "ground-sqlite"
DASHBOARD_UID = "g29-mission-control"


def _request(
    url: str,
    *,
    user: str,
    password: str,
    body: dict | None = None,
    timeout: float = 10.0,
) -> dict:
    data = None
    headers = {
        "Authorization": "Basic "
        + base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii"),
    }
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers)
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read(100_000).decode("utf-8"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify the local Grafana dashboard")
    parser.add_argument("--url", default="http://127.0.0.1:3000")
    parser.add_argument("--user", default="admin")
    parser.add_argument("--password", default="g29demo")
    parser.add_argument("--timeout", type=float, default=10.0)
    args = parser.parse_args(argv)
    base = args.url.rstrip("/")

    try:
        health = _request(
            f"{base}/api/health", user=args.user, password=args.password, timeout=args.timeout
        )
        if health.get("database") != "ok":
            print("[SMOKE] FAIL grafana health")
            return 1
        datasource = _request(
            f"{base}/api/datasources/uid/{DATASOURCE_UID}",
            user=args.user,
            password=args.password,
            timeout=args.timeout,
        )
        if datasource.get("type") != "frser-sqlite-datasource":
            print("[SMOKE] FAIL datasource type")
            return 1
        dashboard = _request(
            f"{base}/api/dashboards/uid/{DASHBOARD_UID}",
            user=args.user,
            password=args.password,
            timeout=args.timeout,
        )
        panel_count = len(dashboard.get("dashboard", {}).get("panels", []))
        if panel_count < 10:
            print(f"[SMOKE] FAIL dashboard panels={panel_count}")
            return 1

        now = int(time.time() * 1000)
        started = time.monotonic()
        result = _request(
            f"{base}/api/ds/query",
            user=args.user,
            password=args.password,
            body={
                "queries": [{
                    "refId": "A",
                    "datasource": {
                        "type": "frser-sqlite-datasource",
                        "uid": DATASOURCE_UID,
                    },
                    "queryType": "table",
                    "queryText": "SELECT open_incidents, pending_incident_jobs FROM v_dashboard_status",
                    "rawQueryText": "SELECT open_incidents, pending_incident_jobs FROM v_dashboard_status",
                    "timeColumns": [],
                }],
                "from": str(now - 900_000),
                "to": str(now),
                "intervalMs": 1000,
                "maxDataPoints": 1000,
            },
            timeout=args.timeout,
        )
        query_ms = (time.monotonic() - started) * 1000
        frames = result.get("results", {}).get("A", {}).get("frames", [])
        if not frames:
            print("[SMOKE] FAIL datasource query returned no frames")
            return 1
        print(
            f"[SMOKE] PASS panels={panel_count} query_ms={query_ms:.1f} "
            f"datasource={DATASOURCE_UID}"
        )
        return 0
    except (urllib.error.URLError, urllib.error.HTTPError, OSError, ValueError) as exc:
        print(f"[SMOKE] FAIL {type(exc).__name__}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
