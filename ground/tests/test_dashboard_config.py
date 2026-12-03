import json
from pathlib import Path

from ground.dashboard.build_dashboard import build

DASHBOARD = (
    Path(__file__).resolve().parents[1]
    / "dashboard"
    / "dashboards"
    / "g29-mission-control.json"
)
COMPOSE = Path(__file__).resolve().parents[1] / "dashboard" / "compose.yaml"
DATASOURCE = (
    Path(__file__).resolve().parents[1]
    / "dashboard"
    / "provisioning"
    / "datasources"
    / "ground-sqlite.yaml"
)


def test_committed_dashboard_matches_the_generator():
    committed = json.loads(DASHBOARD.read_text(encoding="utf-8"))
    assert committed == build()
    assert committed["uid"] == "g29-mission-control"
    assert len(committed["panels"]) >= 10


def test_dashboard_queries_use_the_read_only_views():
    committed = json.loads(DASHBOARD.read_text(encoding="utf-8"))
    queries = [
        target["queryText"]
        for panel in committed["panels"]
        for target in panel["targets"]
    ]
    assert queries
    assert all("v_dashboard_" in query for query in queries)
    assert all(
        not query.lstrip().upper().startswith(
            ("INSERT", "UPDATE", "DELETE", "DROP", "ALTER", "CREATE")
        )
        for query in queries
    )


def test_compose_and_datasource_are_local_and_pinned():
    compose = COMPOSE.read_text(encoding="utf-8")
    assert "grafana/grafana:11.3.0" in compose
    assert "frser-sqlite-datasource 4.0.6" in compose
    assert "127.0.0.1:3000:3000" in compose
    assert 'GF_DASHBOARDS_MIN_REFRESH_INTERVAL: "1s"' in compose
    assert ".env" not in compose
    assert "docker.sock" not in compose
    datasource = DATASOURCE.read_text(encoding="utf-8")
    assert "uid: ground-sqlite" in datasource
    assert "path: /var/lib/grafana/db/received.sqlite3" in datasource
    assert 'pathOptions: "mode=ro"' in datasource
