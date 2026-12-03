"""Fetch the pinned Grafana SQLite plugin for local dashboard startup.

The plugin is ~90 MB and is not committed. Run this once on the ground host:

    python -m scripts.dashboard.fetch_sqlite_plugin
"""

from __future__ import annotations

import shutil
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path

VERSION = "4.0.6"
PLUGIN_ID = "frser-sqlite-datasource"
URL = f"https://grafana.com/api/plugins/{PLUGIN_ID}/versions/{VERSION}/download"
ROOT = Path(__file__).resolve().parents[2]
DESTINATION = ROOT / "ground" / "dashboard" / "plugins"
PLUGIN_JSON = DESTINATION / PLUGIN_ID / "plugin.json"


def _download(target: Path) -> None:
    request = urllib.request.Request(URL, headers={"User-Agent": "g29-dashboard-setup"})
    with urllib.request.urlopen(request, timeout=120) as response, target.open("wb") as output:
        shutil.copyfileobj(response, output, length=1024 * 1024)


def _extract(archive: Path) -> None:
    DESTINATION.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive) as bundle:
        for name in bundle.namelist():
            path = Path(name)
            if path.is_absolute() or ".." in path.parts:
                raise ValueError(f"unsafe plugin archive member: {name}")
        bundle.extractall(DESTINATION)


def main() -> int:
    if PLUGIN_JSON.is_file():
        print(f"[PLUGIN] already present: {PLUGIN_JSON}")
        return 0
    with tempfile.TemporaryDirectory(prefix="g29-plugin-") as temporary:
        archive = Path(temporary) / f"{PLUGIN_ID}-{VERSION}.zip"
        print(f"[PLUGIN] downloading {PLUGIN_ID} {VERSION}")
        try:
            _download(archive)
            _extract(archive)
        except Exception as exc:
            print(f"[PLUGIN] FAIL {type(exc).__name__}: {exc}", file=sys.stderr)
            return 1
    if not PLUGIN_JSON.is_file():
        print(f"[PLUGIN] FAIL missing {PLUGIN_JSON}", file=sys.stderr)
        return 1
    print(f"[PLUGIN] installed {PLUGIN_ID} {VERSION} at {DESTINATION}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
