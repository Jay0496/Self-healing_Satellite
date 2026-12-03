import json

from flight.status import (
    collect_pi_status,
    git_commit,
    read_active_bundle,
    software_version,
)


class FakeReader:
    def __init__(self, values):
        self.values = values
        self.calls = []

    def read_sensor(self, sensor_id):
        self.calls.append(sensor_id)
        return {"values": dict(self.values), "units": {}, "errors": []}


def test_status_contains_a_healthy_read_only_probe_and_no_secret(monkeypatch):
    monkeypatch.setenv("CAPSTONE_FAULT_KEY", "a" * 64)
    monkeypatch.setenv("G29_HIL_TEST_MODE", "1")
    reader = FakeReader({"bus_voltage_v": 12.4, "current_ma": 220.0})

    report = collect_pi_status(sensor_id="ina219", reader=reader, samples=2)

    assert report["probe_healthy"] is True
    assert report["probe"]["status"] == "HEALTHY"
    assert len(report["probe_samples"]) == 2
    assert report["injector"] == {"armed": True, "test_profile": True}
    assert "a" * 64 not in json.dumps(report)
    assert report["sensor_id"] == "ina219"
    assert reader.calls == ["ina219", "ina219"]


def test_status_reports_a_faulted_probe_without_attempting_recovery():
    reader = FakeReader({"bus_voltage_v": 0.0, "current_ma": 0.0})

    report = collect_pi_status(sensor_id="ina219", reader=reader)

    assert report["probe_healthy"] is False
    assert report["probe"]["status"] == "FAULTED"
    assert report["active_faults"] == []


def test_active_bundle_report_is_a_safe_subset(tmp_path):
    pointer = {
        "bundle_id": "bundle-1",
        "incident_id": "incident-1",
        "scenario_id": "scenario-1",
        "sensor_id": "ina219",
        "physical_fault_id": "power_down",
        "base_fsm_version": "fsm-1",
        "fsm_version": "fsm-2",
        "package_sha256": "a" * 64,
        "recovery_sha256": "b" * 64,
        "fsm_rules_sha256": "c" * 64,
        "manifest_sha256": "d" * 64,
        "unexpected": "do-not-report",
    }
    (tmp_path / "active_bundle.json").write_text(json.dumps(pointer))

    report = read_active_bundle(tmp_path)

    assert report is not None
    assert report["bundle_id"] == "bundle-1"
    assert report["fsm_version"] == "fsm-2"
    assert "manifest_sha256" not in report
    assert "unexpected" not in report


def test_git_commit_reads_head_or_environment_without_git_command(tmp_path, monkeypatch):
    monkeypatch.delenv("G29_GIT_COMMIT", raising=False)
    git = tmp_path / ".git"
    (git / "refs" / "heads").mkdir(parents=True)
    (git / "HEAD").write_text("ref: refs/heads/main\n")
    (git / "refs" / "heads" / "main").write_text("a" * 40 + "\n")

    assert git_commit(tmp_path) == "a" * 40
    monkeypatch.setenv("G29_GIT_COMMIT", "b" * 40)
    assert git_commit(tmp_path) == "b" * 40


def test_software_version_prefers_repository_version_file(tmp_path):
    (tmp_path / "VERSION").write_text("2.3.4\n")
    assert software_version(tmp_path) == "2.3.4"
