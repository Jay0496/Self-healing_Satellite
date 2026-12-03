import pytest

from shared.protocol import TelemetryRecord, scenario_id_for_fault
from simulator.fault_injector import ContinuousFaultInjector


def record():
    return TelemetryRecord(
        run_id="run-clear-1",
        sample_id="sample-clear-1",
        sequence=1,
        sensor_id="satellite",
        signal="Battery_Voltage",
        value=7000.0,
        unit="mV",
        measurement_time="2026-12-03T10:00:00Z",
        publish_time="2026-12-03T10:00:00Z",
        source="simulator",
        transform_id="identity_v1",
        provenance="nominal",
    )


def test_scenario_clear_removes_only_the_matching_latched_simulated_fault():
    injector = ContinuousFaultInjector(probability=0.0, seed=3)
    injector.active_faults["Battery_Voltage"] = {
        "type": "stuck",
        "duration": 8,
        "scale": 1.0,
        "current_drift": 0.0,
        "drift_rate": 0.0,
        "stuck_value": 4000.0,
    }

    faulted = injector.inject_records([record()])[0]
    scenario_id = scenario_id_for_fault("run-clear-1", "Battery_Voltage", "stuck")
    assert faulted.provenance == "fault_injected"
    assert injector.active_faults["Battery_Voltage"]["scenario_id"] == scenario_id

    injector.clear_scenario(scenario_id)
    cleared = injector.inject_records([record()])[0]

    assert cleared.provenance == "nominal"
    assert "Battery_Voltage" not in injector.active_faults


@pytest.mark.parametrize("scenario_id", ["", "../unsafe", "x" * 129])
def test_scenario_clear_rejects_malformed_identifiers(scenario_id):
    injector = ContinuousFaultInjector(probability=0.0)
    with pytest.raises(ValueError, match="safe identifier"):
        injector.clear_scenario(scenario_id)
