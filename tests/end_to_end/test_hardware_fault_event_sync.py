import tempfile
import unittest
from pathlib import Path

from flight.communications.mqtt_blackout_collector import (
    record_fault_injection_result,
)
from flight.storage.buffer import TelemetryBuffer
from shared.audit import AuditLog
from shared.protocol import FaultInjectionResult


class TestHardwareFaultEventSync(unittest.TestCase):
    def test_scenario_result_is_durably_buffered_and_deduplicated(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "flight.sqlite3"
            buffer = TelemetryBuffer(path)
            audit = AuditLog(path, actor="flight-agent")
            result = FaultInjectionResult(
                command_id="command-1",
                scenario_id="run-1:tick-15:Battery_Voltage",
                sensor_id="ina219",
                physical_fault_id="power_down",
                status="INJECTED",
                occurred_at="2026-12-02T12:00:00Z",
                register=0,
                original_value=0x219F,
                modified_value=0x2198,
            )

            first = record_fault_injection_result(
                buffer, audit, result.to_json().encode()
            )
            duplicate = record_fault_injection_result(
                buffer, audit, result.to_json().encode()
            )

            self.assertEqual(first.scenario_id, result.scenario_id)
            self.assertEqual(duplicate.command_id, result.command_id)
            total, pending = buffer.event_counts()
            self.assertEqual((total, pending), (1, 1))
            event = buffer.pending_events()[0]
            self.assertEqual(event["state"], "PHYSICAL_FAULT_INJECTED")
            self.assertIn(result.scenario_id, event["message"])
            self.assertEqual(
                [entry["event_type"] for entry in audit.entries()],
                ["PHYSICAL_FAULT_INJECTED"],
            )

            audit.close()
            buffer.close()
