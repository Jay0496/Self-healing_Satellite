"""Pi MQTT AI consumer: assemble live 13-channel frames before inference.

Run alongside mqtt_blackout_collector. The AI consumes Pi-local telemetry
regardless of whether the simulated ground downlink is in BLACKOUT.

With --db (set by scripts/demo.py to the collector's SQLite file) every NOMINAL->ANOMALY and
ANOMALY->NOMINAL decision, with the suspect sensor/subsystem from triage, is appended to the
flight hash-chained audit log, so AI decisions reach ground through store-and-forward
(REQ-AUD-01). Inference latency is summarised periodically (REQ-ML-01, <= 50 ms).
"""
from __future__ import annotations

import argparse
import statistics
import time
from collections import OrderedDict, deque
from pathlib import Path
from uuid import uuid4

import paho.mqtt.client as mqtt

from flight.anomaly_detection.edge_detector import EdgeAnomalyDetector
from shared.audit import AuditLog
from shared.mqtt_protocol import FAULT_DETECTION_TOPIC, utc_now
from shared.protocol import FaultDetectionEvent, TelemetryRecord, scenario_id_for_fault


def main() -> int:
    parser = argparse.ArgumentParser(description="Live Raspberry Pi MQTT anomaly detector")
    parser.add_argument("--mqtt-host", default="127.0.0.1")
    parser.add_argument("--mqtt-port", type=int, default=1883)
    parser.add_argument("--db", type=Path, default=None,
                        help="Flight SQLite file whose audit chain records AI decisions")
    parser.add_argument("--perf-every", type=int, default=50,
                        help="Audit an inference-latency summary every N evaluations")
    parser.add_argument(
        "--threshold",
        type=float,
        default=None,
        help="Optional demo-only anomaly threshold override; the model default is unchanged",
    )
    args = parser.parse_args()

    detector = EdgeAnomalyDetector()
    if args.threshold is not None:
        if args.threshold <= 0 or args.threshold != args.threshold:
            print("[AI] --threshold must be a positive finite number", flush=True)
            return 2
        detector.threshold = float(args.threshold)
    audit = AuditLog(args.db, chain_prefix="pi01", actor="ai-detector") if args.db else None
    latencies: deque[float] = deque(maxlen=max(args.perf_every, 1))
    status = {"anomaly": False, "evaluations": 0}
    reported_scenarios: set[str] = set()
    if audit:
        audit.append("AI_START", {"model": "model_int8.tflite", "threshold": detector.threshold,
                                  "window": detector.window_size, "features": len(detector.features)})
        print(f"[AI] Audit chain {audit.chain_id} in {args.db}", flush=True)
    features = set(detector.features)
    incomplete: OrderedDict[tuple[str, str], dict[str, float]] = OrderedDict()
    frame_faults: OrderedDict[tuple[str, str], dict[str, dict]] = OrderedDict()
    completed = deque(maxlen=256)
    current_run: str | None = None

    client = mqtt.Client(
        callback_api_version=mqtt.CallbackAPIVersion.VERSION2,
        client_id=f"capstone-ai-{uuid4().hex[:8]}",
    )

    def on_connect(c, userdata, flags, reason_code, properties):
        if reason_code.is_failure:
            print(f"[AI MQTT] Connection refused: {reason_code}", flush=True)
            return
        c.subscribe("satellite/flight/telemetry/#", qos=1)
        print("[AI MQTT] Listening for complete 13-channel frames", flush=True)

    def on_message(c, userdata, message):
        nonlocal current_run
        try:
            record = TelemetryRecord.from_json(message.payload)
        except (ValueError, KeyError, TypeError, UnicodeDecodeError) as exc:
            print(f"[AI MQTT] Discarded invalid message: {exc}", flush=True)
            return

        if record.signal not in features:
            return

        if current_run != record.run_id:
            current_run = record.run_id
            detector.window_buffer.clear()
            detector.score_history.clear()
            incomplete.clear()
            frame_faults.clear()
            completed.clear()
            reported_scenarios.clear()
            print(f"[AI] New run: {current_run}; model history reset", flush=True)

        key = (record.run_id, record.measurement_time)
        if key in completed:
            return  # MQTT QoS 1 duplicate of an already processed frame

        readings = incomplete.setdefault(key, {})
        readings[record.signal] = float(record.value)
        if record.provenance == "fault_injected":
            for tag in record.transform_id.split("|"):
                if tag.startswith("fault_") and tag.endswith("_v1"):
                    fault_kind = tag[6:-3]
                    scenario_id = scenario_id_for_fault(
                        record.run_id, record.signal, fault_kind
                    )
                    frame_faults.setdefault(key, {})[scenario_id] = {
                        "scenario_id": scenario_id,
                        "signal": record.signal,
                        "fault_kind": fault_kind,
                        "sample_id": record.sample_id,
                    }
        if len(readings) < len(features):
            while len(incomplete) > 32:
                discarded_key, _ = incomplete.popitem(last=False)
                frame_faults.pop(discarded_key, None)
            return

        incomplete.pop(key, None)
        scenarios = list(frame_faults.pop(key, {}).values())
        completed.append(key)
        started = time.perf_counter()
        result = detector.push_and_evaluate(readings)
        latency_ms = (time.perf_counter() - started) * 1000
        if result["status"] != "WARMING_UP":
            record_decision(result, latency_ms, record, scenarios, c)
        if result["status"] == "WARMING_UP":
            print(
                f"[AI] Frame received: {len(completed)} | "
                f"warming up {result['buffered']}/{result['required']}",
                flush=True,
            )
        else:
            print(
                f"[AI] {result['status']} "
                f"score={result['anomaly_score']} "
                f"threshold={result['threshold']} "
                f"sensor={result['sensor_id']} "
                f"signal={result['suspect_signal']} "
                f"subsystem={result['suspect_subsystem']}",
                flush=True,
            )

    def record_decision(
        result: dict,
        latency_ms: float,
        record: TelemetryRecord,
        scenarios: list[dict],
        publisher,
    ) -> None:
        latencies.append(latency_ms)
        status["evaluations"] += 1
        transitioned = result["is_anomaly"] != status["anomaly"]
        if transitioned:
            status["anomaly"] = result["is_anomaly"]
            transition_type = (
                "ANOMALY_DETECTED" if result["is_anomaly"] else "ANOMALY_CLEARED"
            )
            if audit:
                audit.append(transition_type, {
                    "run_id": record.run_id,
                    "measurement_time": record.measurement_time,
                    "score": result["anomaly_score"],
                    "threshold": result["threshold"],
                    "sensor_id": result["sensor_id"],
                    "suspect_signal": result["suspect_signal"],
                    "suspect_subsystem": result["suspect_subsystem"],
                    "top_channel_z": result["top_channel_z"],
                    "latency_ms": round(latency_ms, 3),
                    "scenario_ids": [item["scenario_id"] for item in scenarios],
                })
            if not scenarios:
                event = _fault_event(
                    result,
                    record,
                    event_type=transition_type,
                    scenario_id=None,
                )
                publisher.publish(
                    FAULT_DETECTION_TOPIC,
                    event.to_json(),
                    qos=1,
                    retain=False,
                )

        # A latched simulator fault repeats on later frames. Publish one
        # detection event for each stable scenario ID, not one event per frame.
        if result["is_anomaly"]:
            for scenario in scenarios:
                scenario_id = scenario["scenario_id"]
                if scenario_id in reported_scenarios:
                    continue
                reported_scenarios.add(scenario_id)
                event = _fault_event(
                    result,
                    record,
                    event_type="ANOMALY_DETECTED",
                    scenario_id=scenario_id,
                    sample_ids=(scenario["sample_id"],),
                )
                publisher.publish(
                    FAULT_DETECTION_TOPIC,
                    event.to_json(),
                    qos=1,
                    retain=False,
                )
                if audit:
                    audit.append("FAULT_SCENARIO_DETECTED", {
                        **event.to_dict(),
                        "simulated_fault": scenario["fault_kind"],
                    })

        if audit and status["evaluations"] % max(args.perf_every, 1) == 0:
            ordered = sorted(latencies)
            audit.append("AI_PERFORMANCE", {
                "evaluations": status["evaluations"],
                "latency_ms_p50": round(statistics.median(ordered), 3),
                "latency_ms_p95": round(ordered[int(0.95 * (len(ordered) - 1))], 3),
                "latency_ms_max": round(ordered[-1], 3), "target_ms": 50})

    def _fault_event(
        result: dict,
        record: TelemetryRecord,
        *,
        event_type: str,
        scenario_id: str | None,
        sample_ids: tuple[str, ...] | None = None,
    ) -> FaultDetectionEvent:
        return FaultDetectionEvent(
            event_id=uuid4().hex,
            run_id=record.run_id,
            event_type=event_type,
            observed_at=utc_now(),
            signal=result["suspect_signal"],
            sensor_id=result["sensor_id"],
            subsystem=result["suspect_subsystem"],
            anomaly_score=result["anomaly_score"],
            threshold=result["threshold"],
            channel_residual=result["top_channel_z"],
            evidence_sample_ids=sample_ids or (record.sample_id,),
            scenario_id=scenario_id,
        )

    client.on_connect = on_connect
    client.on_message = on_message
    client.connect(args.mqtt_host, args.mqtt_port, keepalive=30)
    print(f"[AI MQTT] Connecting to {args.mqtt_host}:{args.mqtt_port}", flush=True)
    try:
        client.loop_forever()
    except KeyboardInterrupt:
        print("\n[AI MQTT] Stopped", flush=True)
    finally:
        client.disconnect()
        if audit:
            audit.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
