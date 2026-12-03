"""Live three-minute demo orchestrator for the Pi + ground host.

Roles:
    pi-edge       start detector, FSM, collector, and authenticated injector listener
    pi-watch      one long-lived read-only sensor display (start before injection)
    ground-stream MQTT ground receiver + latched simulated fault + physical request
    ground-agent  worker, live Gemini, approval, signed SCP, resolve watch
    preflight     check Pi status, Tailscale MQTT/SSH, .env, sandbox, and audit

The script deliberately keeps the safety gates: the sandbox must pass, a human
must approve the exact bundle, and the read-only probe must verify recovery.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.demo import Supervisor

DEFAULT_PI_DB = Path("/var/lib/self-healing-satellite/flight.sqlite3")
DEFAULT_PI_BASE = Path("/var/lib/self-healing-satellite/base_fsm.json")
DEFAULT_PI_STAGING = Path("/var/lib/self-healing-satellite/staging")
DEFAULT_PI_BUNDLES = Path("/var/lib/self-healing-satellite/bundles")
DEFAULT_VERIFY_KEY = Path.home() / ".g29_secrets" / "command_verify_ed25519.pem"
DEFAULT_FAULT_KEY = Path.home() / ".g29_secrets" / "fault_key"
DEFAULT_GROUND_DB = ROOT / "ground" / "ingestion" / "received.sqlite3"
DEFAULT_CANDIDATES = ROOT / "ground" / "diagnosis" / "candidates"
DEFAULT_APPROVED = ROOT / "ground" / "diagnosis" / "approved"

SENSOR = "mpu6050"
PHYSICAL_FAULT = "z_disabled"
SIGNAL = "Y_Coarse_Spin"
SIM_FAULT_KIND = "stuck"
DEMO_THRESHOLD = 4.5


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _fault_key(path: Path) -> str:
    value = os.environ.get("CAPSTONE_FAULT_KEY", "").strip()
    if not value and path.is_file():
        value = path.read_text(encoding="utf-8").strip()
    if len(value) < 32:
        raise RuntimeError(
            f"CAPSTONE_FAULT_KEY is missing or too short; set it or create {path}"
        )
    return value


def _print(name: str, line: str) -> None:
    print(f"[{name}] {line}", flush=True)


def _wait_ready(
    supervisor: Supervisor,
    patterns: dict[str, str],
    *,
    timeout: float,
) -> bool:
    remaining = dict(patterns)
    deadline = time.monotonic() + timeout
    while remaining and time.monotonic() < deadline:
        item = supervisor.next(0.5)
        if item is not None:
            name, line = item
            _print(name, line)
            for key, pattern in list(remaining.items()):
                if pattern in line:
                    remaining.pop(key, None)
        error = supervisor.stopped_unexpectedly()
        if error:
            print(f"[ERROR] {error}", file=sys.stderr, flush=True)
            return False
    if remaining:
        print(
            "[ERROR] services not ready: " + ", ".join(sorted(remaining)),
            file=sys.stderr,
            flush=True,
        )
        return False
    return True


# ---------------------------------------------------------------- Pi edge


def pi_edge(args: argparse.Namespace) -> int:
    db = Path(args.db).expanduser()
    base = Path(args.base_policy).expanduser()
    verify = Path(args.verify_key).expanduser()
    staging = Path(args.staging_root).expanduser()
    bundles = Path(args.bundle_root).expanduser()
    for path, label in (
        (base, "base FSM policy"),
        (verify, "bundle verify key"),
        (staging, "staging directory"),
        (bundles, "bundle directory"),
    ):
        if not path.exists():
            print(f"[ERROR] missing {label}: {path}", file=sys.stderr, flush=True)
            return 2
    try:
        fault_key = _fault_key(Path(args.fault_key_file).expanduser())
    except RuntimeError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr, flush=True)
        return 2

    env = {
        "CAPSTONE_FAULT_KEY": fault_key,
        "G29_HIL_TEST_MODE": "1",
    }
    if args.tailscale_host:
        env["G29_TAILSCALE_HOST"] = args.tailscale_host

    # Capture the pre-injection status once. Do not rerun this after injection:
    # a new sensor reader can rewrite the sensor configuration and erase a fault.
    status_file = Path(args.status_file).expanduser()
    status_command = [
        sys.executable,
        "-u",
        "-m",
        "flight.status",
        "--sensor",
        args.sensor,
        "--samples",
        "3",
        "--broker-host",
        str(args.mqtt_host),
        "--broker-port",
        str(args.mqtt_port),
    ]
    result = subprocess.run(
        status_command,
        cwd=ROOT,
        env={**os.environ, **env},
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if result.returncode != 0 or not result.stdout.strip():
        print(
            f"[ERROR] pre-injection status failed (exit {result.returncode})",
            file=sys.stderr,
            flush=True,
        )
        print((result.stderr or result.stdout)[:1000], file=sys.stderr, flush=True)
        return 2
    status_file.write_text(result.stdout, encoding="utf-8")
    print(f"[STATUS] wrote {status_file}", flush=True)

    supervisor = Supervisor()
    try:
        detector_arguments = [
            "--mqtt-host", str(args.mqtt_host),
            "--mqtt-port", str(args.mqtt_port),
            "--db", str(db),
        ]
        if args.anomaly_threshold is not None:
            detector_arguments.extend(
                ["--threshold", str(args.anomaly_threshold)]
            )
        supervisor.launch(
            "DETECTOR",
            "flight.communications.mqtt_ai_detector",
            *detector_arguments,
            env=env,
        )
        supervisor.launch(
            "FSM",
            "flight.fsm.mqtt_runtime",
            "--mqtt-host", str(args.mqtt_host),
            "--mqtt-port", str(args.mqtt_port),
            "--base-policy", str(base),
            "--verify-key", str(verify),
            "--staging-root", str(staging),
            "--bundle-root", str(bundles),
            "--db", str(db),
            "--warmup-sensor", args.sensor,
            env=env,
        )
        supervisor.launch(
            "COLLECTOR",
            "flight.communications.mqtt_blackout_collector",
            "--mqtt-host", str(args.mqtt_host),
            "--mqtt-port", str(args.mqtt_port),
            "--db", str(db),
            "--blackout-after", str(args.blackout_after),
            "--blackout-duration", str(args.blackout_duration),
            env=env,
        )
        supervisor.launch(
            "INJECTOR",
            "flight.fault_injection.mqtt_listener",
            "--mqtt-host", str(args.mqtt_host),
            "--mqtt-port", str(args.mqtt_port),
            "--enable-hardware-faults",
            "--lab-test-profile",
            env=env,
        )
        if not _wait_ready(
            supervisor,
            {
                "DETECTOR": "Listening for complete 13-channel frames",
                "FSM": "Edge runtime ready",
                "COLLECTOR": "Connected; subscribed to local telemetry",
                "INJECTOR": "[READY] Hardware fault receiver subscribed",
            },
            timeout=args.ready_timeout,
        ):
            return 2
        print(
            "[READY] Pi edge services are subscribed. Start ground-stream now.",
            flush=True,
        )
        while True:
            item = supervisor.next(0.5)
            if item is not None:
                _print(item[0], item[1])
            error = supervisor.stopped_unexpectedly()
            if error:
                print(f"[ERROR] {error}", file=sys.stderr, flush=True)
                return 2
    except KeyboardInterrupt:
        print("[PI] stopping", flush=True)
        return 0
    finally:
        supervisor.stop()
    return 0


# --------------------------------------------------------------- Pi watch


def pi_watch(args: argparse.Namespace) -> int:
    from flight.telemetry.pi_reader import PiSensorReader, build_pi_sensor_probe

    reader = PiSensorReader()
    probe = build_pi_sensor_probe(reader)
    try:
        while True:
            reading = probe.sample("pi-watch", args.sensor)
            print(
                f"[PROBE] {reading.sensor_id} {reading.status} "
                f"{json.dumps(reading.values, sort_keys=True)}",
                flush=True,
            )
            last_status = reading.status
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("[PROBE] stopping", flush=True)
        return 0


# ------------------------------------------------------------ ground stream


def ground_stream(args: argparse.Namespace) -> int:
    from simulator.generation import GeneratorConfig, TelemetryGenerator
    from simulator.mqtt import MqttConfig, create_paho_publisher
    from shared.protocol import scenario_id_for_fault

    db = Path(args.db).expanduser()
    csv_path = Path(args.csv).expanduser()
    if not csv_path.is_file():
        print(f"[ERROR] missing telemetry CSV: {csv_path}", file=sys.stderr, flush=True)
        return 2
    try:
        fault_key = _fault_key(Path(args.fault_key_file).expanduser())
    except RuntimeError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr, flush=True)
        return 2
    os.environ["CAPSTONE_FAULT_KEY"] = fault_key

    run_id = args.run_id or f"demo-{int(time.time())}"
    scenario_id = scenario_id_for_fault(run_id, args.signal, args.simulated_fault_kind)
    supervisor = Supervisor()
    publisher = None
    clear_event = threading.Event()
    try:
        supervisor.launch(
            "DASHBOARD",
            "scripts.dashboard.sync_dashboard_db",
            "--source", str(db),
            "--target", str(Path(args.dashboard_db).expanduser()),
            "--watch",
            "--interval", "1.0",
            "--quiet",
        )
        supervisor.launch(
            "RECEIVER",
            "ground.ingestion.mqtt_ground",
            "--broker-host", args.pi_host,
            "--broker-port", str(args.pi_port),
            "--db", str(db),
        )
        if not _wait_ready(
            supervisor,
            {"RECEIVER": "Subscribed"},
            timeout=args.ready_timeout,
        ):
            return 2

        clear_handler = lambda selected: (
            clear_event.set() if selected == scenario_id else None
        )
        publisher = create_paho_publisher(
            MqttConfig(
                host=args.pi_host,
                port=args.pi_port,
                topic_prefix="satellite/flight/telemetry",
                qos=1,
                client_id=f"g29-demo-stream-{uuid.uuid4().hex[:8]}",
            )
        )
        publisher.set_scenario_clear_handler(clear_handler)
        publisher.connect()

        config = GeneratorConfig(
            seed=args.seed,
            run_id=run_id,
            sample_rate_hz=args.rate_hz,
            start_time=datetime.now(timezone.utc)
            .isoformat(timespec="milliseconds")
            .replace("+00:00", "Z"),
            output_profile="model13",
            demo_fault=False,
        )
        generator = TelemetryGenerator(csv_path, config)
        generator.fault_injector.probability = 0.0
        generator.fault_injector.demo_fault_start_tick = None

        print(
            f"[STREAM] run={run_id} scenario={scenario_id} "
            f"{args.signal}/{args.simulated_fault_kind} -> "
            f"{args.sensor}/{args.physical_fault}",
            flush=True,
        )
        started = time.monotonic()
        fault_active = False
        fault_sent = False
        clear_started = None
        published = 0
        for frame in generator.frames(None):
            if args.max_seconds and time.monotonic() - started >= args.max_seconds:
                print("[STREAM] max seconds reached", flush=True)
                break
            due = started + frame.tick / args.rate_hz
            delay = due - time.monotonic()
            if delay > 0:
                time.sleep(delay)
            if not fault_active and frame.tick >= args.fault_tick:
                fault_active = True
                fault_sent = True
                print(
                    f"[STREAM] fault starts tick={frame.tick} "
                    f"simulated={args.signal} physical={args.sensor}/{args.physical_fault}",
                    flush=True,
                )
                try:
                    publisher.publish_hardware_fault(
                        args.sensor,
                        args.physical_fault,
                        scenario_id=scenario_id,
                    )
                except Exception as exc:
                    print(
                        f"[STREAM] physical request failed: "
                        f"{type(exc).__name__}: {exc}",
                        file=sys.stderr,
                        flush=True,
                    )
                    return 2

            records = []
            for record in frame.records:
                if fault_active and record.signal == args.signal:
                    record = replace(
                        record,
                        value=float(args.fault_value),
                        provenance="fault_injected",
                        transform_id=(
                            f"{record.transform_id}"
                            f"|fault_{args.simulated_fault_kind}_v1"
                        ),
                    )
                records.append(record)
            for record in records:
                publisher.publish(record)
                published += 1

            if clear_event.is_set() and fault_active:
                fault_active = False
                clear_started = time.monotonic()
                print(
                    f"[STREAM] FIX_VERIFIED clear scenario={scenario_id}",
                    flush=True,
                )
            if fault_active is False and clear_started is not None:
                if (
                    args.stop_after_clear is not None
                    and time.monotonic() - clear_started >= args.stop_after_clear
                ):
                    print("[STREAM] stop-after-clear reached", flush=True)
                    break
            if frame.tick % args.log_every == 0:
                state = "FAULTED" if fault_active else "NOMINAL"
                print(
                    f"[STREAM] tick={frame.tick} published={published} "
                    f"state={state}",
                    flush=True,
                )
            item = supervisor.next(0)
            while item is not None:
                _print(item[0], item[1])
                item = supervisor.next(0)
            error = supervisor.stopped_unexpectedly()
            if error:
                print(f"[ERROR] {error}", file=sys.stderr, flush=True)
                return 2
        print(
            f"[STREAM] finished run={run_id} published={published} "
            f"physical_fault_sent={fault_sent}",
            flush=True,
        )
        return 0
    except KeyboardInterrupt:
        print("[STREAM] stopping", flush=True)
        return 0
    finally:
        if publisher is not None:
            try:
                publisher.close()
            except Exception:
                pass
        supervisor.stop()


# ------------------------------------------------------------- ground agent


def _latest_agent_run(store, since: str) -> tuple | None:
    with store.lock:
        return store.db.execute(
            """SELECT event_uid, incident_id, bundle_id, status,
                      candidate_path, reason_code
               FROM agent_runs
               WHERE recorded_at >= ?
               ORDER BY recorded_at DESC LIMIT 1""",
            (since,),
        ).fetchone()


def _incident_status(store, incident_id: str) -> str | None:
    with store.lock:
        row = store.db.execute(
            "SELECT status FROM incidents WHERE incident_id=?", (incident_id,)
        ).fetchone()
    return row[0] if row else None


def ground_agent(args: argparse.Namespace) -> int:
    from ground.ingestion.receiver import GroundStore

    db = Path(args.db).expanduser()
    base = Path(args.base_policy).expanduser()
    candidates = Path(args.candidates).expanduser()
    approved = Path(args.approved).expanduser()
    for path, label in ((db, "ground database"), (base, "base FSM policy")):
        if not path.exists():
            print(f"[ERROR] missing {label}: {path}", file=sys.stderr, flush=True)
            return 2
    candidates.mkdir(parents=True, exist_ok=True)
    approved.mkdir(parents=True, exist_ok=True)
    store = GroundStore(db)
    supervisor = Supervisor()
    try:
        supervisor.launch(
            "WORKER",
            "ground.diagnosis.worker",
            "--db", str(db),
            "--base-policy", str(base),
            "--candidates", str(candidates),
            "--mode", "live",
            "--poll-seconds", "0.5",
        )
        print("[AGENT] waiting for a NO_SOLUTION job to produce a candidate", flush=True)
        started_at = _utc_now()
        deadline = time.monotonic() + args.timeout
        row = None
        while time.monotonic() < deadline:
            item = supervisor.next(0.2)
            while item is not None:
                _print(item[0], item[1])
                item = supervisor.next(0)
            error = supervisor.stopped_unexpectedly()
            if error:
                print(f"[ERROR] {error}", file=sys.stderr, flush=True)
                return 2
            row = _latest_agent_run(store, started_at)
            if row is not None and row[3] in {
                "READY_FOR_REVIEW",
                "GENERATION_FAILED",
                "REJECTED_SANDBOX",
                "NO_CANDIDATE",
                "BLOCKED",
            }:
                break
            if row is None:
                print("[AGENT] no agent run yet", flush=True)
            time.sleep(1)
        if row is None:
            print("[ERROR] timed out waiting for an agent run", file=sys.stderr, flush=True)
            return 2
        _event_uid, incident_id, bundle_id, status, candidate_path, reason = row
        if status != "READY_FOR_REVIEW" or not candidate_path:
            print(
                f"[ERROR] agent stopped at {status} reason={reason}",
                file=sys.stderr,
                flush=True,
            )
            return 2
        print(
            f"[AGENT] candidate ready incident={incident_id} bundle={bundle_id}",
            flush=True,
        )
        print("[AGENT] operator review starts now", flush=True)
        approval = subprocess.run(
            [
                sys.executable,
                "-m",
                "ground.approvals.approve_bundle",
                "--candidate",
                candidate_path,
                "--operator",
                args.operator,
                "--candidates-root",
                str(candidates),
                "--output-root",
                str(approved),
                "--db",
                str(db),
            ],
            cwd=ROOT,
            check=False,
        )
        if approval.returncode != 0:
            print("[ERROR] approval did not produce a signed bundle", file=sys.stderr, flush=True)
            return 2
        approved_dir = approved / incident_id / bundle_id
        if not approved_dir.is_dir():
            print(f"[ERROR] approved bundle missing: {approved_dir}", file=sys.stderr, flush=True)
            return 2
        print(f"[AGENT] transferring {approved_dir}", flush=True)
        transfer = subprocess.run(
            [
                sys.executable,
                "-m",
                "ground.approvals.scp_bundle",
                "--bundle-dir",
                str(approved_dir),
                "--tailscale-host",
                args.pi_host,
                "--username",
                args.username,
                "--db",
                str(db),
            ],
            cwd=ROOT,
            check=False,
        )
        if transfer.returncode != 0:
            print("[ERROR] SCP transfer failed", file=sys.stderr, flush=True)
            return 2
        print("[AGENT] waiting for the Pi to install and verify the fix", flush=True)
        deadline = time.monotonic() + args.resolve_timeout
        while time.monotonic() < deadline:
            status_now = _incident_status(store, incident_id)
            if status_now == "RESOLVED":
                break
            item = supervisor.next(0.2)
            while item is not None:
                _print(item[0], item[1])
                item = supervisor.next(0)
            error = supervisor.stopped_unexpectedly()
            if error:
                print(f"[ERROR] {error}", file=sys.stderr, flush=True)
                return 2
            time.sleep(1)
        status_now = _incident_status(store, incident_id)
        if status_now != "RESOLVED":
            print(
                f"[ERROR] incident {incident_id} did not resolve; status={status_now}",
                file=sys.stderr,
                flush=True,
            )
            return 2
        store.record_bundle_activation(
            bundle_id=bundle_id,
            activation_status="ACTIVE",
            activation_target=f"pi:{args.pi_host}",
            retry_status="FIX_VERIFIED",
        )
        print(
            f"[AGENT] PASS incident={incident_id} bundle={bundle_id} resolved",
            flush=True,
        )
        return 0
    except KeyboardInterrupt:
        print("[AGENT] stopping", flush=True)
        return 0
    finally:
        supervisor.stop()
        store.db.close()


# --------------------------------------------------------------- preflight


def preflight(args: argparse.Namespace) -> int:
    from ground.diagnosis.config import load_ground_settings
    from scripts.final_demo import preflight as final_preflight

    status_path = Path(args.status_file).expanduser()
    try:
        status = json.loads(status_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"[ERROR] cannot read Pi status: {exc}", file=sys.stderr, flush=True)
        return 2
    settings = load_ground_settings()
    report = final_preflight(
        mode="hil",
        sensor_id=args.sensor,
        known_fault=None,
        unseen_fault=args.physical_fault,
        status=status,
        expected_commit=args.expected_commit,
        sandbox="docker",
        audit_db=Path(args.db).expanduser(),
        ground_mode="live",
        ground_model=settings.model,
        live_api_key_present=bool(settings.api_key),
    )
    failures = list(report.get("failures") or [])
    try:
        with socket.create_connection((args.pi_host, args.pi_port), timeout=3):
            pass
    except OSError:
        failures.append("ground_mqtt_reachable")
    ssh = subprocess.run(
        [
            "ssh",
            "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=yes",
            "-o", "ConnectTimeout=5",
            f"{args.username}@{args.pi_host}",
            "echo ok",
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if ssh.returncode != 0:
        failures.append("ground_ssh")
    report["failures"] = failures
    report["status"] = "PASS" if not failures else "FAIL"
    print(json.dumps(report, indent=2, sort_keys=True), flush=True)
    if failures:
        print("[ERROR] preflight failed: " + ", ".join(failures), file=sys.stderr, flush=True)
        return 1
    print("[READY] preflight passed", flush=True)
    return 0


# ------------------------------------------------------------------- CLI


def _add_common_pi(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--db", default=str(DEFAULT_PI_DB))
    parser.add_argument("--base-policy", default=str(DEFAULT_PI_BASE))
    parser.add_argument("--verify-key", default=str(DEFAULT_VERIFY_KEY))
    parser.add_argument("--staging-root", default=str(DEFAULT_PI_STAGING))
    parser.add_argument("--bundle-root", default=str(DEFAULT_PI_BUNDLES))
    parser.add_argument("--fault-key-file", default=str(DEFAULT_FAULT_KEY))
    parser.add_argument("--mqtt-host", default="127.0.0.1")
    parser.add_argument("--mqtt-port", type=int, default=1883)
    parser.add_argument("--sensor", default=SENSOR)
    parser.add_argument("--tailscale-host", default=None)
    parser.add_argument("--status-file", default="/tmp/pi-status.json")
    parser.add_argument("--ready-timeout", type=float, default=30.0)
    parser.add_argument("--blackout-after", type=float, default=3600.0)
    parser.add_argument("--blackout-duration", type=float, default=1.0)


def _arguments(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Live Pi + ground three-minute demo")
    roles = parser.add_subparsers(dest="role", required=True)

    edge = roles.add_parser("pi-edge", help="run detector, FSM, collector, injector listener")
    _add_common_pi(edge)
    edge.add_argument(
        "--anomaly-threshold",
        type=float,
        default=DEMO_THRESHOLD,
        help="Demo-only detector threshold override; default model threshold is unchanged",
    )

    watch = roles.add_parser("pi-watch", help="one long-lived read-only sensor display")
    watch.add_argument("--sensor", default=SENSOR)
    watch.add_argument("--interval", type=float, default=1.0)

    stream = roles.add_parser("ground-stream", help="MQTT receiver + latched fault + physical request")
    stream.add_argument("--pi-host", required=True)
    stream.add_argument("--pi-port", type=int, default=1883)
    stream.add_argument("--db", default=str(DEFAULT_GROUND_DB))
    stream.add_argument(
        "--dashboard-db",
        default=str(ROOT / "ground" / "ingestion" / "dashboard.sqlite3"),
    )
    stream.add_argument("--csv", default=str(ROOT / "docs" / "uhf_telemetry.csv"))
    stream.add_argument("--fault-key-file", default=str(DEFAULT_FAULT_KEY))
    stream.add_argument("--sensor", default=SENSOR)
    stream.add_argument("--signal", default=SIGNAL)
    stream.add_argument("--physical-fault", default=PHYSICAL_FAULT)
    stream.add_argument("--simulated-fault-kind", default=SIM_FAULT_KIND)
    stream.add_argument("--fault-tick", type=int, default=15)
    stream.add_argument("--fault-value", type=float, default=50.0)
    stream.add_argument("--rate-hz", type=float, default=1.0)
    stream.add_argument("--seed", type=int, default=42)
    stream.add_argument("--run-id", default=None)
    stream.add_argument("--max-seconds", type=float, default=0.0)
    stream.add_argument("--stop-after-clear", type=float, default=None)
    stream.add_argument("--log-every", type=int, default=5)
    stream.add_argument("--ready-timeout", type=float, default=30.0)

    agent = roles.add_parser("ground-agent", help="worker + live Gemini + approval + SCP")
    agent.add_argument("--pi-host", required=True)
    agent.add_argument("--username", default="capstonepi")
    agent.add_argument("--operator", required=True)
    agent.add_argument("--db", default=str(DEFAULT_GROUND_DB))
    agent.add_argument("--base-policy", default=str(ROOT / "ground" / "diagnosis" / "base_fsm.json"))
    agent.add_argument("--candidates", default=str(DEFAULT_CANDIDATES))
    agent.add_argument("--approved", default=str(DEFAULT_APPROVED))
    agent.add_argument("--timeout", type=float, default=180.0)
    agent.add_argument("--resolve-timeout", type=float, default=120.0)

    check = roles.add_parser("preflight", help="check Pi status, MQTT/SSH, .env, sandbox, audit")
    check.add_argument("--pi-host", required=True)
    check.add_argument("--pi-port", type=int, default=1883)
    check.add_argument("--username", default="capstonepi")
    check.add_argument("--db", default=str(DEFAULT_GROUND_DB))
    check.add_argument("--status-file", default=str(Path(tempfile.gettempdir()) / "pi-status.json"))
    check.add_argument("--expected-commit", default=None)
    check.add_argument("--sensor", default=SENSOR)
    check.add_argument("--physical-fault", default=PHYSICAL_FAULT)

    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _arguments(argv)
    if args.role == "pi-edge":
        return pi_edge(args)
    if args.role == "pi-watch":
        return pi_watch(args)
    if args.role == "ground-stream":
        return ground_stream(args)
    if args.role == "ground-agent":
        return ground_agent(args)
    if args.role == "preflight":
        return preflight(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
