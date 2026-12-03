"""Receive supported physical fault requests on the Raspberry Pi."""

import argparse
import hashlib
import hmac
import json
import math
import os
import time
import uuid
from datetime import datetime, timezone

from flight.fault_injection.injector import FAULTS, inject_fault
from shared.mqtt_protocol import HARDWARE_FAULT_RESULT_TOPIC
from shared.protocol import FaultInjectionResult

TOPIC = "satellite/flight/hardware-fault/request"


def validate_service_profile(
    *,
    enable_hardware_faults: bool,
    lab_test_profile: bool,
    environment: dict[str, str] | None = None,
) -> None:
    """Require an explicit, externally configured lab profile at service start."""
    env = os.environ if environment is None else environment
    if not enable_hardware_faults:
        raise ValueError("Explicit hardware fault enablement required")
    if not lab_test_profile or env.get("G29_HIL_TEST_MODE") != "1":
        raise ValueError(
            "Physical fault requests require --lab-test-profile and "
            "G29_HIL_TEST_MODE=1 in the service environment"
        )


class HardwareFaultReceiver:

    def __init__(self, secret, injector=inject_fault):

        if not secret or len(secret) < 32:
            raise ValueError("Missing or invalid hardware fault key")

        self.secret = secret
        self.injector = injector
        self.processed = {}

    def handle(self, payload, retained=False):

        if retained:
            raise ValueError("Retained fault requests are not allowed")

        if len(payload) > 4096:
            raise ValueError("Request too large")

        message = json.loads(payload)

        if not isinstance(message, dict):
            raise ValueError("Invalid message")

        if set(message) != {"request", "signature"}:
            raise ValueError("Invalid message fields")

        request = message["request"]
        signature = message["signature"]

        if not isinstance(request, dict):
            raise ValueError("Invalid request")

        if not isinstance(signature, str):
            raise ValueError("Invalid signature")

        canonical = json.dumps(
            request,
            sort_keys=True,
            separators=(",", ":"),
        )

        expected = hmac.new(
            self.secret.encode(),
            canonical.encode(),
            hashlib.sha256,
        ).hexdigest()

        if not hmac.compare_digest(signature, expected):
            raise ValueError("Invalid request signature")

        base_fields = {"command_id", "sensor", "fault", "expires_at"}
        if set(request) not in (base_fields, base_fields | {"scenario_id"}):
            raise ValueError("Invalid request fields")

        command_id = request["command_id"]
        sensor = request["sensor"]
        fault = request["fault"]
        expires = request["expires_at"]
        scenario_id = request.get("scenario_id")

        if not isinstance(command_id, str):
            raise ValueError("Invalid command ID")

        if str(uuid.UUID(command_id)) != command_id:
            raise ValueError("Invalid command ID")

        if not isinstance(sensor, str) or sensor not in FAULTS:
            raise ValueError("Unsupported sensor")

        if not isinstance(fault, str) or fault not in FAULTS[sensor]:
            raise ValueError("Unsupported fault")
        if scenario_id is not None and (
            not isinstance(scenario_id, str)
            or not scenario_id
            or len(scenario_id) > 128
            or any(ch not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-" for ch in scenario_id)
        ):
            raise ValueError("Invalid scenario ID")

        now = time.time()

        if type(expires) not in (int, float):
            raise ValueError("Invalid expiry")

        if not math.isfinite(expires) or not now < expires <= now + 60:
            raise ValueError("Expired or invalid request")

        self.processed = {
            cid: expiry
            for cid, expiry in self.processed.items()
            if expiry > now
        }

        if command_id in self.processed:
            print("[IGNORED] Duplicate fault request")
            return FaultInjectionResult(
                command_id=command_id,
                scenario_id=scenario_id,
                sensor_id=sensor,
                physical_fault_id=fault,
                status="DUPLICATE_IGNORED",
                occurred_at=datetime.now(timezone.utc).isoformat(),
                reason="duplicate request",
            ).to_dict()

        self.processed[command_id] = expires

        print(f"[HARDWARE REQUEST RECEIVED] {sensor}/{fault}")

        try:
            injection = self.injector(sensor, fault)
        except Exception as error:
            return FaultInjectionResult(
                command_id=command_id,
                scenario_id=scenario_id,
                sensor_id=sensor,
                physical_fault_id=fault,
                status="FAILED",
                occurred_at=datetime.now(timezone.utc).isoformat(),
                reason=f"{type(error).__name__}: {error}"[:500],
            ).to_dict()

        if not isinstance(injection, dict):
            return FaultInjectionResult(
                command_id=command_id,
                scenario_id=scenario_id,
                sensor_id=sensor,
                physical_fault_id=fault,
                status="FAILED",
                occurred_at=datetime.now(timezone.utc).isoformat(),
                reason="fault injector returned no result",
            ).to_dict()

        result = FaultInjectionResult(
            command_id=command_id,
            scenario_id=scenario_id,
            sensor_id=sensor,
            physical_fault_id=fault,
            status="INJECTED",
            occurred_at=datetime.now(timezone.utc).isoformat(),
            register=injection.get("register"),
            original_value=injection.get("original"),
            modified_value=injection.get("modified"),
        )
        return result.to_dict()


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument("--mqtt-host", default="127.0.0.1")
    parser.add_argument("--mqtt-port", type=int, default=1883)

    parser.add_argument(
        "--enable-hardware-faults",
        action="store_true",
    )
    parser.add_argument(
        "--lab-test-profile",
        action="store_true",
        help="permit signed scenario requests only in the configured HIL lab profile",
    )

    args = parser.parse_args()

    try:
        validate_service_profile(
            enable_hardware_faults=args.enable_hardware_faults,
            lab_test_profile=args.lab_test_profile,
        )
    except ValueError as exc:
        parser.error(str(exc))

    secret = os.environ.get("CAPSTONE_FAULT_KEY")

    receiver = HardwareFaultReceiver(secret)

    import paho.mqtt.client as mqtt

    def on_connect(client, userdata, flags, reason_code, properties):

        if reason_code == 0:
            client.subscribe(TOPIC, qos=1)
        else:
            print(f"[ERROR] MQTT connection: {reason_code}")

    def on_subscribe(client, userdata, mid, reason_codes, properties):

        if any(code.is_failure for code in reason_codes):
            print("[ERROR] Subscription failed")
        else:
            print("[READY] Hardware fault receiver subscribed")

    def on_message(client, userdata, message):

        try:
            result = receiver.handle(
                message.payload,
                retained=message.retain,
            )

            if result is not None:
                if result["status"] == "INJECTED":
                    print("[SUCCESS] Physical fault injected")
                else:
                    print(f"[FAULT RESULT] {result['status']}")
                info = client.publish(
                    HARDWARE_FAULT_RESULT_TOPIC,
                    json.dumps(result, sort_keys=True, separators=(",", ":")),
                    qos=1,
                    retain=False,
                )
                if info.rc != 0:
                    print("[ERROR] Unable to publish physical fault result")

        except Exception as error:
            print(f"[REJECTED] {error}")

    client = mqtt.Client(
        mqtt.CallbackAPIVersion.VERSION2,
        client_id=f"pi-hardware-fault-{uuid.uuid4().hex[:8]}",
    )

    client.on_connect = on_connect
    client.on_subscribe = on_subscribe
    client.on_message = on_message

    client.connect(args.mqtt_host, args.mqtt_port, 30)

    try:
        client.loop_forever()

    except KeyboardInterrupt:
        print("\nHardware fault receiver stopped.")

    finally:
        client.disconnect()


if __name__ == "__main__":
    main()
