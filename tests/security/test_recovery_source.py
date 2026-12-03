import pytest

from shared.security.recovery_source import (
    RecoverySourceError,
    validate_recovery_source,
)


def test_adapter_only_recovery_entrypoint_is_accepted():
    source = (
        b"def recover(context, sensor_adapter):\n"
        b"    snapshot = context['pre_fault_snapshot']\n"
        b"    current = sensor_adapter.read_register(context['sensor_id'], snapshot['register'])\n"
        b"    if current != snapshot['original_value']:\n"
        b"        sensor_adapter.write_register(context['sensor_id'], snapshot['register'], snapshot['original_value'])\n"
        b"    return {'status': 'COMPLETED'}\n"
    )

    validate_recovery_source(source)


@pytest.mark.parametrize(
    "source",
    [
        b"import os\ndef recover(context, sensor_adapter):\n    return {'status':'COMPLETED'}\n",
        b"def recover(context, sensor_adapter):\n    open('/tmp/x', 'w')\n",
        b"def recover(context, sensor_adapter):\n    __import__('os')\n",
        b"def recover(context, sensor_adapter):\n    while True:\n        pass\n",
        b"def recover(context, sensor_adapter):\n    sensor_adapter.write_raw(1, 2)\n",
        b"def helper():\n    return None\ndef recover(context, sensor_adapter):\n    return None\n",
    ],
)
def test_recovery_source_rejects_imports_dynamic_io_and_unbounded_control_flow(source):
    with pytest.raises(RecoverySourceError):
        validate_recovery_source(source)


def test_recovery_source_rejects_oversized_source():
    with pytest.raises(RecoverySourceError, match="size limit"):
        validate_recovery_source(b"x" * 100, maximum_bytes=10)
