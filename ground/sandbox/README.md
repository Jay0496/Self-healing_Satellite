# Ground Sandbox

Generated recovery source is untrusted until these tests pass and a person
approves the exact signed bundle.

## Per-sensor Docker runs

Build the three local images from the repository root (the build context is
allowlisted by the root `.dockerignore` to include only the runner, mock
fixtures, and trusted no-op module; `.env`, keys, home, and other source are not
sent to the Docker build daemon. Runtime has no network:

```bash
docker build --build-arg SENSOR_ID=ina219 -f ground/sandbox/Dockerfile -t g29-sandbox-ina219:py312-v1 .
docker build --build-arg SENSOR_ID=mpu6050 -f ground/sandbox/Dockerfile -t g29-sandbox-mpu6050:py312-v1 .
docker build --build-arg SENSOR_ID=bmp280 -f ground/sandbox/Dockerfile -t g29-sandbox-bmp280:py312-v1 .
```

`DockerSandboxRunner` first copies only `fsm_rules.json` and the fixed
`recovery/<sensor_id>/recover.py` entrypoint to a fresh temporary directory.
It never mounts the candidate's parent, repository, home, `.env`, secrets,
Docker socket, or I2C device. The container runs by immutable inspected image
ID with network disabled, non-root UID, read-only root filesystem, no
capabilities, bounded CPU/memory/PIDs/time, a read-only candidate mount, and
small non-executable tmpfs mounts. The container is removed after every run,
including timeout cleanup.

The fixture set covers all 12 currently defined physical faults and is checked
against the injector's register transformations. The in-container adapter
allows only the selected sensor/register, checks restoration from the supplied
pre-fault snapshot, verifies three distinct healthy mock probe samples, and
checks the trusted no-op path. It does not access physical hardware. The report
binds the exact recovery/FSM hashes and records the local image digest for the
signed approval package.

The candidate adapter surface is intentionally small:
`read_sensor(sensor_id) -> {status, values, units}`,
`read_register(sensor_id, register) -> int`, and
`write_register(sensor_id, register, value) -> None`. Static source validation
rejects imports, dynamic execution, filesystem/network helpers, loops, and
adapter methods outside this allowlist; Docker isolation remains mandatory.

These are mock-register fixtures, not proof of actual INA219/MPU6050/BMP280
healthy ranges. The Pi reader path and thresholds remain unverified. Run the
host-side runner tests without Docker using:

```bash
python -m pytest ground/sandbox/tests -q
```
