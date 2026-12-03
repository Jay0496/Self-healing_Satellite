FROM python:3.12.8-slim-bookworm

ARG SENSOR_ID
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd --gid 65532 sandbox \
    && useradd --uid 65532 --gid 65532 --no-create-home --shell /usr/sbin/nologin sandbox

WORKDIR /opt/sandbox
COPY ground/sandbox/container_runner.py /opt/sandbox/container_runner.py
COPY flight/fsm/no_op_stub.py /opt/sandbox/no_op_stub.py
COPY ground/sandbox/sensors/${SENSOR_ID}/fixtures/ /opt/sandbox/fixtures/
COPY ground/sandbox/sensors/${SENSOR_ID}/sensor_profile.json /opt/sandbox/sensor_profile.json

USER 65532:65532
ENTRYPOINT ["python", "-I", "/opt/sandbox/container_runner.py"]
