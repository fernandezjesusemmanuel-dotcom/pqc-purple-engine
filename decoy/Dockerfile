# Build from the project root:  docker build -f decoy/Dockerfile -t pqc-decoy:latest .
FROM python:3.13-slim-trixie
RUN pip install --no-cache-dir "paramiko==5.1.0" "cryptography==50.0.2"
WORKDIR /opt
COPY decoy /opt/decoy
# No USER here on purpose: the orchestrator runs it as the host user (--user uid:gid) so log files are yours.
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
ENTRYPOINT ["python", "-m", "decoy.main"]
