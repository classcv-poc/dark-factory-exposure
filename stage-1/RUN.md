# Exposure — Stage 1

HTTP service implementing the Stage 1 Exposure specification with SQLite WAL crash-safe persistence and an expected-loss patch planner.

## Build and Run with Docker

```bash
docker build -t exposure-stage-1 .
docker run --rm -p 8080:8080 -e PORT=8080 -v exposure-stage-1-data:/data exposure-stage-1
```

- Listens on `0.0.0.0:${PORT:-8080}` (default `8080`).
- Persists state durably under `${DATA_DIR:-/data}` (survives ungraceful restarts / `SIGKILL`).
- Makes zero outbound network calls at runtime.

## Run Locally (without Docker)

Requires Python 3.12 with `requirements.txt` installed (`fastapi`, `uvicorn`):

```bash
PORT=8080 DATA_DIR=./data uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8080} --workers 1 --no-access-log --log-level warning
```

Or using an explicit Python virtual environment:

```bash
PORT=8080 DATA_DIR=/tmp/exposure-stage-1-data /path/to/venv/bin/python -m uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8080} --workers 1 --no-access-log --log-level warning
```

Health check:

```bash
curl -fsS http://127.0.0.1:8080/health
```
