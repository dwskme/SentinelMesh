# SentinelMesh Developer Task Runner
# Usage: `just --list`

set dotenv-load := true

default:
    @just --list

# Install missing macOS prerequisites
prereqs:
    brew install just opa gosec

# Bootstrap local Python (uv), Go, and Next.js (pnpm) environments
setup:
    cp -n .env.example .env || true
    mkdir -p audit-data
    uv sync --group dev
    cd proxy && go mod tidy
    cd ui && pnpm install

# Start full Docker Compose stack (Postgres, MLflow, Prometheus, Grafana, MCP Sandbox, Attacker Sink, Go Proxy, UI)
up:
    docker compose -f deploy/docker-compose.yml up -d --build

# Stop Docker Compose stack
down:
    docker compose -f deploy/docker-compose.yml down

# Tail logs from SentinelMesh services
logs service="":
    docker compose -f deploy/docker-compose.yml logs -f {{service}}

# Run all unit, evasion, and policy tests
test:
    cd proxy && go test -v -race ./...
    opa test policies/ -v
    uv run pytest -v

# Run only OPA Rego policy tests
policy-test:
    opa test policies/ -v

# Run static security scanners (gosec + bandit + ruff)
security-scan:
    cd proxy && gosec ./...
    uv run bandit -r probe/src demo/ -x tests
    uv run ruff check probe/ demo/

# Run Go proxy natively on macOS host (for fast local iteration)
proxy-run:
    mkdir -p audit-data
    cd proxy && go run ./cmd/sentinel-proxy

# Start Layer 2 Hidden-State Probe FastAPI daemon on macOS host (Apple Silicon MPS/MLX GPU)
probe-serve:
    uv run --package sentinel-probe uvicorn sentinel_probe.server:app --host 0.0.0.0 --port 8091 --reload

# Build the 600+ EN/DE adversarial + hard benign negative dataset
probe-dataset:
    uv run --package sentinel-probe python -m sentinel_probe.dataset --output probe/data/en_de_benchmark.jsonl

# Train & evaluate Linear/MLP hidden-state probes vs Regex, DeBERTa-v3, and 3B LLM-Judge (logged to MLflow)
probe-train config="probe/configs/experiment.yaml":
    uv run --package sentinel-probe python -m sentinel_probe.train_eval --config {{config}}

# Run Go streaming proxy microbenchmarks (< 5 ms SLA verification)
bench:
    cd proxy && go test -bench=. -benchmem -count=3 ./internal/scanner/... ./internal/audit/...

# Verify EU AI Act Art. 12 SHA-256 hash-chained audit ledger
audit-verify file="audit-data/audit.jsonl":
    cd proxy && go run ./cmd/sentinel-verify --file ../{{file}}

# Run end-to-end MittelstandDesk indirect prompt injection attack & defense simulation
attack-sim:
    uv run --package sentinel-demo python -m copilot.run_scenario
