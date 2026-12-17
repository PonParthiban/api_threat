# ThreatScope — Threat Intelligence Dashboard

Go + PostgreSQL collector for AlienVault OTX subscribed pulses, paired with a read-only `net/http` REST API, ClickHouse analytics, and the ThreatScope React dashboard.

## Prerequisites

- Go `1.27+`
- PostgreSQL (apply migrations `migrations/001_init.sql` through `migrations/005_outbox.sql` in order)
- Docker & Docker Compose (optional, for local Redpanda in Stage 6 and ClickHouse in Stage 7)
- Node.js `>= 22.12.0` (or `^20.19.0`) and npm for building or developing the UI
- Environment variables in `.env` (see below)

### Key Environment Variables

- `DATABASE_URL` — PostgreSQL connection string (required by collector, publisher, API server, and analytics worker)
- `OTX_API_KEY` — AlienVault OTX API key (required by `cmd/api` collector only)
- `OTX_PAGE_LIMIT` (`20`), `OTX_MAX_PAGES` (`0`), `OTX_INITIAL_LOOKBACK_DAYS` (`0`)
- `COLLECTION_INTERVAL` (`0` = one-shot, e.g. `15m` for scheduled), `COLLECTION_RUN_TIMEOUT` (`10m`), `COLLECTION_INITIAL_RUN_TIMEOUT` (`30m`), `COLLECTION_CHECKPOINT_OVERLAP` (`5m`)
- `SOFT_DELETE_REMOVED_INDICATORS` (`false`)
- `SERVER_ADDR` (`127.0.0.1:8080`), `SERVER_QUERY_TIMEOUT` (`5s`), `SERVER_WRITE_TIMEOUT` (`15s`)
- `OLLAMA_URL` (`http://127.0.0.1:11434`), `OLLAMA_MODEL` (`qwen3.5:4b`), `OLLAMA_TIMEOUT` (`120s`), `OLLAMA_KEEP_ALIVE` (`10m`), `OLLAMA_NUM_CTX` (`4096`)
- `RETRIEVAL_URL` (`http://127.0.0.1:8090`), `RETRIEVAL_TIMEOUT` (`5s`), `RETRIEVAL_ADDR` (`127.0.0.1:8090`), `RETRIEVAL_DATABASE_URL`, `RETRIEVAL_REFRESH_INTERVAL` (`30m`)
- `KAFKA_BROKERS` (`127.0.0.1:9092`), `KAFKA_TOPIC` (`otx.pulses.events`), `OUTBOX_POLL_INTERVAL` (`2s`), `OUTBOX_BATCH_SIZE` (`50`), `OUTBOX_SEND_TIMEOUT` (`10s`), `OUTBOX_ONE_SHOT` (`false`)
- `CLICKHOUSE_USER`, `CLICKHOUSE_PASSWORD`, `CLICKHOUSE_DB` (`alienvault_analytics`), `CLICKHOUSE_URL` (optional for `cmd/server`, required by `cmd/analytics`)
- `ANALYTICS_KAFKA_GROUP` (`alienvault-analytics`), `ANALYTICS_BATCH_SIZE` (`50`), `ANALYTICS_RUN_BACKFILL` (`true`), `ANALYTICS_BACKFILL_ONLY` (`false`), `ANALYTICS_QUERY_TIMEOUT` (`5s`)

## Running in Development

Run the Go REST API server on port `8081` and the Vite dev server on port `5174` (which proxies `/api` and `/health` to `http://127.0.0.1:8081`):

```bash
# Terminal 1: Start Go API server on 127.0.0.1:8081
SERVER_ADDR=127.0.0.1:8081 go run ./cmd/server

# Terminal 2: Install UI dependencies (first time) and start Vite on 127.0.0.1:5174
cd web
npm ci
npm run dev
```

Open `http://127.0.0.1:5174` in your browser.

## Running in Production

Build the React bundle into `web/dist`, then compile/run `cmd/server` (which embeds `web/dist` directly into the Go binary via `//go:embed`):

```bash
# 1. Build static frontend assets
cd web
npm ci
npm run build
cd ..

# 2. Build and run the Go server (serves both API and embedded UI on 127.0.0.1:8080)
go build -o bin/otx-server ./cmd/server
./bin/otx-server
```

> Note: `go build ./...` and `go test ./...` also succeed when `web/dist` has not been built yet (the server runs in API-only mode in that case).

## Running the Collector

```bash
# One-shot collection (or scheduled when COLLECTION_INTERVAL is set)
go run ./cmd/api
```

## Running Redpanda & Outbox Publisher

```bash
# 1. Start local single-node Redpanda bound to 127.0.0.1:9092
docker compose up -d

# 2. Publish pending pulse outbox events to Redpanda
go run ./cmd/publisher

# 3. Sync pulse events + resumable one-time backfill into ClickHouse (single consumer)
go run ./cmd/analytics
```
