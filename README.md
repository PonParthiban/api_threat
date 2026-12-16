# AlienVault OTX Collector & Read-Only Dashboard

Go + PostgreSQL collector for AlienVault OTX subscribed pulses, paired with a read-only `net/http` REST API and embedded React dashboard.

## Prerequisites

- Go `1.27+`
- PostgreSQL (apply migrations `migrations/001_init.sql`, `migrations/002_soft_delete_and_checkpoints.sql`, and `migrations/003_rest_api_indexes.sql` in order)
- Node.js `>= 22.12.0` (or `^20.19.0`) and npm for building or developing the UI
- Environment variables in `.env` (see below)

### Key Environment Variables

- `DATABASE_URL` — PostgreSQL connection string (required by collector and API server)
- `OTX_API_KEY` — AlienVault OTX API key (required by `cmd/api` collector only)
- `OTX_PAGE_LIMIT` (`20`), `OTX_MAX_PAGES` (`0`), `OTX_INITIAL_LOOKBACK_DAYS` (`0`)
- `COLLECTION_INTERVAL` (`0` = one-shot, e.g. `15m` for scheduled), `COLLECTION_RUN_TIMEOUT` (`10m`), `COLLECTION_INITIAL_RUN_TIMEOUT` (`30m`), `COLLECTION_CHECKPOINT_OVERLAP` (`5m`)
- `SOFT_DELETE_REMOVED_INDICATORS` (`false`)
- `SERVER_ADDR` (`127.0.0.1:8080`), `SERVER_QUERY_TIMEOUT` (`5s`), `SERVER_WRITE_TIMEOUT` (`15s`)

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
