# BOFH Excuses API

A Rust implementation of the Bastard Operator From Hell excuses API.

## Run

```bash
export ATTACKS_API_KEY=your-api-key-here
cargo run --release
```

The API listens on `http://localhost:3000` by default.

## Endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | `/v1/excuses/random?count=N` | Random excuse(s), 1-50 |
| GET | `/v1/excuses/:id` | Excuse by ID |
| GET | `/v1/excuses` | All excuses |
| GET | `/health` | Health check |
| GET | `/openapi.json` | OpenAPI 3.1 specification |
| GET | `/internal/attacks?since=N` | Traefik attack summary (API key required) |

Set `Accept: text/plain` on excuse endpoints for plain text.

## Environment

| Variable | Required | Default |
|----------|----------|---------|
| `PORT` | No | `3000` |
| `ATTACKS_API_KEY` | Yes | - |
| `TRAEFIK_LOG_PATH` | No | `/var/log/traefik/access.log` |
| `CORS_ORIGINS` | No | `*` |

## Docker

```bash
docker build -t bofh-api .
docker run -d -p 3000:3000 -e ATTACKS_API_KEY=your-secret bofh-api
```

## Linux Binaries

Prebuilt statically linked MUSL binaries are available in `dist/`:

- `bofh-api-linux-amd64`
- `bofh-api-linux-arm64`
- `bofh-api-windows-amd64.exe`

Run a binary on Linux:

```bash
chmod +x bofh-api-linux-amd64
ATTACKS_API_KEY=your-secret ./bofh-api-linux-amd64
```
