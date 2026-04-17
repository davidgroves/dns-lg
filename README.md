# DNS Looking Glass

HTTP API and web UI to run DNS queries (any type/class) against a **fixed list of resolvers** from YAML config. Transports: plain **UDP/TCP** (with `auto` fallback), **DNS-over-HTTPS (DoH)**, **DNS-over-TLS (DoT)**, and **DNS-over-QUIC (DoQ)**. Intended for operators and customers debugging a DNS platform.

Features: Microsoft Entra ID (OIDC) optional, Prometheus `/metrics`, NDJSON [wide events](https://jeremymorrell.dev/blog/a-practitioners-guide-to-wide-events/), OpenAPI at `/api/v1/openapi.yaml`, RFC 7807 errors, split Docker images (API + nginx SPA).

## Quick start (local)

```bash
cp config.example.yaml config.yaml   # or edit bundled config.yaml
go run ./cmd/api -config config.yaml
```

In another terminal:

```bash
cd web && npm install && npm run dev
```

Vite proxies `/api` to `http://127.0.0.1:8080`. With `auth.enabled: false`, no login is required.

## Docker Compose

```bash
docker compose up --build
```

- API: `http://localhost:8080`
- Web (nginx → API): `http://localhost:8081`

Set `CORS_ALLOWED_ORIGINS` on the API service if you add more browser origins.

## Entra ID

1. Register a **Single-page application** for the UI; add redirect URI (e.g. `http://localhost:5173`).
2. Register a **Web API** (or expose an API on the SPA app); define a scope (e.g. `access_as_user`).
3. Grant the SPA permission to that scope.
4. In `config.yaml`: `auth.enabled: true`, set `issuer` and `audience` (API application ID URI or client id as required by your token).
5. In `web/.env` (or build args): `VITE_REQUIRE_AUTH=true`, `VITE_ENTRA_TENANT_ID`, `VITE_ENTRA_CLIENT_ID`, `VITE_ENTRA_API_SCOPE=api://.../access_as_user`.

Optional `internal_group_id`: Entra group object ID; members may query `visibility: internal` resolvers.

## Encrypted DNS (DoH / DoT / DoQ)

- **`protocol: dot`**: Resolver `address` is a hostname or IP; `port` is the DoT endpoint (often `853`).
- **`protocol: doh`**: Resolver `address` must be a full **HTTPS** URL to the DoH path (e.g. `https://dns.google/dns-query`). `port` is ignored.
- **`protocol: doq`**: Resolver `address` and `port` for the QUIC endpoint (often `784`). TLS uses ALPN `doq`.
- **`auto`**: UDP then TCP on truncation only; it does not select encrypted transports.

## Multi-site hub (regional egress matrix)

To compare CDN or geo-DNS answers **as seen from different regions** (e.g. LHR, IAD, SIN), deploy **one dns-lg API per egress location**, each with the same logical resolver `id`s (for example `cf` → `1.1.1.1`, `gg` → `8.8.8.8`). Then enable **hub** on a central instance that fans out to those regional URLs over your private network.

- **Config**: `hub.enabled: true` and `hub.sites` (`id`, `label`, `base_url`, optional `upstream_bearer_env` for a static service token per site). A hub-only process may use `resolvers: []`.
- **API**: `GET /api/v1/vantages/catalog` (merged catalogs), `POST /api/v1/vantages/query` with `vantage_ids`, `resolver_ids`, and the same fields as `/query` (`name`, `type`, `class`, `protocol`, …). The browser talks only to the hub; the hub calls each regional `/api/v1/query`.
- **UI**: When the catalog endpoint exists, choose **Multi-site hub**, pick vantages and resolvers, then **Run matrix query**. The matrix highlights cells whose summary differs from the most common answer in the grid.
- **Limits**: `limits.max_resolvers_per_request` (default 8) and `limits.max_vantages_per_hub_request` (default 16) apply to fan-out size.

**EDNS Client Subnet** can sometimes steer resolver behavior, but it is **not** a substitute for real regional egress; CDNs may key off resolver IP, ECS handling, or other signals.

## API

- `GET /health`
- `GET /metrics` (Prometheus)
- `GET /api/v1/openapi.yaml`
- `GET /api/v1/resolvers` (JWT if auth enabled)
- `POST /api/v1/query` JSON: `resolver_id` or `resolver_ids`, `name`, `type`, `class`, `protocol` (`udp`|`tcp`|`auto`|`doh`|`dot`|`doq`), `timeout_ms`, `include_dig_text`
- **Hub (when configured):** `GET /api/v1/vantages/catalog`, `POST /api/v1/vantages/query` (see OpenAPI)

See [openapi/openapi.yaml](openapi/openapi.yaml).

## Testing

`go test ./...` includes `internal/dnsengine` unit tests (including a mocked DoH server). DoT and DoQ are not exercised against the network in CI; validate those against your own resolver entries and `protocol` `dot` / `doq`.

## Wide event fields (subset)

One JSON line per request: `main`, `trace.trace_id`, `http.request.*`, `duration_ms`, `dns.*`, `dns_query.duration_ms`, `user.*`, `auth.duration_ms`, `error` (boolean), `service.*`, `instance.id`. Enable `redact_qname` to hash query names in logs.

## License

Use and modify as needed for your organization.
