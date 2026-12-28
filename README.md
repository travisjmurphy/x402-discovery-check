# x402 Discovery Readiness Check

Cloudflare Worker (x402 v2, Base USDC) + stdio/HTTP MCP server that tells an x402 **seller** whether directory crawlers can find a paid route, and what to fix first.

Package: 0 runtime dependencies (the Worker libraries are devDependencies and are bundled by Wrangler). Status: local build only. **Not deployed, not published, not pushed.** Separate from `launch-check`, which is unchanged.

## What it checks

Input: `{ "url": "https://seller.example.com" }` (an origin) or `{ "url": "https://seller.example.com/v1/thing" }` (a route), optional `"method": "GET" | "POST"`.

For an origin (path `/`), paid routes are auto-discovered from `/.well-known/x402.json`, then `/.well-known/x402`, then paid paths in `/openapi.json` (up to 5 routes).

| Check | Passes when |
|---|---|
| Unpaid 402 probe | The route answers an unpaid request with HTTP 402 and a readable challenge (base64 JSON `PAYMENT-REQUIRED` header or JSON body with `accepts[]`). No payment is ever sent. |
| `extensions.bazaar` | Present at top-level `extensions.bazaar`, `accepts[].extensions.bazaar` or `accepts[].extra.bazaar` (the exact location is reported), with an input schema (`info.input`, `schema.properties.input`, `inputSchema`) and an output schema (`info.output`, `schema.properties.output`, `outputSchema`). |
| `/openapi.json` | HTTP 200 valid OpenAPI, route documented, with `x-payment-info` and a `"402"` response. |
| `/.well-known/x402` and `/.well-known/x402.json` | Each is HTTP 200 valid JSON and lists the route (`resources`, `endpoints`, `routes`, `items`, `accepts`; strings or objects). |
| `/llms.txt` | HTTP 200, non-empty, not an HTML 404/SPA fallback. |
| Bonus (non-blocking) | CORS `Access-Control-Expose-Headers` includes `PAYMENT-REQUIRED` and `PAYMENT-RESPONSE`; `/.well-known/mcp.json` or `/.well-known/mcp/server-card.json` exists. |

Output: `verdict` (`READY` = all core checks pass, `NEEDS_FIXES` = valid 402 but discovery/schema gaps, `NOT_READY` = no valid 402), `score` 0-100, per-route details, and `fixes`: an ordered list of `{ priority, severity, code, title, detail, targetPath }`.

Score weights: valid 402 = 30, bazaar present = 15, bazaar input schema = 10, bazaar output schema = 10, openapi exists = 5, openapi `x-payment-info` = 8, openapi 402 response = 7, `/.well-known/x402.json` lists route = 5, `/.well-known/x402` lists route = 5, llms.txt = 5.

Fix order: unreachable / no 402 -> missing bazaar or its schemas -> well-known manifests -> OpenAPI -> llms.txt -> optional CORS/MCP hints.

When an origin lists several routes, the overall verdict and score are those of the best route; every checked route is listed in `routes`.

Both well-known paths are core checks, because crawler gaps on the extensionless `/.well-known/x402` are a known complaint. Some live sellers (including some LOUDTZU Workers) serve only `/.well-known/x402`, so they score 95 `NEEDS_FIXES` with the single fix `WELL_KNOWN_X402_JSON_MISSING`.

## SSRF protection

Blocked with a free HTTP 400 before any payment: non-http(s) schemes (`file:`, `ftp:`, ...), credentials in the URL, `localhost`, single-label hosts, `.local`, `.internal`, `.localhost`, `.arpa`, `.lan`, `.home`, `.corp`, `.intranet`, and private/reserved IPs: 0.0.0.0/8, 10/8, 127/8, 100.64/10, 169.254/16, 172.16/12, 192.168/16, 192.0.0/24, 198.18/15, 224/4+, `::`, `::1`, fc00::/7, fe80::/10, multicast, IPv4-mapped/compatible IPv6, NAT64 and 6to4 embeddings. Decimal, hex and octal IPv4 forms are parsed too.

Every fetch uses `redirect: "manual"`; each redirect `Location` is re-checked with the same guard (max 3 hops). A redirect to a blocked host returns a free HTTP 400 and is not settled. Per-request timeout 8 s; response bodies are capped at 512 KB.

Known limit: hostnames are not resolved before fetching (no DNS API is used), so a public DNS name that resolves to a private IP is not detected. Only the supplied origin is fetched; no third-party APIs.

## Payment and failure rules

- `POST` and `GET` `/v1/discovery-check`: $0.005 (5000 atomic USDC on Base, `eip155:8453`), x402 v2 with Bazaar metadata.
- Bare `GET` (or empty `POST`) with no `url` checks a public example route, so unpaid probes get a clean 402.
- Invalid input or blocked URL: free HTTP 400, $0.
- `X402_PAY_TO` is required. If unset, not a valid EVM address, or the zero address, every route returns HTTP 503 `MISCONFIGURED`, $0. No payout address is hardcoded.
- If the target origin returns no HTTP response at all (DNS, connection or timeout), the Worker returns HTTP 503 `TARGET_UNREACHABLE`, $0 settled. If the origin responds but the route is not a valid 402, that is a normal paid result with verdict `NOT_READY`.
- Settlement happens only after a valid report is produced (post-fetch settlement).
- Optional Ed25519 receipts: set `RECEIPT_SIGNING_PRIVATE_KEY` (and optional `RECEIPT_SIGNING_KEY_ID`) to add `X-Guard-Receipt-Signature`, `X-Guard-Receipt-Key-Id`, `X-Guard-Receipt-Timestamp`.

## Discovery routes

`GET /`, `/health`, `/.well-known/x402.json`, `/.well-known/x402`, `/.well-known/mcp.json`, `/.well-known/mcp/server-card.json`, `/openapi.json`, `/llms.txt`, `/example`, `POST /mcp`. CORS `Access-Control-Expose-Headers`: `PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-PAYMENT-RESPONSE, X-Guard-Receipt-Signature, X-Guard-Receipt-Key-Id, X-Guard-Receipt-Timestamp`.

## curl examples

```bash
# Unpaid probe -> 402
curl -i https://<your-worker>/v1/discovery-check

# Check a route (after paying via an x402 client)
curl -i "https://<your-worker>/v1/discovery-check?url=https%3A%2F%2Fseller.example.com%2Fv1%2Fthing"
curl -i -X POST https://<your-worker>/v1/discovery-check -H 'content-type: application/json' \
  -d '{"url":"https://seller.example.com","method":"GET"}'
```

## Free local CLI

`bin/x402-discovery-check.js` runs the same SSRF-safe engine locally, for free. It sends unpaid probes only and has zero runtime dependencies (Node built-ins plus the compiled engine in `built/`). Run `npm run build` first, or install the package so the `x402-discovery-check` bin is linked.

```bash
x402-discovery-check <origin-or-route-url> [--json] [--markdown] [--timeout <ms>] [--method <GET|POST>] [--help] [--version]

# Human-readable table + ordered fix list
node bin/x402-discovery-check.js https://x402-public-data.loudtzu.workers.dev/weather/brief

# Markdown report to paste into a PR or issue
node bin/x402-discovery-check.js https://seller.example.com --markdown > discovery-report.md

# Full JSON report, custom timeout, POST first
node bin/x402-discovery-check.js https://seller.example.com/v1/thing --json --timeout 15000 --method POST
```

- Default output: target, verdict (`READY` / `NEEDS_FIXES` / `NOT_READY`), score `N/100`, a per-check table (unpaid 402 probe, 402 `extensions.bazaar` input/output schema, `/openapi.json` `x-payment-info` and 402 response, `/.well-known/x402`, `/.well-known/x402.json`, `/llms.txt`), routes checked when an origin lists several, and the ordered fix list.
- `--json`: the exact engine report as pretty JSON. `--markdown`: a GitHub-flavored Markdown report. The two cannot be combined.
- `--timeout <ms>`: per-request timeout, positive integer 1-120000 (default 8000). `--method`: GET or POST to try first.
- Private and internal URLs are refused before any fetch, and redirects to them are refused too.

Exit codes:

| Code | Meaning |
|---|---|
| 0 | Check completed and a report was produced (any verdict: READY, NEEDS_FIXES or NOT_READY) |
| 1 | Bad arguments, invalid URL, or SSRF-blocked private/internal URL (including a redirect to one) |
| 2 | Target origin unreachable (no HTTP response: DNS, connection or timeout), or unexpected error |

## MCP

Tool: `check_x402_discovery` (`url`, optional `method`).

stdio (free, runs locally and fetches only the supplied public origin):

```json
{
  "mcpServers": {
    "x402-discovery-check": { "command": "node", "args": ["/workspace/agent-tools/x402-discovery-check/built/mcp-stdio.js"] }
  }
}
```

The stdio server is also exposed as the `x402-discovery-check-mcp` bin (`built/mcp-stdio.js`). The `x402-discovery-check` bin is the free CLI above.

HTTP: `POST /mcp` JSON-RPC (`initialize`, `tools/list`, `tools/call`). On the hosted Worker, `tools/call` returns payment guidance pointing at the paid x402 endpoint.

## Local development

```bash
npm install
npm test               # build + unit tests
npm run typecheck
npm run check:runtime  # wrangler dry-run bundle check + wrangler dev --local + x402-preflight
npm run smoke:live     # read-only live checks against public x402 origins
npm run scan:secrets
node bin/x402-discovery-check.js <url>   # free local CLI (after npm run build)
```

Local staging only: `npx wrangler dev --local --var X402_PAY_TO:0x26abdbd6cfc29e49dae97643ea979677744a6866`. In production set `X402_PAY_TO` as a Worker secret.

## License

MIT, Copyright (c) 2026 LOUDTZU.
