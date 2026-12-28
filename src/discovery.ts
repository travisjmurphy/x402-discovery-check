// 100/100 x402-preflight discovery documents + strict CORS headers for x402-discovery-check.
import { BASE_CAIP2, BASE_USDC, PRICES, SERVICE, SERVICE_TITLE, VERSION } from './config.js';
import { EXAMPLE_URL } from './check.js';
import { receiptAdvertisement, type ReceiptSigner } from './receipt.js';

export const PAID_PATHS = {
  discoveryCheck: '/v1/discovery-check',
} as const;

export const CORS_EXPOSE_HEADERS = [
  'PAYMENT-REQUIRED',
  'PAYMENT-RESPONSE',
  'X-PAYMENT-RESPONSE',
  'X-Guard-Receipt-Signature',
  'X-Guard-Receipt-Key-Id',
  'X-Guard-Receipt-Timestamp',
].join(', ');

export const CORS_ALLOW_HEADERS = [
  'Content-Type',
  'Authorization',
  'PAYMENT-SIGNATURE',
  'X-PAYMENT',
  'X-Requested-With',
].join(', ');

export const CORS_HEADERS: Record<string, string> = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': CORS_ALLOW_HEADERS,
  'Access-Control-Expose-Headers': CORS_EXPOSE_HEADERS,
};

export function corsPreflightResponse(): Response {
  return new Response(null, { status: 204, headers: { ...CORS_HEADERS, 'Access-Control-Max-Age': '86400' } });
}

export function applyCors(res: Response): Response {
  const headers = new Headers(res.headers);
  for (const [k, v] of Object.entries(CORS_HEADERS)) headers.set(k, v);
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
}

export const TOOL_SCHEMAS = {
  check_x402_discovery: {
    name: 'check_x402_discovery',
    path: PAID_PATHS.discoveryCheck,
    priceUsd: PRICES.discoveryCheck.usd,
    amountAtomic: PRICES.discoveryCheck.atomic,
    description: 'x402 Discovery Readiness Check for sellers: given a public origin or paid route URL, checks /openapi.json (x-payment-info + 402 response), /.well-known/x402 and /.well-known/x402.json route listings, /llms.txt, and whether the unpaid 402 carries extensions.bazaar with input and output schema. Returns READY/NEEDS_FIXES/NOT_READY, a 0-100 score, and an ordered fix list. Unpaid probes only; private/internal URLs are blocked.',
    inputExample: { url: EXAMPLE_URL },
    inputSchema: {
      type: 'object',
      properties: {
        url: { type: 'string', description: 'Public http(s) origin (https://example.com) or paid route URL (https://example.com/v1/thing). Private, loopback, link-local and internal hosts are rejected. Bare GET uses an example URL.' },
        method: { type: 'string', enum: ['GET', 'POST'], description: 'Optional HTTP method of the target paid route. If omitted, inferred from the manifest/OpenAPI, else GET then POST are tried.' },
      },
    },
    outputExample: {
      verdict: 'READY',
      score: 100,
      origin: 'https://seller.example.com',
      bestRoute: '/v1/thing',
      fixes: [],
      routes: [{ path: '/v1/thing', method: 'GET', verdict: 'READY', score: 100 }],
    },
  },
} as const;

export const ALL_TOOLS = [TOOL_SCHEMAS.check_x402_discovery];

export function buildWellKnownX402(origin: string, payTo: string, signer: ReceiptSigner) {
  const resources = ALL_TOOLS.map((t) => ({
    url: origin + t.path,
    method: 'POST',
    methods: ['POST', 'GET'],
    description: t.description,
    accepts: [
      {
        scheme: 'exact',
        network: BASE_CAIP2,
        amount: t.amountAtomic,
        asset: BASE_USDC,
        payTo,
        maxTimeoutSeconds: 60,
        extra: { name: 'USD Coin', version: '2' },
      },
    ],
  }));
  return {
    version: 1,
    x402Version: 2,
    service: {
      name: SERVICE,
      title: SERVICE_TITLE,
      version: VERSION,
      description: 'x402 Discovery Readiness Check: tells an x402 seller whether crawlers and directories can find a paid route, with an ordered fix list.',
      chain: 'base',
      chainId: 8453,
    },
    resources,
    receiptSigning: receiptAdvertisement(signer),
  };
}

export function buildMcpToolsList() {
  return ALL_TOOLS.map((t) => ({ name: t.name, description: t.description, inputSchema: t.inputSchema }));
}

export function buildWellKnownMcp(origin: string) {
  return {
    name: SERVICE,
    title: SERVICE_TITLE,
    version: VERSION,
    protocolVersion: '2025-03-26',
    description: 'x402 Discovery Readiness Check exposing check_x402_discovery via MCP (stdio + HTTP JSON-RPC) and an x402 v2 paid endpoint.',
    endpoint: origin + '/mcp',
    transport: {
      type: 'streamable-http',
      url: origin + '/mcp',
      stdio: { command: 'npx', args: ['-y', 'x402-discovery-check'] },
    },
    payment: { protocol: 'x402', version: 2, network: BASE_CAIP2, asset: BASE_USDC, manifest: origin + '/.well-known/x402.json' },
    capabilities: { tools: { listChanged: false } },
    tools: buildMcpToolsList(),
  };
}

export function buildMcpServerCard(origin: string) {
  return {
    serverInfo: { name: SERVICE, title: SERVICE_TITLE, version: VERSION },
    protocolVersion: '2025-03-26',
    transport: 'http',
    endpoint: origin + '/mcp',
    documentation: origin + '/llms.txt',
    openapi: origin + '/openapi.json',
    x402: origin + '/.well-known/x402.json',
    authentication: { type: 'x402', network: BASE_CAIP2, asset: BASE_USDC },
    tools: buildMcpToolsList(),
  };
}

export function buildOpenApi(origin: string) {
  const paths: Record<string, unknown> = {
    '/health': { get: { operationId: 'health', summary: 'Free health check', responses: { '200': { description: 'OK' } } } },
    '/.well-known/x402.json': { get: { operationId: 'well_known_x402', summary: 'x402 v2 discovery manifest', responses: { '200': { description: 'x402 discovery manifest JSON' } } } },
    '/.well-known/mcp.json': { get: { operationId: 'well_known_mcp', summary: 'MCP discovery manifest', responses: { '200': { description: 'MCP manifest JSON' } } } },
    '/mcp': { post: { operationId: 'mcp_jsonrpc', summary: 'MCP JSON-RPC 2.0 endpoint (initialize, tools/list, tools/call)', responses: { '200': { description: 'JSON-RPC 2.0 response' } } } },
  };
  for (const t of ALL_TOOLS) {
    const queryParams = Object.entries(t.inputSchema.properties).map(([name, prop]: [string, any]) => ({
      name, in: 'query', required: false, description: prop.description || name, schema: { type: 'string' },
    }));
    const commonResponses = {
      '200': {
        description: 'Discovery readiness report (paid)',
        headers: {
          'PAYMENT-RESPONSE': { description: 'x402 v2 settlement receipt', schema: { type: 'string' } },
          'X-Guard-Receipt-Signature': { description: 'Optional Ed25519 receipt signature', schema: { type: 'string' } },
        },
        content: { 'application/json': { schema: { type: 'object' }, example: t.outputExample } },
      },
      '400': { description: 'Invalid input or blocked private/internal URL (free; $0 charged)' },
      '402': { description: 'Payment Required (x402 v2)', headers: { 'PAYMENT-REQUIRED': { description: 'Base64-encoded x402 v2 challenge', schema: { type: 'string' } } } },
      '503': { description: 'Fail-closed: missing/invalid X402_PAY_TO, or the target origin did not respond ($0 settled)' },
    };
    const paymentInfo = { price: { mode: 'fixed', currency: 'USD', amount: t.priceUsd }, protocols: [{ x402: { network: BASE_CAIP2, asset: BASE_USDC, amount: t.amountAtomic } }] };
    paths[t.path] = {
      get: { operationId: t.name + '_get', summary: t.name + ' (GET)', description: t.description, parameters: queryParams, 'x-payment-info': paymentInfo, responses: commonResponses },
      post: {
        operationId: t.name + '_post', summary: t.name + ' (POST JSON)', description: t.description,
        requestBody: { required: false, content: { 'application/json': { schema: t.inputSchema, example: t.inputExample } } },
        'x-payment-info': paymentInfo, responses: commonResponses,
      },
    };
  }
  return {
    openapi: '3.1.0',
    info: { title: SERVICE_TITLE, version: VERSION, description: 'x402 Discovery Readiness Check (x402 v2 + MCP). Fetches only the supplied public origin. Fail-closed HTTP 503 with $0 settled when X402_PAY_TO is unset/invalid or the target origin is unreachable.' },
    servers: [{ url: origin }],
    paths,
  };
}

export function buildLlmsTxt(origin: string) {
  return [
    '# ' + SERVICE_TITLE,
    '',
    '> x402 Discovery Readiness Check (Cloudflare Worker x402 v2 + MCP server). Checks whether crawlers and directories can discover an x402 paid route. Fetches only the supplied public origin. Zero third-party APIs.',
    '',
    '## Discovery',
    '- x402 Manifest: ' + origin + '/.well-known/x402.json',
    '- x402 Manifest (alias): ' + origin + '/.well-known/x402',
    '- MCP Manifest: ' + origin + '/.well-known/mcp.json',
    '- MCP Server Card: ' + origin + '/.well-known/mcp/server-card.json',
    '- OpenAPI 3.1: ' + origin + '/openapi.json',
    '- Example Payloads: ' + origin + '/example',
    '- Health: ' + origin + '/health',
    '',
    '## Paid x402 v2 Endpoints (Base USDC, eip155:8453)',
    ...ALL_TOOLS.map((t) => '- POST/GET ' + origin + t.path + ' ($' + t.priceUsd + ' / ' + t.amountAtomic + ' atomic USDC) -- ' + t.description),
    '',
    '## MCP Tools (stdio & POST /mcp)',
    ...ALL_TOOLS.map((t) => '- ' + t.name + ': ' + t.description),
    '',
    '## Checks',
    '- /openapi.json: HTTP 200, valid JSON, route documented with x-payment-info and a 402 response.',
    '- /.well-known/x402 and /.well-known/x402.json: each lists the route.',
    '- /llms.txt: HTTP 200 plain text (HTML fallback pages are rejected).',
    '- Unpaid 402 probe: HTTP 402 with a readable challenge and extensions.bazaar carrying input and output schema.',
    '- Bonus: CORS Access-Control-Expose-Headers and MCP manifests.',
    '',
    '## Settlement & Fail-Closed Rules',
    '- Invalid input and private/internal URLs return a free HTTP 400 ($0 charged).',
    '- Payment is verified upfront via EIP-3009 and settled ONLY after a valid fresh JSON report is produced.',
    '- If the target origin does not respond at all, the Worker returns HTTP 503 with charged: false, settled: false ($0 settled).',
    '',
  ].join('\n');
}

export function buildExample() {
  return {
    note: 'Illustrative request and response shapes; not live results.',
    endpoints: {
      discoveryCheck: {
        method: 'POST', path: PAID_PATHS.discoveryCheck, priceUsd: PRICES.discoveryCheck.usd,
        input: TOOL_SCHEMAS.check_x402_discovery.inputExample,
        originInput: { url: 'https://seller.example.com' },
        outputShape: TOOL_SCHEMAS.check_x402_discovery.outputExample,
      },
    },
  };
}
