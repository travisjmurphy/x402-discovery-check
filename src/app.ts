// Hono Worker app for x402-discovery-check.
// - 100/100 x402-preflight discovery + strict CORS on every route (including 402, 400, 503, OPTIONS)
// - 1 paid x402 v2 route (POST & GET /v1/discovery-check) with explicit post-fetch settlement + Ed25519 receipt signing
// - Remote MCP JSON-RPC endpoint at POST /mcp
import { Hono } from 'hono';
import { HonoAdapter, x402HTTPResourceServer } from '@x402/hono';
import { x402ResourceServer, HTTPFacilitatorClient } from '@x402/core/server';
import { ExactEvmScheme } from '@x402/evm/exact/server';
import { bazaarResourceServerExtension, declareDiscoveryExtension } from '@x402/extensions/bazaar';
import { BASE_CAIP2, PRICES, SERVICE, SERVICE_TITLE, VERSION, settings, type Env, type Settings } from './config.js';
import { runDiscoveryCheck, validateInput, EXAMPLE_URL, type FetchLike } from './check.js';
import { ALL_TOOLS, PAID_PATHS, TOOL_SCHEMAS, applyCors, buildExample, buildLlmsTxt, buildMcpServerCard, buildOpenApi, buildWellKnownMcp, buildWellKnownX402, corsPreflightResponse } from './discovery.js';
import { handleMcpJsonRpc } from './mcp-core.js';
import { loadReceiptSigner, type ReceiptSigner } from './receipt.js';

export { PAID_PATHS };

export interface AppOptions {
  facilitatorClient?: any;
  hosted?: boolean;
  fetchImpl?: FetchLike;
  receiptSigner?: ReceiptSigner;
}

const VALID_VERDICTS = ['READY', 'NEEDS_FIXES', 'NOT_READY'];
const TAGS = ['x402', 'mcp', 'discovery', 'openapi', 'bazaar', 'llms-txt', 'seller', 'readiness', 'base'];
const clip = (t: string, max = 450) => (t.length <= max ? t : t.slice(0, max - 1) + '...');

export async function createApp(env: Env, opts: AppOptions = {}) {
  const cfg: Settings = settings(env); // throws ConfigError -> caller returns 503
  const signer = opts.receiptSigner ?? await loadReceiptSigner(env as any);
  const app = new Hono();
  const origin = (c: any) => cfg.publicUrl || new URL(c.req.url).origin;

  app.use('*', async (c, next) => {
    if (c.req.method === 'OPTIONS') return corsPreflightResponse();
    await next();
    c.res = applyCors(c.res);
  });

  app.get('/', (c) => c.json({
    name: SERVICE,
    title: SERVICE_TITLE,
    version: VERSION,
    network: 'Base (mainnet, real USDC)',
    chainId: 8453,
    payTo: cfg.payTo,
    description: 'x402 Discovery Readiness Check: checks /openapi.json, /.well-known/x402(.json), /llms.txt and the 402 extensions.bazaar block of a public x402 origin or route, and returns READY/NEEDS_FIXES/NOT_READY with a 0-100 score and an ordered fix list.',
    endpoints: {
      'POST/GET /v1/discovery-check': '$' + PRICES.discoveryCheck.usd + ' USDC (' + PRICES.discoveryCheck.atomic + ' atomic)',
      'POST /mcp': 'MCP JSON-RPC 2.0 (initialize, tools/list, tools/call)',
    },
    discovery: {
      x402: origin(c) + '/.well-known/x402.json',
      x402Alias: origin(c) + '/.well-known/x402',
      mcp: origin(c) + '/.well-known/mcp.json',
      mcpServerCard: origin(c) + '/.well-known/mcp/server-card.json',
      openapi: origin(c) + '/openapi.json',
      llms: origin(c) + '/llms.txt',
      example: origin(c) + '/example',
      health: origin(c) + '/health',
    },
    dataSources: 'Direct unpaid HTTP fetches to the user-supplied public origin only. Zero third-party APIs. Private/internal URLs blocked.',
    settlement: 'Post-fetch settlement: EIP-3009 verified upfront, settled ONLY after a valid fresh JSON report. Unreachable target origin returns HTTP 503 with $0 settled.',
    bareGetExample: EXAMPLE_URL,
  }));

  app.get('/health', (c) => c.json({ ok: true, service: SERVICE, version: VERSION, chain: 'base', chainId: 8453, time: new Date().toISOString() }));
  app.get('/robots.txt', (c) => c.text('User-agent: *\nAllow: /\n'));
  app.get('/.well-known/x402.json', (c) => c.json(buildWellKnownX402(origin(c), cfg.payTo, signer)));
  app.get('/.well-known/x402', (c) => c.json(buildWellKnownX402(origin(c), cfg.payTo, signer)));
  app.get('/.well-known/mcp.json', (c) => c.json(buildWellKnownMcp(origin(c))));
  app.get('/.well-known/mcp/server-card.json', (c) => c.json(buildMcpServerCard(origin(c))));
  app.get('/openapi.json', (c) => c.json(buildOpenApi(origin(c))));
  app.get('/llms.txt', (c) => c.text(buildLlmsTxt(origin(c))));
  app.get('/example', (c) => c.json(buildExample()));

  app.post('/mcp', async (c) => {
    let body: any;
    try { body = await c.req.json(); } catch {
      return c.json({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }, 400);
    }
    const res = await handleMcpJsonRpc(body, { mode: 'remote-http', fetchImpl: opts.fetchImpl, origin: origin(c) });
    if (res === null) return new Response(null, { status: 202 });
    return c.json(res, 200);
  });

  const fc = opts.facilitatorClient || new HTTPFacilitatorClient({ url: cfg.facilitatorUrl });
  const server = new x402ResourceServer(fc).register(BASE_CAIP2, new ExactEvmScheme());
  server.registerExtension(bazaarResourceServerExtension);

  const routes: Record<string, any> = {};
  for (const t of ALL_TOOLS) {
    const common = {
      accepts: { scheme: 'exact', price: '$' + t.priceUsd, network: BASE_CAIP2, payTo: cfg.payTo, maxTimeoutSeconds: 60 },
      description: clip(t.description),
      mimeType: 'application/json',
      serviceName: SERVICE,
      tags: TAGS,
    };
    routes['GET ' + t.path] = {
      ...common,
      extensions: { ...declareDiscoveryExtension({ input: t.inputExample, inputSchema: t.inputSchema, output: { example: t.outputExample, schema: { type: 'object' } } }) },
    };
    routes['POST ' + t.path] = {
      ...common,
      extensions: { ...declareDiscoveryExtension({ bodyType: 'json', input: t.inputExample, inputSchema: t.inputSchema, output: { example: t.outputExample, schema: { type: 'object' } } }) },
    };
  }

  const httpServer = new x402HTTPResourceServer(server, routes);
  let initPromise: Promise<unknown> | null = null;
  const ensureInit = () => (initPromise ||= httpServer.initialize().catch((e) => { initPromise = null; throw e; }));
  if (!opts.hosted) ensureInit().catch(() => {});

  const parseBody = async (c: any): Promise<Record<string, unknown> | null> => {
    if (c.req.method === 'GET') return { ...c.req.query() };
    const text = await c.req.text();
    if (!text.trim()) return { ...c.req.query() };
    try {
      const j = JSON.parse(text);
      return j && typeof j === 'object' && !Array.isArray(j) ? { ...c.req.query(), ...j } : null;
    } catch { return null; }
  };

  const path = PAID_PATHS.discoveryCheck;
  app.on(['GET', 'POST'], path, async (c) => {
    // (a) validate input first: free 400 (including SSRF blocks)
    const raw = await parseBody(c);
    if (raw === null) return c.json({ error: 'INVALID_INPUT', hint: 'POST body must be a JSON object.', charged: false, settled: false }, 400);
    const bareGet = Object.keys(raw).length === 0; // bare GET or empty POST probe -> public example, so crawlers get a clean 402
    const v = validateInput(raw, { bareGet });
    if (!v.ok) return c.json(v.body, 400);

    try { await ensureInit(); } catch {
      return c.json({ error: 'FACILITATOR_UNAVAILABLE', charged: false, settled: false }, 503);
    }

    const adapter = new HonoAdapter(c);
    const context: any = {
      adapter,
      path: c.req.path,
      method: c.req.method,
      paymentHeader: c.req.header('payment-signature') || c.req.header('x-payment'),
    };
    let result: any;
    try { result = await httpServer.processHTTPRequest(context); }
    catch { return c.json({ error: 'FACILITATOR_UNAVAILABLE', charged: false, settled: false }, 503); }

    if (result.type === 'payment-error') {
      const r = result.response;
      const headers = new Headers(r.headers || {});
      if (r.isHtml) return new Response(r.body, { status: r.status, headers });
      if (!headers.has('content-type')) headers.set('content-type', 'application/json');
      return new Response(typeof r.body === 'string' ? r.body : JSON.stringify(r.body ?? {}), { status: r.status, headers });
    }
    if (result.type !== 'payment-verified') return c.json({ error: 'PAYMENT_REQUIRED', charged: false, settled: false }, 402);

    // (d) run the discovery check
    let report: Awaited<ReturnType<typeof runDiscoveryCheck>>;
    try {
      report = await runDiscoveryCheck(v.input, { fetchImpl: opts.fetchImpl });
    } catch {
      return c.json({ error: 'CHECK_FAILED', charged: false, settled: false, hint: 'The discovery check did not complete. Nothing was charged. Retry later.' }, 503);
    }

    // A redirect to a private/internal host: free 400, nothing settled.
    if (report.ssrfBlockedRedirect) {
      return c.json({ error: 'REDIRECT_TO_BLOCKED_HOST', message: 'The target redirected to a private or internal URL (' + report.ssrfBlockedRedirect.url + '), which is blocked.', charged: false, settled: false }, 400);
    }
    // Target origin gave no HTTP response at all: fail closed, $0 settled.
    if (!report.originReachable) {
      return c.json({ error: 'TARGET_UNREACHABLE', verdict: 'NOT_READY', message: 'The target origin did not return any HTTP response (DNS, connection or timeout failure). Nothing was charged.', url: v.input.url, charged: false, settled: false }, 503);
    }
    if (!report || !VALID_VERDICTS.includes(report.verdict)) {
      return c.json({ error: 'CHECK_FAILED', charged: false, settled: false }, 503);
    }

    // (f) settle ONLY after valid fresh JSON report
    const body = JSON.stringify({ ...report, charged: true, settled: true });
    let settle: any;
    try {
      settle = await httpServer.processSettlement(result.paymentPayload, result.paymentRequirements, result.declaredExtensions, { request: context }, undefined, result.beforeHandlerSettlement);
    } catch {
      return c.json({ error: 'SETTLEMENT_FAILED', charged: false, settled: false }, 402);
    }
    if (!settle?.success) {
      const headers = new Headers(settle?.headers || {});
      headers.set('content-type', 'application/json');
      return new Response(JSON.stringify({ error: 'SETTLEMENT_FAILED', reason: settle?.errorReason ?? null, charged: false, settled: false }), { status: 402, headers });
    }
    const headers = new Headers(settle.headers || {});
    headers.set('content-type', 'application/json');
    headers.set('cache-control', 'no-store');
    if (signer.enabled) {
      const ts = new Date().toISOString();
      try {
        for (const [h, val] of Object.entries(await signer.sign(body, path, report.verdict, ts))) headers.set(h, val);
      } catch { /* receipt signing is optional */ }
    }
    return new Response(body, { status: 200, headers });
  });

  app.notFound((c) => c.json({ error: 'NOT_FOUND', charged: false }, 404));
  return app;
}
