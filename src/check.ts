// x402 Discovery Readiness Check engine.
// Fetches ONLY the user-supplied public origin (and same-origin redirect targets it points to):
//   /openapi.json, /.well-known/x402, /.well-known/x402.json, /llms.txt,
//   /.well-known/mcp.json, /.well-known/mcp/server-card.json, and an unpaid probe of the target route(s).
// No payment is ever sent to the target. Zero third-party APIs.

import { checkUrlSsrf } from './ssrf.js';

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export const EXAMPLE_URL = 'https://x402-public-data.loudtzu.workers.dev/weather/brief';
export const MAX_ROUTES = 5;
export const MAX_REDIRECTS = 3;
export const FETCH_TIMEOUT_MS = 8000;
export const MAX_BYTES = 512 * 1024;
const USER_AGENT = 'x402-discovery-check/1.0 (+readiness check; unpaid probes only)';

export type Method = 'GET' | 'POST';
export type Verdict = 'READY' | 'NEEDS_FIXES' | 'NOT_READY';

export interface DiscoveryInput { url: string; method?: Method; usedExample: boolean }

export class InputError extends Error {
  code: string;
  constructor(code: string, message: string) { super(message); this.code = code; }
}

export function validateInput(raw: Record<string, unknown>, opts: { bareGet?: boolean } = {}):
  { ok: true; input: DiscoveryInput } | { ok: false; status: 400; body: Record<string, unknown> } {
  let url = raw.url;
  let usedExample = false;
  if ((url === undefined || url === null || url === '') && opts.bareGet) { url = EXAMPLE_URL; usedExample = true; }
  if (typeof url !== 'string' || !url.trim()) {
    return { ok: false, status: 400, body: { error: 'URL_REQUIRED', hint: 'Provide url: an https origin (https://example.com) or a paid route URL (https://example.com/v1/thing). Optional method: GET or POST.', example: { url: EXAMPLE_URL }, charged: false, settled: false } };
  }
  let method: Method | undefined;
  if (raw.method !== undefined && raw.method !== null && raw.method !== '') {
    const m = String(raw.method).toUpperCase();
    if (m !== 'GET' && m !== 'POST') return { ok: false, status: 400, body: { error: 'INVALID_METHOD', hint: 'method must be GET or POST.', charged: false, settled: false } };
    method = m;
  }
  const g = checkUrlSsrf(url);
  if (!g.ok) return { ok: false, status: 400, body: { error: g.code, message: g.message, charged: false, settled: false } };
  return { ok: true, input: { url: g.url.toString(), method, usedExample } };
}

// ---------------- safe fetch ----------------

export interface SafeResponse {
  url: string;
  finalUrl: string;
  status: number | null;
  headers: Record<string, string>;
  text: string;
  truncated: boolean;
  redirects: string[];
  error: string | null;       // network/timeout/redirect problem
  ssrfBlocked: { url: string; code: string; message: string } | null;
  ms: number;
}

async function readCapped(res: Response, cap: number): Promise<{ text: string; truncated: boolean }> {
  if (!res.body) return { text: '', truncated: false };
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let truncated = false;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        if (total + value.byteLength > cap) {
          chunks.push(value.subarray(0, Math.max(0, cap - total)));
          total = cap;
          truncated = true;
          try { await reader.cancel(); } catch { /* ignore */ }
          break;
        }
        chunks.push(value);
        total += value.byteLength;
      }
    }
  } catch { /* partial body is fine for inspection */ }
  const buf = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { buf.set(c, off); off += c.byteLength; }
  return { text: new TextDecoder('utf-8', { fatal: false }).decode(buf), truncated };
}

export async function safeFetch(target: string, method: Method, fetchImpl: FetchLike, opts: { timeoutMs?: number; maxBytes?: number } = {}): Promise<SafeResponse> {
  const started = Date.now();
  const out: SafeResponse = { url: target, finalUrl: target, status: null, headers: {}, text: '', truncated: false, redirects: [], error: null, ssrfBlocked: null, ms: 0 };
  let current = target;
  const first = checkUrlSsrf(current);
  if (!first.ok) { out.ssrfBlocked = { url: current, code: first.code, message: first.message }; out.ms = Date.now() - started; return out; }
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    let res: Response;
    try {
      const init: RequestInit = {
        method,
        redirect: 'manual',
        headers: { 'user-agent': USER_AGENT, accept: '*/*', ...(method === 'POST' ? { 'content-type': 'application/json' } : {}) },
        signal: AbortSignal.timeout(opts.timeoutMs ?? FETCH_TIMEOUT_MS),
        ...(method === 'POST' ? { body: '{}' } : {}),
      };
      res = await fetchImpl(current, init);
    } catch (e: any) {
      const name = String(e?.name || '');
      out.error = name === 'TimeoutError' || name === 'AbortError' ? 'TIMEOUT' : 'NETWORK_ERROR';
      out.ms = Date.now() - started;
      return out;
    }
    if ([301, 302, 303, 307, 308].includes(res.status)) {
      const loc = res.headers.get('location');
      try { await res.body?.cancel(); } catch { /* ignore */ }
      if (!loc) { out.status = res.status; out.error = 'REDIRECT_WITHOUT_LOCATION'; break; }
      let next: string;
      try { next = new URL(loc, current).toString(); } catch { out.status = res.status; out.error = 'REDIRECT_INVALID_LOCATION'; break; }
      const g = checkUrlSsrf(next);
      if (!g.ok) { out.status = res.status; out.ssrfBlocked = { url: next, code: g.code, message: g.message }; out.redirects.push(next); break; }
      if (hop === MAX_REDIRECTS) { out.status = res.status; out.error = 'TOO_MANY_REDIRECTS'; break; }
      out.redirects.push(next);
      current = next;
      if (res.status === 303) method = 'GET';
      continue;
    }
    out.status = res.status;
    res.headers.forEach((v, k) => { out.headers[k.toLowerCase()] = v; });
    const body = await readCapped(res, opts.maxBytes ?? MAX_BYTES);
    out.text = body.text;
    out.truncated = body.truncated;
    out.finalUrl = current;
    break;
  }
  out.finalUrl = current;
  out.ms = Date.now() - started;
  return out;
}

// ---------------- helpers ----------------

function parseJson(text: string): any | null {
  try { const j = JSON.parse(text); return j && typeof j === 'object' ? j : null; } catch { return null; }
}

function decodeB64Json(s: string): any | null {
  try {
    const norm = s.trim().replace(/-/g, '+').replace(/_/g, '/');
    const bin = atob(norm + '='.repeat((4 - (norm.length % 4)) % 4));
    const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    return parseJson(new TextDecoder().decode(bytes));
  } catch { return null; }
}

function isObj(v: unknown): v is Record<string, unknown> { return !!v && typeof v === 'object' && !Array.isArray(v); }
function nonEmpty(v: unknown): boolean {
  if (v === undefined || v === null) return false;
  if (typeof v === 'string') return v.trim().length > 0;
  if (Array.isArray(v)) return v.length > 0;
  if (typeof v === 'object') return Object.keys(v as object).length > 0;
  return true;
}

function normPath(p: string): string {
  let s = p.split('?')[0].split('#')[0];
  try { s = decodeURIComponent(s); } catch { /* keep */ }
  if (s.length > 1) s = s.replace(/\/+$/, '');
  return s || '/';
}

/** Does a listed resource (absolute URL, path, or template like /v1/{id}) refer to targetPath? */
export function resourceMatches(listed: string, origin: string, targetPath: string): boolean {
  let p = listed.trim();
  if (!p) return false;
  if (/^https?:\/\//i.test(p)) {
    try { const u = new URL(p); if (u.origin !== origin) return false; p = u.pathname; } catch { return false; }
  } else if (!p.startsWith('/')) {
    // bare relative path or "GET /path"
    const m = p.match(/^(?:GET|POST|PUT|DELETE|PATCH)\s+(\S+)$/i);
    if (m) p = m[1];
    if (/^https?:\/\//i.test(p)) return resourceMatches(p, origin, targetPath);
    if (!p.startsWith('/')) p = '/' + p;
  }
  const lp = normPath(p);
  const tp = normPath(targetPath);
  if (lp === tp) return true;
  if (/[:{*]/.test(lp)) {
    const re = new RegExp('^' + lp.split('/').map((seg) => (/^\{.*\}$/.test(seg) || seg.startsWith(':') || seg === '*' ? '[^/]+' : seg.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))).join('/') + '$');
    return re.test(tp);
  }
  return false;
}

function collectListed(doc: any): string[] {
  const out: string[] = [];
  const pushItem = (it: any) => {
    if (typeof it === 'string') { out.push(it); return; }
    if (!isObj(it)) return;
    for (const k of ['url', 'resource', 'path', 'endpoint', 'route', 'href']) {
      const v = (it as any)[k];
      if (typeof v === 'string') out.push(v);
      else if (isObj(v) && typeof (v as any).url === 'string') out.push((v as any).url);
    }
    if (Array.isArray((it as any).accepts)) for (const a of (it as any).accepts) if (isObj(a) && typeof (a as any).resource === 'string') out.push((a as any).resource);
  };
  if (Array.isArray(doc)) { doc.forEach(pushItem); return out; }
  if (!isObj(doc)) return out;
  for (const k of ['resources', 'endpoints', 'routes', 'items', 'accepts', 'services', 'paths']) {
    const v = (doc as any)[k];
    if (Array.isArray(v)) v.forEach(pushItem);
    else if (isObj(v)) for (const [key, val] of Object.entries(v)) { out.push(key); pushItem(val); }
  }
  return out;
}

function methodsForListed(doc: any, origin: string, targetPath: string): Method[] {
  const found = new Set<Method>();
  const scan = (arr: any[]) => {
    for (const it of arr) {
      if (!isObj(it)) continue;
      const names = collectListed([it]);
      if (!names.some((n) => resourceMatches(n, origin, targetPath))) continue;
      const ms = [it.method, ...(Array.isArray(it.methods) ? it.methods : [])];
      for (const m of ms) { const u = String(m || '').toUpperCase(); if (u === 'GET' || u === 'POST') found.add(u); }
    }
  };
  if (isObj(doc)) for (const k of ['resources', 'endpoints', 'routes', 'items']) if (Array.isArray(doc[k])) scan(doc[k]);
  return [...found];
}

// ---------------- OpenAPI ----------------

interface OpenApiEval {
  fetched: boolean;
  status: number | null;
  validJson: boolean;
  hasPaths: boolean;
  routeDocumented: boolean;
  matchedPath: string | null;
  methodsDocumented: string[];
  hasPaymentInfo: boolean;
  has402Response: boolean;
  error: string | null;
}

function evalOpenApi(res: SafeResponse, origin: string, targetPath: string): OpenApiEval {
  const e: OpenApiEval = { fetched: res.status !== null, status: res.status, validJson: false, hasPaths: false, routeDocumented: false, matchedPath: null, methodsDocumented: [], hasPaymentInfo: false, has402Response: false, error: res.error };
  if (res.status !== 200) return e;
  const doc = parseJson(res.text);
  if (!doc) return e;
  e.validJson = true;
  if (!isObj(doc.paths)) return e;
  e.hasPaths = true;
  const tp = normPath(targetPath);
  let item: any = null;
  for (const [p, v] of Object.entries(doc.paths)) {
    if (normPath(p) === tp || resourceMatches(p, origin, tp)) { item = v; e.matchedPath = p; break; }
  }
  if (!isObj(item)) return e;
  e.routeDocumented = true;
  for (const m of ['get', 'post']) {
    const op = item[m];
    if (!isObj(op)) continue;
    e.methodsDocumented.push(m.toUpperCase());
    if (nonEmpty(op['x-payment-info']) || nonEmpty(item['x-payment-info'])) e.hasPaymentInfo = true;
    if (isObj(op.responses) && Object.keys(op.responses).some((k) => k === '402')) e.has402Response = true;
  }
  return e;
}

function openApiPaidRoutes(res: SafeResponse): Array<{ path: string; methods: Method[] }> {
  if (res.status !== 200) return [];
  const doc = parseJson(res.text);
  if (!doc || !isObj(doc.paths)) return [];
  const out: Array<{ path: string; methods: Method[] }> = [];
  for (const [p, v] of Object.entries<any>(doc.paths)) {
    if (!isObj(v) || /\{/.test(p)) continue;
    const methods: Method[] = [];
    let paid = false;
    for (const m of ['get', 'post'] as const) {
      const op = v[m];
      if (!isObj(op)) continue;
      const isPaid = nonEmpty(op['x-payment-info']) || nonEmpty(v['x-payment-info']) || (isObj(op.responses) && '402' in op.responses);
      if (isPaid) { paid = true; methods.push(m.toUpperCase() as Method); }
    }
    if (paid) out.push({ path: p.startsWith('/') ? p : '/' + p, methods });
  }
  return out;
}

// ---------------- well-known ----------------

interface WellKnownEval {
  path: string;
  status: number | null;
  validJson: boolean;
  listedRouteCount: number;
  listsTargetRoute: boolean;
  error: string | null;
}

function evalWellKnown(path: string, res: SafeResponse, origin: string, targetPath: string): { eval: WellKnownEval; listed: string[]; doc: any } {
  const doc = res.status === 200 ? parseJson(res.text) : null;
  const listed = doc ? collectListed(doc) : [];
  return {
    doc,
    listed,
    eval: {
      path,
      status: res.status,
      validJson: !!doc,
      listedRouteCount: new Set(listed.map(normPath)).size,
      listsTargetRoute: listed.some((l) => resourceMatches(l, origin, targetPath)),
      error: res.error,
    },
  };
}

// ---------------- llms.txt ----------------

function evalLlms(res: SafeResponse, origin: string, targetPath: string) {
  const ct = (res.headers['content-type'] || '').toLowerCase();
  const t = res.text.trim();
  const looksHtml = ct.includes('text/html') || /^\s*(<!doctype\s+html|<html|<head|<body)/i.test(res.text);
  const exists = res.status === 200 && t.length > 0 && !looksHtml;
  return {
    status: res.status,
    contentType: ct || null,
    bytes: res.text.length,
    looksLikeHtml: looksHtml,
    exists,
    mentionsTargetRoute: exists && (res.text.includes(targetPath) || res.text.includes(origin + targetPath)),
    error: res.error,
  };
}

// ---------------- 402 probe ----------------

interface ProbeEval {
  method: Method;
  status: number | null;
  finalUrl: string;
  redirects: string[];
  is402: boolean;
  challengeSource: 'PAYMENT-REQUIRED header' | 'JSON body' | null;
  x402Version: number | null;
  acceptsCount: number;
  bazaar: { present: boolean; locations: string[]; hasInputSchema: boolean; hasOutputSchema: boolean; inputSchemaAt: string | null; outputSchemaAt: string | null };
  cors: { exposeHeaders: string | null; exposesPaymentRequired: boolean; exposesPaymentResponse: boolean };
  error: string | null;
  ssrfBlocked: SafeResponse['ssrfBlocked'];
}

function findBazaar(challenge: any): Array<{ location: string; value: any }> {
  const found: Array<{ location: string; value: any }> = [];
  if (!isObj(challenge)) return found;
  if (isObj(challenge.extensions) && nonEmpty((challenge.extensions as any).bazaar)) found.push({ location: 'extensions.bazaar', value: (challenge.extensions as any).bazaar });
  if (Array.isArray(challenge.accepts)) {
    challenge.accepts.forEach((a: any, i: number) => {
      if (!isObj(a)) return;
      if (isObj(a.extensions) && nonEmpty(a.extensions.bazaar)) found.push({ location: 'accepts[' + i + '].extensions.bazaar', value: a.extensions.bazaar });
      if (isObj(a.extra) && nonEmpty(a.extra.bazaar)) found.push({ location: 'accepts[' + i + '].extra.bazaar', value: a.extra.bazaar });
    });
  }
  return found;
}

function schemaSide(b: any, side: 'input' | 'output'): string | null {
  if (!isObj(b)) return null;
  if (isObj(b.info) && nonEmpty(b.info[side])) return 'info.' + side;
  if (isObj(b.schema) && isObj(b.schema.properties) && nonEmpty(b.schema.properties[side])) return 'schema.properties.' + side;
  const key = side + 'Schema';
  if (nonEmpty(b[key])) return key;
  if (isObj(b.info) && nonEmpty(b.info[key])) return 'info.' + key;
  if (isObj(b.schema) && nonEmpty(b.schema[key])) return 'schema.' + key;
  return null;
}

function evalProbe(method: Method, res: SafeResponse): ProbeEval {
  const p: ProbeEval = {
    method, status: res.status, finalUrl: res.finalUrl, redirects: res.redirects, is402: res.status === 402,
    challengeSource: null, x402Version: null, acceptsCount: 0,
    bazaar: { present: false, locations: [], hasInputSchema: false, hasOutputSchema: false, inputSchemaAt: null, outputSchemaAt: null },
    cors: { exposeHeaders: res.headers['access-control-expose-headers'] ?? null, exposesPaymentRequired: false, exposesPaymentResponse: false },
    error: res.error, ssrfBlocked: res.ssrfBlocked,
  };
  const expose = (p.cors.exposeHeaders || '').toLowerCase();
  p.cors.exposesPaymentRequired = expose.includes('payment-required') || expose.trim() === '*';
  p.cors.exposesPaymentResponse = expose.includes('payment-response') || expose.trim() === '*';
  if (!p.is402) return p;
  const candidates: Array<{ source: ProbeEval['challengeSource']; value: any }> = [];
  const hdr = res.headers['payment-required'];
  if (hdr) { const j = decodeB64Json(hdr); if (j) candidates.push({ source: 'PAYMENT-REQUIRED header', value: j }); }
  const body = parseJson(res.text);
  if (body && (body.x402Version !== undefined || Array.isArray(body.accepts))) candidates.push({ source: 'JSON body', value: body });
  if (!candidates.length) return p;
  p.challengeSource = candidates[0].source;
  for (const c of candidates) {
    if (p.x402Version === null && typeof c.value.x402Version === 'number') p.x402Version = c.value.x402Version;
    if (Array.isArray(c.value.accepts)) p.acceptsCount = Math.max(p.acceptsCount, c.value.accepts.length);
    for (const f of findBazaar(c.value)) {
      p.bazaar.present = true;
      const loc = f.location + ' (' + c.source + ')';
      if (!p.bazaar.locations.includes(loc)) p.bazaar.locations.push(loc);
      const i = schemaSide(f.value, 'input');
      const o = schemaSide(f.value, 'output');
      if (i && !p.bazaar.hasInputSchema) { p.bazaar.hasInputSchema = true; p.bazaar.inputSchemaAt = f.location + '.' + i; }
      if (o && !p.bazaar.hasOutputSchema) { p.bazaar.hasOutputSchema = true; p.bazaar.outputSchemaAt = f.location + '.' + o; }
    }
  }
  return p;
}

// ---------------- scoring ----------------

export interface Fix { priority: number; severity: 'critical' | 'high' | 'medium' | 'low'; code: string; title: string; detail: string; targetPath: string }

const WEIGHTS = {
  valid402: 30,
  bazaarPresent: 15,
  bazaarInput: 10,
  bazaarOutput: 10,
  openapiExists: 5,
  openapiPaymentInfo: 8,
  openapi402: 7,
  wellKnownJson: 5,
  wellKnown: 5,
  llms: 5,
} as const;

export interface RouteReport {
  route: string;
  path: string;
  method: Method;
  methodSource: string;
  verdict: Verdict;
  score: number;
  reachable: boolean;
  checks: {
    probe: ProbeEval & { attempts: Array<{ method: Method; status: number | null; error: string | null }> };
    openapi: OpenApiEval;
    wellKnownX402: WellKnownEval;
    wellKnownX402Json: WellKnownEval;
    llmsTxt: ReturnType<typeof evalLlms>;
  };
  bonus: {
    corsExposeHeaders: ProbeEval['cors'];
    mcpManifest: { status: number | null; validJson: boolean };
    mcpServerCard: { status: number | null; validJson: boolean };
  };
  fixes: Fix[];
}

function buildFixes(r: Omit<RouteReport, 'fixes' | 'verdict' | 'score'>, origin: string): { fixes: Fix[]; score: number; corePass: boolean; valid402: boolean } {
  const fixes: Fix[] = [];
  const add = (severity: Fix['severity'], code: string, title: string, detail: string, targetPath: string) =>
    fixes.push({ priority: 0, severity, code, title, detail, targetPath });
  const c = r.checks;
  const probe = c.probe;
  const valid402 = probe.is402 && probe.challengeSource !== null && probe.acceptsCount > 0;

  if (!r.reachable) {
    add('critical', 'ORIGIN_UNREACHABLE', 'Target did not respond', 'No HTTP response from ' + r.route + ' (' + (probe.error || 'network error') + '). Crawlers cannot index an unreachable route.', r.path);
  } else if (probe.ssrfBlocked) {
    add('critical', 'REDIRECT_TO_BLOCKED_HOST', 'Route redirects to a private or internal host', 'The unpaid probe was redirected to ' + probe.ssrfBlocked.url + ', which is blocked. Serve the 402 directly on a public URL.', r.path);
  } else if (!probe.is402) {
    add('critical', 'ROUTE_NOT_402', 'Unpaid request did not return HTTP 402', 'An unpaid ' + probe.method + ' to ' + r.route + ' returned HTTP ' + (probe.status ?? 'none') + '. x402 routes must answer unpaid requests with 402 Payment Required.', r.path);
  } else if (!valid402) {
    add('critical', 'INVALID_402_CHALLENGE', '402 response has no readable x402 challenge', 'HTTP 402 was returned but neither a base64 JSON PAYMENT-REQUIRED header nor a JSON body with accepts[] could be read.', r.path);
  }

  if (valid402) {
    if (!probe.bazaar.present) {
      add('high', 'MISSING_BAZAAR_EXTENSION', 'Add extensions.bazaar to the 402', 'The 402 challenge has no extensions.bazaar block (checked top-level extensions.bazaar, accepts[].extensions.bazaar and accepts[].extra.bazaar). Coinbase CDP Bazaar and PayAI index routes from this block.', r.path);
    } else {
      if (!probe.bazaar.hasInputSchema) add('high', 'MISSING_BAZAAR_INPUT_SCHEMA', 'Add the input schema to extensions.bazaar', 'extensions.bazaar was found at ' + probe.bazaar.locations.join(', ') + ' but has no input description (info.input, schema.properties.input or inputSchema).', r.path);
      if (!probe.bazaar.hasOutputSchema) add('high', 'MISSING_BAZAAR_OUTPUT_SCHEMA', 'Add the output schema to extensions.bazaar', 'extensions.bazaar was found at ' + probe.bazaar.locations.join(', ') + ' but has no output description (info.output, schema.properties.output or outputSchema).', r.path);
    }
  }

  const wkJson = c.wellKnownX402Json;
  const wk = c.wellKnownX402;
  if (!wkJson.validJson) add('medium', 'WELL_KNOWN_X402_JSON_MISSING', 'Serve /.well-known/x402.json', origin + '/.well-known/x402.json returned HTTP ' + (wkJson.status ?? 'none') + (wkJson.status === 200 ? ' but not valid JSON' : '') + '. Serve a JSON manifest listing paid routes.', '/.well-known/x402.json');
  else if (!wkJson.listsTargetRoute) add('medium', 'WELL_KNOWN_X402_JSON_ROUTE_NOT_LISTED', 'List this route in /.well-known/x402.json', '/.well-known/x402.json is valid JSON but does not list ' + r.path + '.', '/.well-known/x402.json');
  if (!wk.validJson) add('medium', 'WELL_KNOWN_X402_MISSING', 'Serve /.well-known/x402', origin + '/.well-known/x402 returned HTTP ' + (wk.status ?? 'none') + (wk.status === 200 ? ' but not valid JSON' : '') + '. Some crawlers read the extensionless path (a known gap when only .json is served).', '/.well-known/x402');
  else if (!wk.listsTargetRoute) add('medium', 'WELL_KNOWN_X402_ROUTE_NOT_LISTED', 'List this route in /.well-known/x402', '/.well-known/x402 is valid JSON but does not list ' + r.path + '.', '/.well-known/x402');

  const oa = c.openapi;
  if (!(oa.status === 200 && oa.validJson && oa.hasPaths)) add('medium', 'OPENAPI_MISSING', 'Serve /openapi.json with a paths object', origin + '/openapi.json returned HTTP ' + (oa.status ?? 'none') + (oa.status === 200 ? ' but is not valid OpenAPI JSON with paths' : '') + '. x402scan reads OpenAPI first.', '/openapi.json');
  else if (!oa.routeDocumented) add('medium', 'OPENAPI_ROUTE_NOT_DOCUMENTED', 'Document this route in /openapi.json', '/openapi.json has no paths entry matching ' + r.path + '.', '/openapi.json');
  else {
    if (!oa.hasPaymentInfo) add('medium', 'OPENAPI_MISSING_X_PAYMENT_INFO', 'Add x-payment-info to the OpenAPI operation', 'The /openapi.json entry for ' + (oa.matchedPath || r.path) + ' has no x-payment-info.', '/openapi.json');
    if (!oa.has402Response) add('medium', 'OPENAPI_MISSING_402_RESPONSE', 'Document the 402 response in /openapi.json', 'The /openapi.json entry for ' + (oa.matchedPath || r.path) + ' has no "402" response.', '/openapi.json');
  }

  if (!c.llmsTxt.exists) add('low', 'LLMS_TXT_MISSING', 'Serve /llms.txt as plain text', origin + '/llms.txt returned HTTP ' + (c.llmsTxt.status ?? 'none') + (c.llmsTxt.looksLikeHtml ? ' with HTML (likely a 404 page or SPA fallback)' : c.llmsTxt.status === 200 ? ' with empty content' : '') + '.', '/llms.txt');

  // Bonus, non-blocking
  if (valid402 && !(probe.cors.exposesPaymentRequired && probe.cors.exposesPaymentResponse)) add('low', 'CORS_EXPOSE_HEADERS_INCOMPLETE', 'Expose payment headers via CORS (optional)', 'Access-Control-Expose-Headers on the 402 should include PAYMENT-REQUIRED and PAYMENT-RESPONSE so browser agents can read them.', r.path);
  if (!(r.bonus.mcpManifest.validJson || r.bonus.mcpServerCard.validJson)) add('low', 'MCP_MANIFEST_MISSING', 'Serve an MCP manifest (optional)', 'Neither /.well-known/mcp.json nor /.well-known/mcp/server-card.json returned JSON. Only matters if you offer MCP.', '/.well-known/mcp.json');

  fixes.forEach((f, i) => { f.priority = i + 1; });

  let score = 0;
  if (valid402) score += WEIGHTS.valid402;
  if (valid402 && probe.bazaar.present) score += WEIGHTS.bazaarPresent;
  if (valid402 && probe.bazaar.hasInputSchema) score += WEIGHTS.bazaarInput;
  if (valid402 && probe.bazaar.hasOutputSchema) score += WEIGHTS.bazaarOutput;
  if (oa.status === 200 && oa.validJson && oa.hasPaths) score += WEIGHTS.openapiExists;
  if (oa.routeDocumented && oa.hasPaymentInfo) score += WEIGHTS.openapiPaymentInfo;
  if (oa.routeDocumented && oa.has402Response) score += WEIGHTS.openapi402;
  if (wkJson.listsTargetRoute) score += WEIGHTS.wellKnownJson;
  if (wk.listsTargetRoute) score += WEIGHTS.wellKnown;
  if (c.llmsTxt.exists) score += WEIGHTS.llms;

  const corePass = valid402 && probe.bazaar.present && probe.bazaar.hasInputSchema && probe.bazaar.hasOutputSchema
    && oa.routeDocumented && oa.hasPaymentInfo && oa.has402Response
    && wkJson.listsTargetRoute && wk.listsTargetRoute && c.llmsTxt.exists;
  return { fixes, score, corePass, valid402 };
}

// ---------------- main ----------------

export interface DiscoveryDeps { fetchImpl?: FetchLike; timeoutMs?: number; maxBytes?: number; now?: () => Date }

export async function runDiscoveryCheck(input: DiscoveryInput, deps: DiscoveryDeps = {}) {
  const fetchImpl = deps.fetchImpl ?? ((u: string, i?: RequestInit) => fetch(u, i));
  const fopts = { timeoutMs: deps.timeoutMs, maxBytes: deps.maxBytes };
  const target = new URL(input.url);
  const origin = target.origin;
  const isOriginOnly = (target.pathname === '/' || target.pathname === '') ;

  const get = (path: string) => safeFetch(origin + path, 'GET', fetchImpl, fopts);
  const [oaRes, wkRes, wkJsonRes, llmsRes, mcpRes, cardRes] = await Promise.all([
    get('/openapi.json'), get('/.well-known/x402'), get('/.well-known/x402.json'), get('/llms.txt'), get('/.well-known/mcp.json'), get('/.well-known/mcp/server-card.json'),
  ]);
  const discoveryResponses = [oaRes, wkRes, wkJsonRes, llmsRes, mcpRes, cardRes];
  const discoverySsrf = discoveryResponses.find((r) => r.ssrfBlocked)?.ssrfBlocked ?? null;

  // Candidate routes
  const wkDoc = wkRes.status === 200 ? parseJson(wkRes.text) : null;
  const wkJsonDoc = wkJsonRes.status === 200 ? parseJson(wkJsonRes.text) : null;
  let candidates: Array<{ path: string; methods: Method[]; source: string }> = [];
  let routeDiscovery = 'input route URL';
  if (isOriginOnly) {
    const seen = new Set<string>();
    const addFrom = (listed: string[], doc: any, source: string) => {
      for (const l of listed) {
        let p: string | null = null;
        if (/^https?:\/\//i.test(l)) { try { const u = new URL(l); if (u.origin === origin) p = u.pathname; } catch { /* skip */ } }
        else if (l.startsWith('/')) p = l.split('?')[0];
        if (!p || /\{/.test(p)) continue;
        const n = normPath(p);
        if (n === '/' || n.startsWith('/.') || n === '/openapi.json' || n === '/llms.txt' || seen.has(n)) continue;
        seen.add(n);
        candidates.push({ path: n, methods: doc ? methodsForListed(doc, origin, n) : [], source });
      }
    };
    if (wkJsonDoc) addFrom(collectListed(wkJsonDoc), wkJsonDoc, '/.well-known/x402.json');
    if (wkDoc) addFrom(collectListed(wkDoc), wkDoc, '/.well-known/x402');
    for (const r of openApiPaidRoutes(oaRes)) {
      const n = normPath(r.path);
      if (seen.has(n)) { const c = candidates.find((x) => x.path === n); if (c && !c.methods.length) c.methods = r.methods; continue; }
      seen.add(n);
      candidates.push({ path: n, methods: r.methods, source: '/openapi.json' });
    }
    routeDiscovery = candidates.length ? 'auto-discovered from ' + [...new Set(candidates.map((c) => c.source))].join(', ') : 'no paid routes listed in manifests or OpenAPI; probed origin root';
    if (!candidates.length) candidates.push({ path: '/', methods: [], source: 'origin root' });
    candidates = candidates.slice(0, MAX_ROUTES);
  } else {
    candidates.push({ path: normPath(target.pathname), methods: [], source: 'input' });
  }

  const oaMethods = (path: string): Method[] => {
    const e = evalOpenApi(oaRes, origin, path);
    return e.methodsDocumented.filter((m): m is Method => m === 'GET' || m === 'POST');
  };

  const reports: RouteReport[] = [];
  let probeSsrf: SafeResponse['ssrfBlocked'] = null;
  for (const cand of candidates) {
    const routeUrl = origin + (cand.path === '/' ? '/' : cand.path) + (isOriginOnly ? '' : target.search);
    const attempts: Array<{ method: Method; status: number | null; error: string | null }> = [];
    let method: Method;
    let methodSource: string;
    let order: Method[];
    const withFallback = (m: Method): Method[] => [m, m === 'GET' ? 'POST' : 'GET'];
    if (input.method) { order = withFallback(input.method); methodSource = 'input method (other method tried if not 402)'; }
    else if (cand.methods.length) { order = cand.methods.length === 1 ? withFallback(cand.methods[0]) : cand.methods; methodSource = 'manifest'; }
    else if (oaMethods(cand.path).length) { const om = oaMethods(cand.path); order = om.length === 1 ? withFallback(om[0]) : om; methodSource = 'openapi'; }
    else { order = ['GET', 'POST']; methodSource = 'unspecified: tried GET then POST'; }
    let best: ProbeEval | null = null;
    method = order[0];
    for (const m of order) {
      const res = await safeFetch(routeUrl, m, fetchImpl, fopts);
      const pe = evalProbe(m, res);
      attempts.push({ method: m, status: res.status, error: res.error });
      if (pe.ssrfBlocked) probeSsrf = pe.ssrfBlocked;
      if (!best || (pe.is402 && !best.is402)) { best = pe; method = m; }
      if (pe.is402) break;
      if (pe.ssrfBlocked) break;
    }
    const probe = { ...(best as ProbeEval), attempts };
    const base = {
      route: routeUrl,
      path: cand.path,
      method,
      methodSource,
      reachable: probe.status !== null,
      checks: {
        probe,
        openapi: evalOpenApi(oaRes, origin, cand.path),
        wellKnownX402: evalWellKnown('/.well-known/x402', wkRes, origin, cand.path).eval,
        wellKnownX402Json: evalWellKnown('/.well-known/x402.json', wkJsonRes, origin, cand.path).eval,
        llmsTxt: evalLlms(llmsRes, origin, cand.path),
      },
      bonus: {
        corsExposeHeaders: probe.cors,
        mcpManifest: { status: mcpRes.status, validJson: mcpRes.status === 200 && !!parseJson(mcpRes.text) },
        mcpServerCard: { status: cardRes.status, validJson: cardRes.status === 200 && !!parseJson(cardRes.text) },
      },
    };
    const { fixes, score, corePass, valid402 } = buildFixes(base, origin);
    const verdict: Verdict = corePass ? 'READY' : valid402 ? 'NEEDS_FIXES' : 'NOT_READY';
    reports.push({ ...base, verdict, score, fixes });
  }

  // Any response at all from the origin means it is reachable.
  const anyResponse = discoveryResponses.some((r) => r.status !== null) || reports.some((r) => r.reachable);
  const ssrf = probeSsrf || discoverySsrf;

  // Overall: best route (a seller origin is discoverable if at least one paid route is fully discoverable).
  const rank: Record<Verdict, number> = { READY: 2, NEEDS_FIXES: 1, NOT_READY: 0 };
  const best = reports.reduce((a, b) => (rank[b.verdict] > rank[a.verdict] || (rank[b.verdict] === rank[a.verdict] && b.score > a.score) ? b : a), reports[0]);

  return {
    service: 'x402-discovery-check',
    checkedAt: (deps.now ? deps.now() : new Date()).toISOString(),
    input: { url: input.url, method: input.method ?? null, usedExample: input.usedExample, mode: isOriginOnly ? 'origin' : 'route' },
    origin,
    originReachable: anyResponse,
    routeDiscovery,
    verdict: best.verdict,
    score: best.score,
    summary: best.verdict === 'READY'
      ? 'All core discovery checks pass for ' + best.path + '.'
      : best.verdict === 'NEEDS_FIXES'
        ? 'The route returns a valid 402, but ' + best.fixes.filter((f) => f.severity !== 'low').length + ' discovery gap(s) remain. See fixes in priority order.'
        : 'The route did not return a valid x402 402 challenge' + (anyResponse ? '.' : ', and the origin did not respond.'),
    bestRoute: best.path,
    routes: reports,
    fixes: best.fixes,
    ssrfBlockedRedirect: ssrf,
    limits: { maxRoutes: MAX_ROUTES, maxRedirects: MAX_REDIRECTS, timeoutMs: deps.timeoutMs ?? FETCH_TIMEOUT_MS, maxResponseBytes: deps.maxBytes ?? MAX_BYTES },
    scoring: WEIGHTS,
    notes: [
      'Unpaid probes only: no payment is sent to the target.',
      'Overall verdict and score are those of the best checked route when an origin lists several.',
      'DNS names are not resolved before fetching; literal private IPs, internal names and redirects to them are blocked.',
    ],
  };
}
