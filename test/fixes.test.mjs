import { test } from 'node:test';
import assert from 'node:assert/strict';
import { runDiscoveryCheck } from '../built/check.js';
import { makeSellerFetch, ORIGIN, openapiDoc } from './helpers.mjs';

const run = (opts, url = ORIGIN + '/v1/thing') => runDiscoveryCheck({ url, usedExample: false }, { fetchImpl: makeSellerFetch(opts) });
const codes = (r) => r.fixes.map((f) => f.code);

test('missing x-payment-info -> NEEDS_FIXES with OPENAPI_MISSING_X_PAYMENT_INFO', async () => {
  const r = await run({ noPaymentInfo: true });
  assert.equal(r.verdict, 'NEEDS_FIXES');
  assert.deepEqual(codes(r), ['OPENAPI_MISSING_X_PAYMENT_INFO']);
  assert.equal(r.score, 92);
});

test('missing 402 response in openapi', async () => {
  const r = await run({ no402: true });
  assert.deepEqual(codes(r), ['OPENAPI_MISSING_402_RESPONSE']);
  assert.equal(r.score, 93);
});

test('route missing from /.well-known/x402 and from /.well-known/x402.json', async () => {
  const a = await run({ wkRoutes: ['/v1/other'] });
  assert.deepEqual(codes(a), ['WELL_KNOWN_X402_ROUTE_NOT_LISTED']);
  const b = await run({ wkJson404: true });
  assert.deepEqual(codes(b), ['WELL_KNOWN_X402_JSON_MISSING']);
  const c = await run({ wk404: true, wkJsonRoutes: ['/v1/other'] });
  assert.deepEqual(codes(c), ['WELL_KNOWN_X402_JSON_ROUTE_NOT_LISTED', 'WELL_KNOWN_X402_MISSING']);
  for (const r of [a, b, c]) assert.equal(r.verdict, 'NEEDS_FIXES');
});

test('missing /llms.txt and HTML 200 SPA fallback rejected', async () => {
  const a = await run({ llms404: true });
  assert.deepEqual(codes(a), ['LLMS_TXT_MISSING']);
  assert.equal(a.score, 95);
  const b = await run({ llmsHtml: true });
  assert.deepEqual(codes(b), ['LLMS_TXT_MISSING']);
  assert.equal(b.routes[0].checks.llmsTxt.looksLikeHtml, true);
});

test('missing extensions.bazaar, missing input schema, missing output schema', async () => {
  const a = await run({ noBazaar: true });
  assert.equal(codes(a)[0], 'MISSING_BAZAAR_EXTENSION');
  assert.equal(a.score, 65);
  const b = await run({ noInput: true });
  assert.deepEqual(codes(b), ['MISSING_BAZAAR_INPUT_SCHEMA']);
  const c = await run({ noOutput: true });
  assert.deepEqual(codes(c), ['MISSING_BAZAAR_OUTPUT_SCHEMA']);
});

test('ordered fix list: bazaar > well-known > openapi > llms, priorities 1..n', async () => {
  const r = await run({ noBazaar: true, wkJson404: true, wk404: true, noPaymentInfo: true, no402: true, llms404: true });
  assert.deepEqual(codes(r), ['MISSING_BAZAAR_EXTENSION', 'WELL_KNOWN_X402_JSON_MISSING', 'WELL_KNOWN_X402_MISSING', 'OPENAPI_MISSING_X_PAYMENT_INFO', 'OPENAPI_MISSING_402_RESPONSE', 'LLMS_TXT_MISSING']);
  assert.deepEqual(r.fixes.map((f) => f.priority), [1, 2, 3, 4, 5, 6]);
  for (const f of r.fixes) for (const k of ['priority', 'severity', 'code', 'title', 'detail', 'targetPath']) assert.ok(k in f, k);
  assert.equal(r.verdict, 'NEEDS_FIXES');
});

test('route not returning 402 -> NOT_READY, ROUTE_NOT_402 first', async () => {
  const r = await run({ routeStatus: 200, llms404: true });
  assert.equal(r.verdict, 'NOT_READY');
  assert.equal(codes(r)[0], 'ROUTE_NOT_402');
  assert.ok(r.score < 70);
});

test('unreachable origin -> originReachable false, NOT_READY', async () => {
  const r = await run({ networkFail: true });
  assert.equal(r.originReachable, false);
  assert.equal(r.verdict, 'NOT_READY');
  assert.equal(codes(r)[0], 'ORIGIN_UNREACHABLE');
});

test('openapi missing entirely', async () => {
  const r = await run({ openapi404: true });
  assert.deepEqual(codes(r), ['OPENAPI_MISSING']);
});

test('bonus signals are reported but do not block READY', async () => {
  const r = await run({ noCors: true });
  assert.equal(r.verdict, 'READY');
  assert.equal(r.score, 100);
  assert.deepEqual(codes(r), ['CORS_EXPOSE_HEADERS_INCOMPLETE']);
  assert.equal(r.routes[0].bonus.mcpManifest.validJson, true);
});

test('route redirect to metadata IP is reported as ssrfBlockedRedirect', async () => {
  const f = makeSellerFetch({ handler: async (url) => (url === ORIGIN + '/v1/thing' ? new Response(null, { status: 302, headers: { location: 'http://169.254.169.254/' } }) : null) });
  const r = await runDiscoveryCheck({ url: ORIGIN + '/v1/thing', usedExample: false }, { fetchImpl: f });
  assert.ok(r.ssrfBlockedRedirect);
  assert.ok(!f.calls.some((c) => c.url.includes('169.254')));
});
