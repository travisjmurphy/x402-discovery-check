import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { createApp } from '../built/app.js';
import worker from '../built/worker.js';
import { verifyReceipt } from '../built/receipt.js';
import { TEST_PAY_TO, makeMockFacilitator, makePaymentHeader, makeSellerFetch, ORIGIN } from './helpers.mjs';

const ENV = { X402_PAY_TO: TEST_PAY_TO };
const PATH = '/v1/discovery-check';

async function app(opts = {}, env = ENV) {
  const fac = makeMockFacilitator(opts.fac ?? {});
  const a = await createApp(env, { facilitatorClient: fac.client, fetchImpl: opts.fetchImpl ?? makeSellerFetch(), receiptSigner: opts.receiptSigner });
  return { a, fac };
}

async function paid(a, url, init = {}) {
  const unpaid = await a.request(url, { ...init });
  assert.equal(unpaid.status, 402, 'unpaid -> 402');
  const hdr = unpaid.headers.get('payment-required');
  return a.request(url, { ...init, headers: { ...(init.headers || {}), 'PAYMENT-SIGNATURE': makePaymentHeader(hdr) } });
}

test('discovery routes, CORS expose headers, openapi x-payment-info', async () => {
  const { a } = await app();
  for (const p of ['/', '/health', '/.well-known/x402.json', '/.well-known/x402', '/.well-known/mcp.json', '/.well-known/mcp/server-card.json', '/openapi.json', '/llms.txt', '/example']) {
    const r = await a.request('https://svc.test' + p);
    assert.equal(r.status, 200, p);
    assert.equal(r.headers.get('access-control-allow-origin'), '*', p);
  }
  const wk = await (await a.request('https://svc.test/.well-known/x402')).json();
  assert.equal(wk.resources.length, 1);
  assert.equal(wk.resources[0].accepts[0].amount, '5000');
  assert.equal(wk.resources[0].accepts[0].payTo, TEST_PAY_TO);
  const oa = await (await a.request('https://svc.test/openapi.json')).json();
  assert.ok(oa.paths[PATH].get['x-payment-info']);
  assert.ok(oa.paths[PATH].post.responses['402']);
  const llms = await (await a.request('https://svc.test/llms.txt')).text();
  assert.match(llms, /check_x402_discovery/);
  const opt = await a.request('https://svc.test' + PATH, { method: 'OPTIONS' });
  assert.equal(opt.status, 204);
  const ex = opt.headers.get('access-control-expose-headers');
  for (const h of ['PAYMENT-REQUIRED', 'PAYMENT-RESPONSE', 'X-Guard-Receipt-Signature', 'X-Guard-Receipt-Key-Id', 'X-Guard-Receipt-Timestamp']) assert.ok(ex.includes(h), h);
});

test('bare GET and POST unpaid -> 402 v2 with bazaar input/output and 5000 atomic', async () => {
  const { a, fac } = await app();
  for (const init of [{ method: 'GET' }, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ url: ORIGIN }) }]) {
    const r = await a.request('https://svc.test' + PATH, init);
    assert.equal(r.status, 402);
    const pr = JSON.parse(Buffer.from(r.headers.get('payment-required'), 'base64').toString());
    assert.equal(pr.x402Version, 2);
    assert.equal(pr.accepts[0].amount, '5000');
    assert.equal(pr.accepts[0].network, 'eip155:8453');
    assert.ok(pr.extensions.bazaar.info.input);
    assert.ok(pr.extensions.bazaar.info.output);
  }
  assert.equal(fac.state.settleCalls, 0);
});

test('SSRF-blocked input returns free 400 before payment, 0 settle', async () => {
  const { a, fac } = await app();
  for (const u of ['http://localhost/', 'http://127.0.0.1/', 'http://169.254.169.254/', 'http://[::ffff:127.0.0.1]/', 'http://2130706433/', 'file:///etc/passwd', 'https://user:pass@example.com/']) {
    const r = await a.request('https://svc.test' + PATH + '?url=' + encodeURIComponent(u));
    assert.equal(r.status, 400, u);
    const j = await r.json();
    assert.equal(j.charged, false);
    assert.equal(r.headers.get('access-control-allow-origin'), '*');
  }
  const p = await a.request('https://svc.test' + PATH, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ url: 'http://10.0.0.1/' }) });
  assert.equal(p.status, 400);
  const missing = await a.request('https://svc.test' + PATH, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ method: 'GET' }) });
  assert.equal(missing.status, 400);
  assert.equal(fac.state.settleCalls, 0);
  assert.equal(fac.state.verifyCalls, 0);
});

test('paid bare GET (example) and POST return report, settle exactly once after fetch', async () => {
  const events = [];
  const seller = makeSellerFetch();
  const fetchImpl = async (u, i) => { events.push('fetch'); return seller(u, i); };
  const { a, fac } = await app({ fetchImpl, fac: { events } });
  const r = await paid(a, 'https://svc.test' + PATH + '?url=' + encodeURIComponent(ORIGIN + '/v1/thing'));
  assert.equal(r.status, 200);
  const j = await r.json();
  assert.equal(j.verdict, 'READY');
  assert.equal(j.input.usedExample, false);
  assert.equal(j.charged, true);
  assert.equal(fac.state.settleCalls, 1);
  assert.ok(r.headers.get('payment-response'));
  const lastFetch = events.lastIndexOf('fetch');
  assert.ok(lastFetch >= 0 && events.indexOf('settle') > lastFetch, 'settlement happens after target fetches: ' + events.join(','));

  const r2 = await paid(a, 'https://svc.test' + PATH, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ url: ORIGIN + '/' }) });
  assert.equal(r2.status, 200);
  const j2 = await r2.json();
  assert.equal(j2.input.mode, 'origin');
  assert.equal(fac.state.settleCalls, 2);
});

test('unreachable target origin -> 503 TARGET_UNREACHABLE, $0 settled', async () => {
  const { a, fac } = await app({ fetchImpl: makeSellerFetch({ networkFail: true }) });
  const r = await paid(a, 'https://svc.test' + PATH + '?url=' + encodeURIComponent('https://down.example.com/'));
  assert.equal(r.status, 503);
  const j = await r.json();
  assert.equal(j.error, 'TARGET_UNREACHABLE');
  assert.equal(j.settled, false);
  assert.equal(fac.state.settleCalls, 0);
});

test('paid request whose target redirects to metadata IP -> 400, $0 settled', async () => {
  const seller = makeSellerFetch({ handler: async (url) => (new URL(url).pathname === '/v1/thing' ? new Response(null, { status: 302, headers: { location: 'http://169.254.169.254/' } }) : null) });
  const { a, fac } = await app({ fetchImpl: seller });
  const r = await paid(a, 'https://svc.test' + PATH + '?url=' + encodeURIComponent(ORIGIN + '/v1/thing'));
  assert.equal(r.status, 400);
  assert.equal((await r.json()).error, 'REDIRECT_TO_BLOCKED_HOST');
  assert.equal(fac.state.settleCalls, 0);
});

test('invalid payment -> 402, no settle', async () => {
  const { a, fac } = await app({ fac: { verifyInvalid: true } });
  const r = await paid(a, 'https://svc.test' + PATH + '?url=' + encodeURIComponent(ORIGIN + '/v1/thing'));
  assert.equal(r.status, 402);
  assert.equal(fac.state.settleCalls, 0);
});

test('Ed25519 receipt sign / verify / tamper', async () => {
  const { privateKey } = generateKeyPairSync('ed25519');
  const der = privateKey.export({ format: 'der', type: 'pkcs8' });
  const seed = der.subarray(der.length - 32).toString('hex');
  const { a } = await app({}, { ...ENV, RECEIPT_SIGNING_PRIVATE_KEY: seed, RECEIPT_SIGNING_KEY_ID: 'k1' });
  const r = await paid(a, 'https://svc.test' + PATH + '?url=' + encodeURIComponent(ORIGIN + '/v1/thing'));
  assert.equal(r.status, 200);
  const body = await r.text();
  const sig = r.headers.get('x-guard-receipt-signature');
  const ts = r.headers.get('x-guard-receipt-timestamp');
  assert.ok(sig && ts);
  assert.equal(r.headers.get('x-guard-receipt-key-id'), 'k1');
  const wk = await (await a.request('https://svc.test/.well-known/x402.json')).json();
  const pub = wk.receiptSigning.receiptSigningPubkey;
  assert.equal(await verifyReceipt({ body, route: PATH, verdict: 'READY', timestamp: ts, signatureB64: sig, publicKeyB64: pub }), true);
  assert.equal(await verifyReceipt({ body: body.replace('READY', 'NOT_READY'), route: PATH, verdict: 'READY', timestamp: ts, signatureB64: sig, publicKeyB64: pub }), false);
  assert.equal(await verifyReceipt({ body, route: PATH, verdict: 'NOT_READY', timestamp: ts, signatureB64: sig, publicKeyB64: pub }), false);
});

test('worker fails closed 503 on unset / invalid X402_PAY_TO, with CORS', async () => {
  for (const env of [{}, { X402_PAY_TO: 'not-an-address' }, { X402_PAY_TO: '0x' + '0'.repeat(40) }]) {
    for (const p of ['/health', PATH, '/.well-known/x402.json']) {
      const r = await worker.fetch(new Request('https://svc.test' + p), env);
      assert.equal(r.status, 503, p);
      assert.equal((await r.json()).error, 'MISCONFIGURED');
      assert.equal(r.headers.get('access-control-allow-origin'), '*');
    }
  }
  const ok = await worker.fetch(new Request('https://svc.test/health'), ENV);
  assert.equal(ok.status, 200);
  const opt = await worker.fetch(new Request('https://svc.test' + PATH, { method: 'OPTIONS' }), {});
  assert.equal(opt.status, 204);
});

test('HTTP MCP: tools/list has check_x402_discovery; remote tools/call points to paid endpoint', async () => {
  const { a } = await app();
  const rpc = (body) => a.request('https://svc.test/mcp', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  const init = await (await rpc({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} })).json();
  assert.equal(init.result.serverInfo.name, 'x402-discovery-check');
  const list = await (await rpc({ jsonrpc: '2.0', id: 2, method: 'tools/list' })).json();
  assert.deepEqual(list.result.tools.map((t) => t.name), ['check_x402_discovery']);
  const call = await (await rpc({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'check_x402_discovery', arguments: { url: ORIGIN } } })).json();
  assert.equal(call.result.isError, true);
  assert.match(call.result.content[0].text, /PAYMENT_REQUIRED_FOR_REMOTE_EXECUTION/);
});

function stdioSession(lines) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['built/mcp-stdio.js'], { cwd: new URL('..', import.meta.url).pathname, stdio: ['pipe', 'pipe', 'inherit'] });
    let out = '';
    child.stdout.on('data', (d) => { out += d; });
    child.on('close', () => resolve(out.trim().split('\n').filter(Boolean).map((l) => JSON.parse(l))));
    child.on('error', reject);
    for (const l of lines) child.stdin.write(JSON.stringify(l) + '\n');
    child.stdin.end();
    setTimeout(() => child.kill(), 20000);
  });
}

test('stdio MCP: initialize, tools/list, check_x402_discovery blocks private URL', async () => {
  const res = await stdioSession([
    { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} },
    { jsonrpc: '2.0', id: 2, method: 'tools/list' },
    { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'check_x402_discovery', arguments: { url: 'http://169.254.169.254/' } } },
    { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'nope', arguments: {} } },
  ]);
  assert.equal(res.length, 4);
  assert.equal(res[0].result.serverInfo.name, 'x402-discovery-check');
  assert.equal(res[1].result.tools[0].name, 'check_x402_discovery');
  assert.equal(res[2].result.isError, true);
  assert.match(res[2].result.content[0].text, /PRIVATE_OR_INTERNAL_HOST/);
  assert.equal(res[3].result.isError, true);
});

test('bare GET with no url uses the public example (unpaid -> 402, not 400)', async () => {
  const { a } = await app();
  const r = await a.request('https://svc.test' + PATH);
  assert.equal(r.status, 402);
});

test('empty POST probe (no body) -> 402, not 400', async () => {
  const { a } = await app();
  const r = await a.request('https://svc.test' + PATH, { method: 'POST' });
  assert.equal(r.status, 402);
});
