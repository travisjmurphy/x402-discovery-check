import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkUrlSsrf } from '../built/ssrf.js';
import { runDiscoveryCheck, validateInput, safeFetch, resourceMatches } from '../built/check.js';
import { makeSellerFetch, ORIGIN } from './helpers.mjs';

const BLOCKED = [
  'http://localhost/', 'https://localhost/x', 'http://127.0.0.1/', 'http://127.1.2.3/', 'http://10.0.0.1/', 'http://172.16.0.1/', 'http://172.31.255.255/',
  'http://192.168.1.1/', 'http://169.254.169.254/', 'http://100.64.0.1/', 'http://0.0.0.0/', 'http://[::1]/', 'http://[::]/', 'http://[fc00::1]/', 'http://[fd12::1]/',
  'http://[fe80::1]/', 'http://[::ffff:127.0.0.1]/', 'http://[::ffff:169.254.169.254]/', 'http://[::ffff:7f00:1]/', 'http://[64:ff9b::7f00:1]/',
  'http://2130706433/', 'http://0x7f000001/', 'http://0177.0.0.1/', 'http://0x7f.0.0.1/', 'http://127.1/', 'http://2852039166/',
  'https://foo.local/', 'https://svc.internal/', 'https://x.localhost/', 'https://1.0.0.127.in-addr.arpa/', 'https://metadata.google.internal/',
  'https://intranet/', 'file:///etc/passwd', 'ftp://example.com/', 'gopher://example.com/', 'https://user:pass@example.com/', 'https://user@example.com/',
  'http://LOCALHOST/', 'http://localhost./',
];

test('SSRF matrix: private, internal, encoded and credentialed URLs are blocked', () => {
  for (const u of BLOCKED) {
    const r = checkUrlSsrf(u);
    assert.equal(r.ok, false, 'should block ' + u);
  }
});

test('SSRF: public URLs allowed', () => {
  for (const u of ['https://example.com', 'https://example.com/v1/x?a=1', 'http://example.com/', 'https://x402-public-data.loudtzu.workers.dev/weather/brief', 'https://8.8.8.8/', 'https://[2606:4700::1111]/']) {
    assert.equal(checkUrlSsrf(u).ok, true, 'should allow ' + u);
  }
});

test('validateInput: blocked URL -> 400 free; missing url -> 400; bare GET -> example', () => {
  const b = validateInput({ url: 'http://169.254.169.254/' });
  assert.equal(b.ok, false);
  assert.equal(b.body.charged, false);
  assert.equal(validateInput({}).ok, false);
  const bare = validateInput({}, { bareGet: true });
  assert.equal(bare.ok, true);
  assert.equal(bare.input.usedExample, true);
  assert.equal(validateInput({ url: 'https://example.com', method: 'DELETE' }).ok, false);
  assert.equal(validateInput({ url: 'https://example.com', method: 'post' }).input.method, 'POST');
});

test('redirect: public URL 302 -> http://169.254.169.254/ is blocked and never fetched', async () => {
  const seen = [];
  const f = async (u) => {
    seen.push(u);
    if (u.startsWith('https://public.example.com')) return new Response(null, { status: 302, headers: { location: 'http://169.254.169.254/latest/meta-data/' } });
    return new Response('secret', { status: 200 });
  };
  const r = await safeFetch('https://public.example.com/v1/x', 'GET', f);
  assert.ok(r.ssrfBlocked, 'redirect target blocked');
  assert.equal(seen.length, 1);
  assert.equal(r.text, '');
});

test('redirect: relative redirect to localhost blocked; >3 hops stops', async () => {
  const f = async (u) => new Response(null, { status: 301, headers: { location: u.includes('a.example.com') ? 'http://localhost/admin' : 'https://a.example.com/next' } });
  const r = await safeFetch('https://b.example.com/', 'GET', f);
  assert.ok(r.ssrfBlocked);
  let n = 0;
  const loop = async () => { n++; return new Response(null, { status: 302, headers: { location: 'https://c.example.com/' + n } }); };
  const r2 = await safeFetch('https://c.example.com/', 'GET', loop);
  assert.equal(r2.error, 'TOO_MANY_REDIRECTS');
  assert.equal(n, 4);
});

test('fetch uses redirect manual and caps body size', async () => {
  let mode;
  const big = 'x'.repeat(600 * 1024);
  const f = async (_u, init) => { mode = init.redirect; return new Response(big, { status: 200 }); };
  const r = await safeFetch('https://d.example.com/', 'GET', f);
  assert.equal(mode, 'manual');
  assert.equal(r.truncated, true);
  assert.equal(r.text.length, 512 * 1024);
});

test('resourceMatches handles absolute, relative, template and other-origin listings', () => {
  assert.equal(resourceMatches(ORIGIN + '/v1/thing', ORIGIN, '/v1/thing'), true);
  assert.equal(resourceMatches('/v1/thing/', ORIGIN, '/v1/thing'), true);
  assert.equal(resourceMatches('GET /v1/thing', ORIGIN, '/v1/thing'), true);
  assert.equal(resourceMatches('/v1/{id}', ORIGIN, '/v1/abc'), true);
  assert.equal(resourceMatches('https://other.example.com/v1/thing', ORIGIN, '/v1/thing'), false);
  assert.equal(resourceMatches('/v1/other', ORIGIN, '/v1/thing'), false);
});

test('full passing route: READY, score 100, 0 fixes', async () => {
  const f = makeSellerFetch();
  const r = await runDiscoveryCheck({ url: ORIGIN + '/v1/thing', usedExample: false }, { fetchImpl: f });
  assert.equal(r.verdict, 'READY', JSON.stringify(r.fixes));
  assert.equal(r.score, 100);
  assert.equal(r.fixes.length, 0);
  const p = r.routes[0].checks.probe;
  assert.equal(p.status, 402);
  assert.equal(p.challengeSource, 'PAYMENT-REQUIRED header');
  assert.deepEqual(p.bazaar.locations, ['extensions.bazaar (PAYMENT-REQUIRED header)']);
  assert.ok(f.calls.every((c) => c.url.startsWith(ORIGIN)), 'only the target origin is fetched');
});

test('bazaar in accepts[].extensions and accepts[].extra is found with exact location; body-only challenge works', async () => {
  for (const [loc, expected] of [['accepts.extensions', 'accepts[0].extensions.bazaar'], ['accepts.extra', 'accepts[0].extra.bazaar']]) {
    const r = await runDiscoveryCheck({ url: ORIGIN + '/v1/thing', usedExample: false }, { fetchImpl: makeSellerFetch({ bazaarLocation: loc, bodyOnly: true }) });
    assert.equal(r.verdict, 'READY', loc);
    assert.ok(r.routes[0].checks.probe.bazaar.locations[0].startsWith(expected), r.routes[0].checks.probe.bazaar.locations.join());
    assert.equal(r.routes[0].checks.probe.challengeSource, 'JSON body');
  }
});

test('origin-only input auto-discovers paid routes from manifest (bounded to 5)', async () => {
  const routes = ['/v1/a', '/v1/b', '/v1/c', '/v1/d', '/v1/e', '/v1/f', '/v1/g'];
  const f = makeSellerFetch({ routes });
  const r = await runDiscoveryCheck({ url: ORIGIN + '/', usedExample: false }, { fetchImpl: f });
  assert.equal(r.input.mode, 'origin');
  assert.equal(r.routes.length, 5);
  assert.match(r.routeDiscovery, /auto-discovered/);
  assert.equal(r.verdict, 'READY');
  const r2 = await runDiscoveryCheck({ url: ORIGIN, usedExample: false }, { fetchImpl: makeSellerFetch({ routes: ['/v1/a'] }) });
  assert.equal(r2.routes[0].path, '/v1/a');
});

test('origin-only with no manifests falls back to OpenAPI paid routes', async () => {
  const f = makeSellerFetch({ routes: ['/v1/paid'], wk404: true, wkJson404: true });
  const r = await runDiscoveryCheck({ url: ORIGIN, usedExample: false }, { fetchImpl: f });
  assert.equal(r.routes[0].path, '/v1/paid');
  assert.match(r.routeDiscovery, /openapi/);
});

test('POST-only route: GET 405 then POST 402 detected', async () => {
  const r = await runDiscoveryCheck({ url: ORIGIN + '/v1/thing', usedExample: false }, { fetchImpl: makeSellerFetch({ postOnly: true }) });
  assert.equal(r.routes[0].method, 'POST');
  assert.equal(r.routes[0].checks.probe.status, 402);
});
