// CLI tests for bin/x402-discovery-check.js.
// The CLI enforces the SSRF guard, so a local mock HTTP server on 127.0.0.1 cannot be addressed
// directly. Tests therefore pass a PUBLIC hostname (https://seller.example.com) and preload
// test/cli-local-proxy.mjs, which forwards only that hostname to the local mock server.
// The CLI itself is unmodified and still refuses private/internal URLs.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { challenge, openapiDoc, ORIGIN } from './helpers.mjs';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const CLI = ROOT + 'bin/x402-discovery-check.js';
const PROXY = new URL('./cli-local-proxy.mjs', import.meta.url).href;
const PKG = JSON.parse(readFileSync(ROOT + 'package.json', 'utf8'));

let server;
let port;
const state = { mode: 'good', delayMs: 0, hits: [] };

function sellerHandler(req, res) {
  const p = new URL(req.url, 'http://x').pathname;
  state.hits.push({ path: p, method: req.method });
  const json = (body, status = 200, headers = {}) => { res.writeHead(status, { 'content-type': 'application/json', ...headers }); res.end(JSON.stringify(body)); };
  const send = () => {
    if (state.mode === 'redirect-private') { res.writeHead(302, { location: 'http://127.0.0.1:9/secret' }); res.end(); return; }
    const broken = state.mode === 'broken';
    if (p === '/openapi.json') return broken ? json({ error: 'nf' }, 404) : json(openapiDoc({ paths: ['/v1/thing'] }));
    if (p === '/.well-known/x402') return json({ version: 1, resources: [ORIGIN + '/v1/thing'] });
    if (p === '/.well-known/x402.json') return json({ error: 'not found' }, 404);
    if (p === '/llms.txt') { res.writeHead(200, { 'content-type': 'text/plain' }); res.end('# Seller\n\n- ' + ORIGIN + '/v1/thing\n'); return; }
    if (p === '/.well-known/mcp.json' || p === '/.well-known/mcp/server-card.json') return json({ name: 'seller' });
    if (p === '/v1/thing') {
      if (broken) return json({ ok: true }, 200);
      const c = challenge({ path: p });
      return json({ error: 'Payment required' }, 402, { 'payment-required': Buffer.from(JSON.stringify(c)).toString('base64'), 'access-control-expose-headers': 'PAYMENT-REQUIRED, PAYMENT-RESPONSE' });
    }
    return json({ error: 'not found' }, 404);
  };
  if (state.delayMs) setTimeout(send, state.delayMs); else send();
}

before(async () => {
  server = http.createServer(sellerHandler);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  port = server.address().port;
});
after(() => new Promise((r) => server.close(r)));

function run(args, { proxy = true, env = {} } = {}) {
  return new Promise((resolve) => {
    const nodeArgs = proxy ? ['--import', PROXY, CLI, ...args] : [CLI, ...args];
    const child = spawn(process.execPath, nodeArgs, {
      cwd: ROOT,
      env: { ...process.env, MOCK_PORT: String(port), MOCK_HOSTS: 'seller.example.com,slow.example.com,down.example.com', ...env },
    });
    let stdout = '', stderr = '';
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });
}

const ROUTE = ORIGIN + '/v1/thing';

test('CLI --help: usage, options and exit codes, exit 0', async () => {
  const r = await run(['--help'], { proxy: false });
  assert.equal(r.code, 0);
  for (const s of ['Usage:', '--json', '--markdown', '--timeout <ms>', '--method <GET|POST>', '--version', 'Exit codes:', 'SSRF']) assert.ok(r.stdout.includes(s), 'help mentions ' + s);
  const h = await run(['-h'], { proxy: false });
  assert.equal(h.code, 0);
});

test('CLI --version prints package version, exit 0', async () => {
  const r = await run(['--version'], { proxy: false });
  assert.equal(r.code, 0);
  assert.equal(r.stdout.trim(), PKG.version);
});

test('CLI human output: verdict, score, check table, ordered fixes, exit 0', async () => {
  state.mode = 'good'; state.delayMs = 0;
  const r = await run([ROUTE]);
  assert.equal(r.code, 0, r.stderr);
  assert.match(r.stdout, /Target:\s+https:\/\/seller\.example\.com\/v1\/thing/);
  assert.match(r.stdout, /Verdict:\s+NEEDS_FIXES/);
  assert.match(r.stdout, /Score:\s+95\/100/);
  for (const s of ['Unpaid 402 probe', '402 extensions.bazaar input/output schema', '/openapi.json x-payment-info & 402', '/.well-known/x402 lists route', '/.well-known/x402.json lists route', '/llms.txt exists']) assert.ok(r.stdout.includes(s), 'table has ' + s);
  assert.match(r.stdout, /\/\.well-known\/x402\.json lists route\s+FAIL\s+HTTP 404/);
  assert.match(r.stdout, /Fixes \(in priority order\):/);
  assert.match(r.stdout, /1\. \[medium\] WELL_KNOWN_X402_JSON_MISSING/);
});

test('CLI --json: exact engine report, exit 0', async () => {
  state.mode = 'good'; state.delayMs = 0;
  const r = await run([ROUTE, '--json']);
  assert.equal(r.code, 0, r.stderr);
  const j = JSON.parse(r.stdout);
  assert.equal(j.service, 'x402-discovery-check');
  assert.equal(j.verdict, 'NEEDS_FIXES');
  assert.equal(j.score, 95);
  assert.equal(j.fixes[0].code, 'WELL_KNOWN_X402_JSON_MISSING');
  assert.ok(Array.isArray(j.routes) && j.routes.length === 1);
  assert.equal(j.limits.timeoutMs, 8000);
});

test('CLI --markdown: header with verdict/score, check table, ordered fixes, exit 0', async () => {
  state.mode = 'good'; state.delayMs = 0;
  const r = await run(['--markdown', ROUTE]);
  assert.equal(r.code, 0, r.stderr);
  assert.match(r.stdout, /^# x402 Discovery Readiness Report/);
  assert.match(r.stdout, /NEEDS_FIXES — 95\/100/);
  assert.match(r.stdout, /\| Check \| Result \| Detail \|\n\|---\|---\|---\|/);
  assert.match(r.stdout, /\| \/\.well-known\/x402\.json lists route \| ❌ FAIL \| HTTP 404 \|/);
  assert.match(r.stdout, /## Fixes \(in priority order\)/);
  assert.match(r.stdout, /1\. \*\*\[medium\] WELL_KNOWN_X402_JSON_MISSING\*\*/);
});

test('CLI origin input auto-discovers routes', async () => {
  state.mode = 'good'; state.delayMs = 0;
  const r = await run([ORIGIN + '/', '--json']);
  assert.equal(r.code, 0, r.stderr);
  const j = JSON.parse(r.stdout);
  assert.equal(j.input.mode, 'origin');
  assert.equal(j.bestRoute, '/v1/thing');
});

test('CLI NOT_READY route still exits 0 (completed check)', async () => {
  state.mode = 'broken'; state.delayMs = 0;
  const r = await run([ROUTE, '--json']);
  state.mode = 'good';
  assert.equal(r.code, 0, r.stderr);
  assert.equal(JSON.parse(r.stdout).verdict, 'NOT_READY');
});

test('CLI --method POST is passed through to the probe', async () => {
  state.mode = 'good'; state.delayMs = 0; state.hits = [];
  const r = await run([ROUTE, '--method', 'post', '--json']);
  assert.equal(r.code, 0, r.stderr);
  assert.equal(JSON.parse(r.stdout).input.method, 'POST');
  assert.ok(state.hits.some((h) => h.path === '/v1/thing' && h.method === 'POST'));
});

test('CLI --timeout wires through to engine limits and aborts slow responses', async () => {
  state.mode = 'good'; state.delayMs = 0;
  const ok = await run([ROUTE, '--timeout', '3000', '--json']);
  assert.equal(ok.code, 0, ok.stderr);
  assert.equal(JSON.parse(ok.stdout).limits.timeoutMs, 3000);
  const eq = await run([ROUTE, '--timeout=2500', '--json']);
  assert.equal(JSON.parse(eq.stdout).limits.timeoutMs, 2500);

  state.delayMs = 1500;
  const slow = await run([ROUTE, '--timeout', '200', '--json']);
  state.delayMs = 0;
  assert.equal(slow.code, 2, slow.stdout + slow.stderr);
  assert.equal(JSON.parse(slow.stdout).originReachable, false);
  assert.match(slow.stderr, /unreachable/);
});

test('CLI unreachable origin: exit 2', async () => {
  const r = await run(['https://down.example.com/v1/thing', '--json']);
  assert.equal(r.code, 2, r.stdout + r.stderr);
  assert.equal(JSON.parse(r.stdout).originReachable, false);
});

test('CLI SSRF: private/internal URLs refused with exit 1 and no fetch', async () => {
  for (const u of ['http://127.0.0.1:' + port + '/v1/thing', 'http://localhost/', 'http://169.254.169.254/latest/meta-data/', 'http://10.0.0.1/', 'http://192.168.1.1/', 'http://[::1]/', 'http://2130706433/', 'https://svc.internal/', 'file:///etc/passwd', 'https://user:pass@example.com/']) {
    const r = await run([u], { proxy: false });
    assert.equal(r.code, 1, u + ' -> ' + r.code);
    assert.equal(r.stdout, '');
    assert.match(r.stderr, /x402-discovery-check:/);
  }
});

test('CLI SSRF: redirect from public origin to private host -> exit 1', async () => {
  state.mode = 'redirect-private'; state.delayMs = 0;
  const r = await run([ROUTE, '--json']);
  state.mode = 'good';
  assert.equal(r.code, 1, r.stdout + r.stderr);
  assert.match(r.stderr, /SSRF-blocked redirect/);
});

test('CLI bad args: exit 1', async () => {
  const cases = [
    [],
    ['not a url'],
    [ROUTE, '--bogus'],
    [ROUTE, '--timeout'],
    [ROUTE, '--timeout', 'abc'],
    [ROUTE, '--timeout', '-5'],
    [ROUTE, '--timeout', '1.5'],
    [ROUTE, '--method', 'DELETE'],
    [ROUTE, '--json', '--markdown'],
    [ROUTE, ORIGIN],
  ];
  for (const args of cases) {
    const r = await run(args, { proxy: false });
    assert.equal(r.code, 1, JSON.stringify(args) + ' -> ' + r.code + ' ' + r.stderr);
    assert.match(r.stderr, /x402-discovery-check:/);
  }
});

test('package.json: CLI bin wired, MCP stdio bin kept, files list, 0 runtime deps', () => {
  assert.equal(PKG.bin['x402-discovery-check'], './bin/x402-discovery-check.js');
  assert.equal(PKG.bin['x402-discovery-check-mcp'], './built/mcp-stdio.js');
  for (const f of ['bin', 'built', 'README.md', 'LICENSE']) assert.ok(PKG.files.includes(f), 'files includes ' + f);
  assert.equal(Object.keys(PKG.dependencies ?? {}).length, 0);
  const src = readFileSync(CLI, 'utf8');
  assert.match(src, /^#!\/usr\/bin\/env node/);
  const imports = [...src.matchAll(/^import[^;]*?from\s+'([^']+)'/gm), ...src.matchAll(/\bimport\(\s*'([^']+)'/g)].map((m) => m[1]);
  for (const i of imports) assert.ok(/node:/.test(i) || /built\/check\.js/.test(i), 'CLI import is builtin or local engine: ' + i);
});
