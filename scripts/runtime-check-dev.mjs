// Local workerd runtime check + bundle check + x402-preflight score verification for x402-discovery-check.
import { spawn, execFileSync } from 'node:child_process';
import { readFileSync, rmSync, writeFileSync, existsSync, mkdirSync } from 'node:fs';
import { resolve } from 'node:path';
import { auditEndpoint } from '/workspace/onchain/x402-preflight/src/auditor.js';

const ROOT = resolve(new URL('..', import.meta.url).pathname);
const DRY_DIR = resolve(ROOT, '.wrangler-dry-run');
const TEST_PAY_TO = '0x1111111111111111111111111111111111111111';
const PATH = '/v1/discovery-check';

const results = { bundle: {}, failClosed503: {}, workerdChecks: [], preflightScores: {} };
const pass = (name, ok, detail = '') => {
  results.workerdChecks.push({ name, ok, detail });
  console.log((ok ? 'PASS' : 'FAIL') + ' | ' + name + (detail ? ' :: ' + detail : ''));
  if (!ok) process.exitCode = 1;
};

if (existsSync(DRY_DIR)) rmSync(DRY_DIR, { recursive: true, force: true });
execFileSync('npx', ['wrangler', 'deploy', '--dry-run', '--outdir', '.wrangler-dry-run'], { cwd: ROOT, stdio: 'pipe' });
const bundleJs = readFileSync(resolve(DRY_DIR, 'worker.js'), 'utf8');
const hasFs = /createRequire|readFileSync\s*\(|from\s*["']node:fs["']|require\(["']fs["']\)/.test(bundleJs);
const hasThirdParty = /dexscreener\.com|honeypot\.is|gopluslabs\.io|coingecko|cloudflare-dns/i.test(bundleJs);
const hardcodedPay = new RegExp('0x' + '26ab' + 'dbd6', 'i').test(bundleJs); // staging wallet prefix, assembled so the literal is not stored here
results.bundle = { bytes: bundleJs.length, hasFs, hasThirdParty, hardcodedPayTo: hardcodedPay };
rmSync(DRY_DIR, { recursive: true, force: true });
pass('bundle: 0 Node fs/createRequire', !hasFs);
pass('bundle: 0 third-party APIs', !hasThirdParty);
pass('bundle: no hardcoded payout address', !hardcodedPay);

async function startWrangler(port, vars = []) {
  const args = ['dev', '--local', '--port', String(port), '--ip', '127.0.0.1', '--show-interactive-dev-session=false'];
  for (const v of vars) args.push('--var', v);
  const child = spawn(resolve(ROOT, 'node_modules/.bin/wrangler'), args, { cwd: ROOT, detached: true, stdio: ['ignore', 'pipe', 'pipe'] });
  const url = 'http://127.0.0.1:' + port;
  const deadline = Date.now() + 40_000;
  while (Date.now() < deadline) {
    try {
      const r = await fetch(url + '/health');
      if (r.status === 200 || r.status === 503) return { child, url };
    } catch {}
    await new Promise((r) => setTimeout(r, 350));
  }
  try { process.kill(-child.pid, 'SIGTERM'); } catch {}
  throw new Error('wrangler dev did not start on port ' + port);
}
const stop = (d) => { try { process.kill(-d.child.pid, 'SIGTERM'); } catch {} };

const devNoPay = await startWrangler(18891, []);
try {
  const r = await fetch(devNoPay.url + PATH);
  const j = await r.json();
  results.failClosed503 = { status: r.status, body: j };
  pass('workerd: unset X402_PAY_TO fails closed with HTTP 503 + CORS', r.status === 503 && j.error === 'MISCONFIGURED' && r.headers.get('access-control-allow-origin') === '*', 'HTTP ' + r.status);
} finally { stop(devNoPay); }

const devBad = await startWrangler(18893, ['X402_PAY_TO:nope']);
try {
  const r = await fetch(devBad.url + '/health');
  pass('workerd: invalid X402_PAY_TO fails closed with HTTP 503', r.status === 503, 'HTTP ' + r.status);
} finally { stop(devBad); }

const dev = await startWrangler(18892, ['X402_PAY_TO:' + TEST_PAY_TO]);
try {
  const base = dev.url;
  for (const p of ['/', '/health', '/.well-known/x402.json', '/.well-known/x402', '/.well-known/mcp.json', '/.well-known/mcp/server-card.json', '/openapi.json', '/llms.txt', '/example']) {
    const r = await fetch(base + p);
    pass('workerd GET ' + p, r.status === 200 && r.headers.get('access-control-allow-origin') === '*', 'HTTP ' + r.status);
  }
  const opt = await fetch(base + PATH, { method: 'OPTIONS' });
  const expose = opt.headers.get('access-control-expose-headers') || '';
  pass('workerd OPTIONS CORS expose headers incl. X-Guard-Receipt-*', opt.status === 204 && ['PAYMENT-REQUIRED', 'PAYMENT-RESPONSE', 'X-Guard-Receipt-Signature', 'X-Guard-Receipt-Key-Id', 'X-Guard-Receipt-Timestamp'].every((h) => expose.includes(h)), expose);

  const mcpList = await (await fetch(base + '/mcp', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }) })).json();
  pass('workerd POST /mcp tools/list returns check_x402_discovery', mcpList?.result?.tools?.length === 1 && mcpList.result.tools[0].name === 'check_x402_discovery');

  for (const [label, url, init] of [
    ['bare GET', base + PATH, {}],
    ['GET ?url=example', base + PATH + '?url=' + encodeURIComponent('https://x402-public-data.loudtzu.workers.dev/weather/brief'), {}],
    ['POST JSON', base + PATH, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ url: 'https://x402-launch-check.loudtzu.workers.dev/' }) }],
  ]) {
    const r = await fetch(url, init);
    const h = r.headers.get('payment-required');
    const pr = h ? JSON.parse(Buffer.from(h, 'base64').toString('utf8')) : null;
    pass('workerd ' + label + ' ' + PATH + ' -> 402 v2 (5000)', r.status === 402 && pr?.x402Version === 2 && pr?.accepts?.[0]?.amount === '5000', 'HTTP ' + r.status);
  }

  for (const u of ['http://127.0.0.1/', 'http://169.254.169.254/', 'http://[::ffff:127.0.0.1]/', 'http://2130706433/', 'https://user:pass@example.com/', 'file:///etc/passwd', 'https://svc.internal/']) {
    const r = await fetch(base + PATH + '?url=' + encodeURIComponent(u));
    const j = await r.json().catch(() => ({}));
    pass('workerd SSRF block (free 400): ' + u, r.status === 400 && j.charged === false, 'HTTP ' + r.status + ' ' + (j.error || ''));
  }

  for (const method of ['GET']) {
    const audit = await auditEndpoint(base + PATH, { method, timeoutMs: 8000 });
    const discScore = audit?.discovery?.score ?? 0;
    results.preflightScores[method + ' ' + PATH] = { verdict: audit?.verdict, discoveryScore: discScore, checks: audit?.discovery?.checks };
    pass('x402-preflight ' + method + ' ' + PATH + ' discovery score === 100/100', discScore === 100 && audit?.verdict === 'pass', 'verdict=' + audit?.verdict + ' score=' + discScore + '/100');
  }
} finally { stop(dev); }

const passed = results.workerdChecks.filter((c) => c.ok).length;
results.summary = { passed, total: results.workerdChecks.length, allPassed: passed === results.workerdChecks.length };
mkdirSync(resolve(ROOT, 'smoke-results'), { recursive: true });
writeFileSync(resolve(ROOT, 'smoke-results/runtime-check.json'), JSON.stringify(results, null, 2) + '\n');
console.log('\nRUNTIME CHECK SUMMARY: ' + passed + '/' + results.workerdChecks.length);
process.exit(process.exitCode || 0);
