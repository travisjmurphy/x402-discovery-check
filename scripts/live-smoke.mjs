// Read-only live smoke: unpaid discovery checks against real public x402 origins + SSRF blocks + live stdio MCP.
// Zero spend: no payment is sent anywhere.
import { writeFileSync, mkdirSync } from 'node:fs';
import { resolve } from 'node:path';
import { spawn } from 'node:child_process';
import { runDiscoveryCheck, validateInput } from '../built/check.js';

const ROOT = resolve(new URL('..', import.meta.url).pathname);
const checks = [];
const record = (name, ok, detail) => { checks.push({ name, ok, detail }); console.log((ok ? 'PASS' : 'FAIL') + ' | ' + name + (detail ? ' :: ' + detail : '')); if (!ok) process.exitCode = 1; };
const reports = {};

for (const url of ['https://x402-public-data.loudtzu.workers.dev/weather/brief', 'https://x402-public-data.loudtzu.workers.dev/', 'https://x402-launch-check.loudtzu.workers.dev/check']) {
  const v = validateInput({ url });
  if (!v.ok) { record('validate ' + url, false, JSON.stringify(v.body)); continue; }
  const r = await runDiscoveryCheck(v.input);
  reports[url] = r;
  const b = r.routes.find((x) => x.path === r.bestRoute);
  record('live check ' + url, ['READY', 'NEEDS_FIXES', 'NOT_READY'].includes(r.verdict) && r.originReachable,
    'verdict=' + r.verdict + ' score=' + r.score + ' routes=' + r.routes.map((x) => x.path + ':' + x.verdict + '/' + x.score).join(',') + ' fixes=[' + r.fixes.map((f) => f.code).join(', ') + '] bazaar=' + JSON.stringify(b?.checks.probe.bazaar.locations));
}

for (const u of ['http://localhost/', 'http://169.254.169.254/latest/meta-data/', 'http://10.0.0.1/', 'http://[::1]/', 'http://2130706433/', 'file:///etc/passwd']) {
  const v = validateInput({ url: u });
  record('SSRF block ' + u, !v.ok && v.body.charged === false, v.ok ? 'ALLOWED' : v.body.error);
}

const stdio = await new Promise((res, rej) => {
  const child = spawn(process.execPath, ['built/mcp-stdio.js'], { cwd: ROOT, stdio: ['pipe', 'pipe', 'inherit'] });
  let out = '';
  child.stdout.on('data', (d) => { out += d; });
  child.on('close', () => res(out.trim().split('\n').filter(Boolean).map((l) => JSON.parse(l))));
  child.on('error', rej);
  child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }) + '\n');
  child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'check_x402_discovery', arguments: { url: 'https://x402-public-data.loudtzu.workers.dev/weather/brief' } } }) + '\n');
  child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'check_x402_discovery', arguments: { url: 'http://192.168.1.1/' } } }) + '\n');
  child.stdin.end();
  setTimeout(() => child.kill(), 60000);
});
const call = stdio.find((m) => m.id === 2);
const sc = call?.result?.structuredContent;
reports['stdio check_x402_discovery'] = sc ?? call;
record('live stdio MCP tools/list', stdio.find((m) => m.id === 1)?.result?.tools?.[0]?.name === 'check_x402_discovery');
record('live stdio MCP check_x402_discovery', !!sc && ['READY', 'NEEDS_FIXES', 'NOT_READY'].includes(sc.verdict), sc ? 'verdict=' + sc.verdict + ' score=' + sc.score : 'no result');
record('live stdio MCP SSRF block 192.168.1.1', stdio.find((m) => m.id === 3)?.result?.isError === true);

const passed = checks.filter((c) => c.ok).length;
mkdirSync(resolve(ROOT, 'smoke-results'), { recursive: true });
writeFileSync(resolve(ROOT, 'smoke-results/live-smoke.json'), JSON.stringify({ ranAt: new Date().toString(), summary: { passed, total: checks.length }, checks, reports }, null, 2) + '\n');
console.log('\nLIVE SMOKE SUMMARY: ' + passed + '/' + checks.length);
