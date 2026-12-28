#!/usr/bin/env node
// x402-discovery-check CLI: free ($0), unpaid, local discovery-readiness check.
// Runs the same SSRF-safe engine as the Worker and MCP server, directly from this machine.
// Zero runtime dependencies (Node built-ins + the compiled local engine in ../built only).
//
// Exit codes: 0 = check completed and a report was produced (any verdict)
//             1 = bad arguments, invalid URL, or SSRF-blocked (private/internal) URL
//             2 = target origin unreachable (no HTTP response at all), or unexpected error

import { readFileSync, existsSync } from 'node:fs';

const EXIT_OK = 0;
const EXIT_BAD_INPUT = 1;
const EXIT_UNREACHABLE = 2;

function pkgVersion() {
  try { return JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version || '0.0.0'; } catch { return '0.0.0'; }
}

const HELP = `x402-discovery-check — free, local x402 discovery readiness check (unpaid probes only)

Usage:
  x402-discovery-check <origin-or-route-url> [options]

Arguments:
  <origin-or-route-url>   Public https origin (https://seller.example.com) or a paid
                          route URL (https://seller.example.com/v1/thing). For an origin,
                          up to 5 paid routes are auto-discovered from its manifests.

Options:
  --json                  Print the full report as pretty JSON
  --markdown              Print a GitHub-flavored Markdown report (for PRs / issues)
  --timeout <ms>          Per-request timeout in milliseconds, positive integer (default 8000)
  --method <GET|POST>     Probe method to try first (the other is tried if not 402)
  -h, --help              Show this help
  -v, --version           Show the version

Checks: unpaid HTTP 402 + extensions.bazaar input/output schema, /openapi.json
(x-payment-info and 402 response), /.well-known/x402, /.well-known/x402.json, /llms.txt.
Verdict: READY / NEEDS_FIXES / NOT_READY, score 0-100, ordered fix list.

Private and internal URLs (localhost, 127/8, 10/8, 192.168/16, 169.254/16, ::1, .local,
.internal, ...) and non-http(s) schemes are refused. Redirects are re-checked. No payment
is ever sent to the target.

Exit codes:
  0   Check completed and a report was produced (READY, NEEDS_FIXES or NOT_READY)
  1   Bad arguments, invalid URL, or SSRF-blocked private/internal URL
  2   Target origin unreachable (no HTTP response: DNS, connection or timeout), or unexpected error

Examples:
  x402-discovery-check https://x402-public-data.loudtzu.workers.dev/weather/brief
  x402-discovery-check https://seller.example.com --markdown > discovery-report.md
  x402-discovery-check https://seller.example.com/v1/thing --json --timeout 15000 --method POST
`;

function fail(msg, code = EXIT_BAD_INPUT) {
  process.stderr.write('x402-discovery-check: ' + msg + '\n');
  if (code === EXIT_BAD_INPUT) process.stderr.write("Run 'x402-discovery-check --help' for usage.\n");
  process.exit(code);
}

function parseArgs(argv) {
  const o = { url: null, json: false, markdown: false, timeoutMs: undefined, method: undefined, help: false, version: false };
  const positional = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const eq = a.startsWith('--') ? a.indexOf('=') : -1;
    const name = eq > 0 ? a.slice(0, eq) : a;
    const inline = eq > 0 ? a.slice(eq + 1) : undefined;
    const value = () => {
      if (inline !== undefined) return inline;
      if (i + 1 >= argv.length) fail(name + ' requires a value');
      return argv[++i];
    };
    switch (name) {
      case '-h': case '--help': o.help = true; break;
      case '-v': case '--version': o.version = true; break;
      case '--json': o.json = true; break;
      case '--markdown': case '--md': o.markdown = true; break;
      case '--timeout': {
        const v = value();
        if (!/^\d+$/.test(v) || Number(v) <= 0 || Number(v) > 120000) fail('--timeout must be a positive integer number of milliseconds (1-120000), got ' + JSON.stringify(v));
        o.timeoutMs = Number(v);
        break;
      }
      case '--method': {
        const v = String(value()).toUpperCase();
        if (v !== 'GET' && v !== 'POST') fail('--method must be GET or POST, got ' + JSON.stringify(v));
        o.method = v;
        break;
      }
      default:
        if (a.startsWith('-') && a !== '-') fail('unknown option ' + a);
        positional.push(a);
    }
  }
  if (positional.length > 1) fail('expected one URL, got ' + positional.length + ': ' + positional.join(' '));
  o.url = positional[0] ?? null;
  if (o.json && o.markdown) fail('--json and --markdown cannot be combined');
  return o;
}

// ---------------- formatting ----------------

function pad(s, n) { s = String(s); return s.length >= n ? s : s + ' '.repeat(n - s.length); }

function yn(b) { return b ? 'yes' : 'no'; }

/** Per-check rows for the best route. status: PASS | WARN | FAIL */
function checkRows(report) {
  const best = report.routes.find((r) => r.path === report.bestRoute) || report.routes[0];
  const c = best.checks;
  const p = c.probe;
  const valid402 = p.is402 && p.challengeSource !== null && p.acceptsCount > 0;
  const rows = [];
  rows.push({
    check: 'Unpaid 402 probe',
    status: valid402 ? 'PASS' : 'FAIL',
    detail: p.status === null
      ? 'no response (' + (p.error || 'network error') + ')'
      : valid402
        ? 'HTTP 402 on ' + p.method + ', challenge from ' + p.challengeSource + (p.x402Version !== null ? ', x402Version ' + p.x402Version : '')
        : 'HTTP ' + p.status + ' on ' + p.method + (p.is402 ? ', no readable x402 challenge' : ''),
  });
  const b = p.bazaar;
  rows.push({
    check: '402 extensions.bazaar input/output schema',
    status: b.present && b.hasInputSchema && b.hasOutputSchema ? 'PASS' : b.present ? 'WARN' : 'FAIL',
    detail: b.present
      ? 'found at ' + b.locations.join('; ') + '; input schema ' + yn(b.hasInputSchema) + ', output schema ' + yn(b.hasOutputSchema)
      : 'no extensions.bazaar block in the 402 challenge',
  });
  const oa = c.openapi;
  rows.push({
    check: '/openapi.json x-payment-info & 402',
    status: oa.status === 200 && oa.routeDocumented && oa.hasPaymentInfo && oa.has402Response ? 'PASS' : oa.status === 200 && oa.validJson ? 'WARN' : 'FAIL',
    detail: oa.status !== 200
      ? 'HTTP ' + (oa.status ?? 'no response')
      : !oa.validJson ? 'HTTP 200 but not valid JSON'
        : !oa.routeDocumented ? 'route ' + best.path + ' not documented'
          : 'route documented as ' + oa.matchedPath + '; x-payment-info ' + yn(oa.hasPaymentInfo) + ', 402 response ' + yn(oa.has402Response),
  });
  for (const [label, w] of [['/.well-known/x402', c.wellKnownX402], ['/.well-known/x402.json', c.wellKnownX402Json]]) {
    rows.push({
      check: label + ' lists route',
      status: w.status === 200 && w.validJson && w.listsTargetRoute ? 'PASS' : w.status === 200 && w.validJson ? 'WARN' : 'FAIL',
      detail: w.status !== 200
        ? 'HTTP ' + (w.status ?? 'no response')
        : !w.validJson ? 'HTTP 200 but not valid JSON'
          : w.listsTargetRoute ? 'lists ' + best.path + ' (' + w.listedRouteCount + ' route(s) listed)' : 'valid JSON but does not list ' + best.path,
    });
  }
  const l = c.llmsTxt;
  rows.push({
    check: '/llms.txt exists',
    status: l.exists ? 'PASS' : 'FAIL',
    detail: l.exists
      ? 'HTTP 200, ' + l.bytes + ' bytes' + (l.mentionsTargetRoute ? ', mentions ' + best.path : ', does not mention ' + best.path)
      : l.looksLikeHtml ? 'HTTP ' + l.status + ' but HTML (likely a fallback page)' : 'HTTP ' + (l.status ?? 'no response'),
  });
  return { best, rows };
}

function formatHuman(report) {
  const { best, rows } = checkRows(report);
  const out = [];
  out.push('x402 Discovery Readiness Check (free, unpaid probes only)');
  out.push('');
  out.push('Target:   ' + report.input.url + (report.input.mode === 'origin' ? '  (origin; ' + report.routeDiscovery + ')' : ''));
  out.push('Route:    ' + best.route + '  [' + best.method + ']');
  out.push('Verdict:  ' + report.verdict);
  out.push('Score:    ' + report.score + '/100');
  out.push('Summary:  ' + report.summary);
  out.push('');
  const w1 = Math.max('Check'.length, ...rows.map((r) => r.check.length));
  const w2 = Math.max('Result'.length, ...rows.map((r) => r.status.length));
  out.push(pad('Check', w1) + '  ' + pad('Result', w2) + '  Detail');
  out.push('-'.repeat(w1) + '  ' + '-'.repeat(w2) + '  ' + '-'.repeat(40));
  for (const r of rows) out.push(pad(r.check, w1) + '  ' + pad(r.status, w2) + '  ' + r.detail);
  if (report.routes.length > 1) {
    out.push('');
    out.push('Routes checked (' + report.routes.length + '):');
    for (const r of report.routes) out.push('  ' + pad(r.path, 32) + '  ' + pad(r.verdict, 11) + '  ' + r.score + '/100' + (r.path === report.bestRoute ? '  (best)' : ''));
  }
  out.push('');
  if (report.fixes.length) {
    out.push('Fixes (in priority order):');
    for (const f of report.fixes) {
      out.push('  ' + f.priority + '. [' + f.severity + '] ' + f.code + ' — ' + f.title);
      out.push('     ' + f.detail);
    }
  } else {
    out.push('Fixes: none. All core discovery checks pass.');
  }
  return out.join('\n') + '\n';
}

function mdCell(s) { return String(s).replace(/\|/g, '\\|').replace(/\r?\n/g, ' '); }

function formatMarkdown(report) {
  const { best, rows } = checkRows(report);
  const icon = { PASS: '✅ PASS', WARN: '⚠️ WARN', FAIL: '❌ FAIL' };
  const badge = { READY: '🟢 READY', NEEDS_FIXES: '🟡 NEEDS_FIXES', NOT_READY: '🔴 NOT_READY' };
  const out = [];
  out.push('# x402 Discovery Readiness Report');
  out.push('');
  out.push('**' + (badge[report.verdict] || report.verdict) + ' — ' + report.score + '/100**');
  out.push('');
  out.push('- **Target:** `' + report.input.url + '`' + (report.input.mode === 'origin' ? ' (origin; ' + report.routeDiscovery + ')' : ''));
  out.push('- **Route checked:** `' + best.route + '` (' + best.method + ')');
  out.push('- **Checked at:** ' + report.checkedAt);
  out.push('- **Summary:** ' + report.summary);
  out.push('');
  out.push('## Checks');
  out.push('');
  out.push('| Check | Result | Detail |');
  out.push('|---|---|---|');
  for (const r of rows) out.push('| ' + mdCell(r.check) + ' | ' + icon[r.status] + ' | ' + mdCell(r.detail) + ' |');
  if (report.routes.length > 1) {
    out.push('');
    out.push('## Routes checked');
    out.push('');
    out.push('| Route | Verdict | Score |');
    out.push('|---|---|---|');
    for (const r of report.routes) out.push('| `' + mdCell(r.path) + '`' + (r.path === report.bestRoute ? ' (best)' : '') + ' | ' + r.verdict + ' | ' + r.score + '/100 |');
  }
  out.push('');
  out.push('## Fixes (in priority order)');
  out.push('');
  if (report.fixes.length) {
    for (const f of report.fixes) out.push(f.priority + '. **[' + f.severity + '] ' + f.code + '** — ' + f.title + '  \n   ' + f.detail);
  } else {
    out.push('None. All core discovery checks pass.');
  }
  out.push('');
  out.push('_Generated locally by x402-discovery-check ' + pkgVersion() + '. Unpaid probes only; no payment was sent._');
  return out.join('\n') + '\n';
}

// ---------------- main ----------------

async function main() {
  const o = parseArgs(process.argv.slice(2));
  if (o.help) { process.stdout.write(HELP); return EXIT_OK; }
  if (o.version) { process.stdout.write(pkgVersion() + '\n'); return EXIT_OK; }
  if (!o.url) fail('missing <origin-or-route-url>');

  const engineUrl = new URL('../built/check.js', import.meta.url);
  if (!existsSync(engineUrl)) fail('compiled engine not found at built/check.js; run "npm run build" first', EXIT_UNREACHABLE);
  const { runDiscoveryCheck, validateInput } = await import(engineUrl.href);

  const raw = { url: o.url };
  if (o.method) raw.method = o.method;
  const v = validateInput(raw);
  if (!v.ok) {
    const b = v.body;
    fail((b.error || 'INVALID_INPUT') + ': ' + (b.message || b.hint || 'invalid input'), EXIT_BAD_INPUT);
  }

  let report;
  try {
    report = await runDiscoveryCheck(v.input, o.timeoutMs ? { timeoutMs: o.timeoutMs } : {});
  } catch (e) {
    fail('check failed: ' + (e && e.message ? e.message : String(e)), EXIT_UNREACHABLE);
  }

  if (o.json) process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  else if (o.markdown) process.stdout.write(formatMarkdown(report));
  else process.stdout.write(formatHuman(report));

  if (report.ssrfBlockedRedirect) {
    const s = report.ssrfBlockedRedirect;
    process.stderr.write('x402-discovery-check: SSRF-blocked redirect to ' + s.url + ' (' + s.code + ')\n');
    return EXIT_BAD_INPUT;
  }
  if (!report.originReachable) {
    process.stderr.write('x402-discovery-check: target origin unreachable (no HTTP response)\n');
    return EXIT_UNREACHABLE;
  }
  return EXIT_OK;
}

main().then((code) => { process.exitCode = code; }, (e) => {
  process.stderr.write('x402-discovery-check: unexpected error: ' + (e && e.message ? e.message : String(e)) + '\n');
  process.exitCode = EXIT_UNREACHABLE;
});
