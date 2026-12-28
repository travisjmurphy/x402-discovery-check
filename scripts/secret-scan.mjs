// Secret & policy scanner for x402-discovery-check.
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';

const ROOT = resolve(new URL('..', import.meta.url).pathname);
const SKIP_DIRS = new Set(['node_modules', '.git', '.wrangler', '.wrangler-dry-run', 'built']);

const PATTERNS = [
  { name: 'retired_wallet_suffix', re: new RegExp('a8' + 'ad', 'i') },
  { name: 'unconfirmed_0x2F01', re: /0x2f01/i },
  { name: 'private_key_pem', re: /BEGIN (EC |RSA |OPENSSH )?PRIVATE KEY/ },
  { name: 'aws_key', re: /AKIA[0-9A-Z]{16}/ },
  { name: 'github_pat', re: /gh[pousr]_[A-Za-z0-9_]{30,}/ },
  { name: 'openai_key', re: /sk-[A-Za-z0-9]{20,}/ },
  { name: 'third_party_api', re: /dexscreener\.com|honeypot\.is|gopluslabs\.io/i },
];

const CODE_ONLY_PATTERNS = [
  { name: 'hardcoded_staging_wallet_in_code', re: /0x26abdbd6cfc29e49dae97643ea979677744a6866/i },
];

const findings = [];
let filesScanned = 0;

function walk(dir) {
  for (const name of readdirSync(dir)) {
    if (SKIP_DIRS.has(name)) continue;
    const full = join(dir, name);
    const st = statSync(full);
    if (st.isDirectory()) { walk(full); continue; }
    const rel = relative(ROOT, full);
    if (rel === 'scripts/secret-scan.mjs') continue;
    filesScanned++;
    const txt = readFileSync(full, 'utf8');
    for (const p of PATTERNS) {
      if (p.re.test(txt)) findings.push({ file: rel, rule: p.name });
    }
    if (!/\.(md|txt)$/.test(rel)) { // staging wallet allowed only in example/staging docs
      for (const p of CODE_ONLY_PATTERNS) {
        if (p.re.test(txt)) findings.push({ file: rel, rule: p.name });
      }
    }
  }
}

walk(ROOT);
console.log(`Scanned ${filesScanned} files. Findings: ${findings.length}`);
if (findings.length) {
  for (const f of findings) console.error('FINDING:', f.rule, 'in', f.file);
  process.exit(1);
}
