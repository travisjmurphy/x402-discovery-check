// Strict SSRF guard for user-supplied target URLs.
// Blocks private, loopback, link-local, CGNAT, metadata, internal-name and credentialed URLs,
// including decimal/hex/octal IPv4 encodings and IPv4-mapped/NAT64 IPv6 forms.
// Every redirect Location is re-validated with the same guard (see check.ts).

export interface SsrfOk { ok: true; url: URL }
export interface SsrfBad { ok: false; code: string; message: string }
export type SsrfResult = SsrfOk | SsrfBad;

const BLOCKED_SUFFIXES = ['.local', '.internal', '.localhost', '.arpa', '.lan', '.home', '.corp', '.intranet'];
const BLOCKED_NAMES = new Set(['localhost', 'metadata', 'metadata.google.internal', 'instance-data']);

function bad(code: string, message: string): SsrfBad { return { ok: false, code, message }; }

/** Parse one IPv4 part: decimal, 0x hex, or leading-0 octal. Returns null if not numeric. */
function parseIpv4Part(p: string): number | null {
  if (p === '') return null;
  let n: number;
  if (/^0x[0-9a-f]+$/i.test(p)) n = parseInt(p.slice(2), 16);
  else if (/^0[0-7]+$/.test(p)) n = parseInt(p, 8);
  else if (/^\d+$/.test(p)) n = parseInt(p, 10);
  else return null;
  return Number.isFinite(n) ? n : null;
}

/** inet_aton-style parse: 1-4 parts, last part fills remaining bytes. Returns octets or null if not an IPv4 literal. */
export function parseIpv4Loose(host: string): number[] | null {
  const parts = host.split('.');
  if (parts.length < 1 || parts.length > 4) return null;
  const nums: number[] = [];
  for (const p of parts) {
    const n = parseIpv4Part(p);
    if (n === null) return null;
    nums.push(n);
  }
  const last = nums[nums.length - 1];
  for (let i = 0; i < nums.length - 1; i++) if (nums[i] > 255) return null;
  const remainingBytes = 4 - (nums.length - 1);
  if (last >= Math.pow(256, remainingBytes)) return null;
  const out = nums.slice(0, -1);
  for (let b = remainingBytes - 1; b >= 0; b--) out.push(Math.floor(last / Math.pow(256, b)) % 256);
  return out;
}

function looksNumericHost(host: string): boolean {
  return /^[0-9a-fx.]+$/i.test(host) && /\d/.test(host);
}

export function isBlockedIpv4(o: number[]): string | null {
  const [a, b] = o;
  if (a === 0) return '0.0.0.0/8';
  if (a === 10) return '10.0.0.0/8';
  if (a === 127) return '127.0.0.0/8';
  if (a === 169 && b === 254) return '169.254.0.0/16';
  if (a === 172 && b >= 16 && b <= 31) return '172.16.0.0/12';
  if (a === 192 && b === 168) return '192.168.0.0/16';
  if (a === 100 && b >= 64 && b <= 127) return '100.64.0.0/10';
  if (a === 192 && b === 0 && o[2] === 0) return '192.0.0.0/24';
  if (a === 198 && (b === 18 || b === 19)) return '198.18.0.0/15';
  if (a >= 224) return 'multicast/reserved';
  return null;
}

/** Expand an IPv6 literal (no brackets) to 8 hextets, or null. */
export function expandIpv6(input: string): number[] | null {
  let s = input.toLowerCase();
  const zone = s.indexOf('%');
  if (zone >= 0) s = s.slice(0, zone);
  // Embedded dotted IPv4 tail
  const m = s.match(/^(.*:)(\d+\.\d+\.\d+\.\d+)$/);
  if (m) {
    const v4 = parseIpv4Loose(m[2]);
    if (!v4 || m[2].split('.').length !== 4) return null;
    s = m[1] + ((v4[0] << 8) | v4[1]).toString(16) + ':' + ((v4[2] << 8) | v4[3]).toString(16);
  }
  if (!/^[0-9a-f:]+$/.test(s)) return null;
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const parse = (part: string) => (part === '' ? [] : part.split(':').map((h) => (/^[0-9a-f]{1,4}$/.test(h) ? parseInt(h, 16) : NaN)));
  const left = parse(halves[0]);
  const right = halves.length === 2 ? parse(halves[1]) : [];
  if ([...left, ...right].some((n) => Number.isNaN(n))) return null;
  if (halves.length === 1) return left.length === 8 ? left : null;
  const fill = 8 - left.length - right.length;
  if (fill < 1) return null;
  return [...left, ...Array(fill).fill(0), ...right];
}

export function isBlockedIpv6(h: number[]): string | null {
  const allZero = h.every((x) => x === 0);
  if (allZero) return '::';
  if (h.slice(0, 7).every((x) => x === 0) && h[7] === 1) return '::1';
  if ((h[0] & 0xfe00) === 0xfc00) return 'fc00::/7';
  if ((h[0] & 0xffc0) === 0xfe80) return 'fe80::/10';
  if ((h[0] & 0xffc0) === 0xfec0) return 'fec0::/10';
  if ((h[0] & 0xff00) === 0xff00) return 'ff00::/8';
  const embedded = (hi: number, lo: number) => [(hi >> 8) & 255, hi & 255, (lo >> 8) & 255, lo & 255];
  // IPv4-mapped ::ffff:a.b.c.d and IPv4-compatible ::a.b.c.d
  if (h.slice(0, 5).every((x) => x === 0) && (h[5] === 0xffff || h[5] === 0)) {
    const r = isBlockedIpv4(embedded(h[6], h[7]));
    if (r) return 'ipv4-embedded ' + r;
  }
  // NAT64 64:ff9b::/96 and 64:ff9b:1::/48
  if (h[0] === 0x64 && h[1] === 0xff9b) {
    const r = isBlockedIpv4(embedded(h[6], h[7]));
    if (r || h[2] === 1) return 'nat64 ' + (r || '64:ff9b:1::/48');
  }
  // 6to4 2002::/16 embeds IPv4 in hextets 1-2
  if (h[0] === 0x2002) {
    const r = isBlockedIpv4(embedded(h[1], h[2]));
    if (r) return '6to4 ' + r;
  }
  return null;
}

export function checkUrlSsrf(raw: unknown): SsrfResult {
  if (typeof raw !== 'string' || !raw.trim()) return bad('URL_REQUIRED', 'url must be a non-empty string.');
  const s = raw.trim();
  if (s.length > 2048) return bad('URL_TOO_LONG', 'url must be at most 2048 characters.');
  if (/[\u0000-\u0020\u007f]/.test(s)) return bad('URL_INVALID', 'url must not contain whitespace or control characters.');
  let url: URL;
  try { url = new URL(s); } catch { return bad('URL_INVALID', 'url is not a valid absolute URL.'); }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return bad('SCHEME_NOT_ALLOWED', 'Only http: and https: URLs to public hosts are allowed.');
  if (url.username || url.password) return bad('CREDENTIALS_IN_URL', 'URLs with embedded credentials (user:pass@) are not allowed.');
  let host = url.hostname.toLowerCase();
  if (!host) return bad('HOST_REQUIRED', 'url must include a host.');
  if (host.startsWith('[') && host.endsWith(']')) {
    const v6 = expandIpv6(host.slice(1, -1));
    if (!v6) return bad('HOST_INVALID', 'Invalid IPv6 literal.');
    const r = isBlockedIpv6(v6);
    if (r) return bad('PRIVATE_OR_INTERNAL_HOST', 'Blocked private/internal IPv6 address (' + r + ').');
    return { ok: true, url };
  }
  host = host.replace(/\.+$/, ''); // trailing dot(s)
  if (!host) return bad('HOST_INVALID', 'Empty host.');
  if (host.includes('%')) return bad('HOST_INVALID', 'Encoded host characters are not allowed.');
  if (BLOCKED_NAMES.has(host)) return bad('PRIVATE_OR_INTERNAL_HOST', 'Blocked internal hostname.');
  for (const suf of BLOCKED_SUFFIXES) if (host.endsWith(suf)) return bad('PRIVATE_OR_INTERNAL_HOST', 'Blocked internal hostname suffix ' + suf + '.');
  const v4 = parseIpv4Loose(host);
  if (v4) {
    const r = isBlockedIpv4(v4);
    if (r) return bad('PRIVATE_OR_INTERNAL_HOST', 'Blocked private/internal IPv4 address (' + r + ').');
    return { ok: true, url };
  }
  if (looksNumericHost(host)) return bad('HOST_INVALID', 'Ambiguous numeric host.');
  if (!host.includes('.')) return bad('PRIVATE_OR_INTERNAL_HOST', 'Single-label hostnames are not allowed.');
  if (!/^[a-z0-9._-]+$/.test(host) && !host.startsWith('xn--')) {
    // IDN hosts are punycoded by the URL parser; anything else unusual is rejected.
    if (!/^[a-z0-9._-]+$/.test(host)) return bad('HOST_INVALID', 'Host contains unsupported characters.');
  }
  const tld = host.split('.').pop() || '';
  if (/^\d+$/.test(tld)) return bad('HOST_INVALID', 'Numeric top-level label is not a public hostname.');
  return { ok: true, url };
}
