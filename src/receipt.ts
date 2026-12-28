// Optional Ed25519 signed receipt headers.
// Signed message (UTF-8): sha256hex(responseBody) + "\n" + timestamp + "\n" + route + "\n" + verdict
// Headers: X-Guard-Receipt-Signature (base64), X-Guard-Receipt-Key-Id, X-Guard-Receipt-Timestamp (ISO 8601).
// Private key comes only from env RECEIPT_SIGNING_PRIVATE_KEY. Never hardcoded.

export const RECEIPT_HEADERS = { signature: 'X-Guard-Receipt-Signature', keyId: 'X-Guard-Receipt-Key-Id', timestamp: 'X-Guard-Receipt-Timestamp' };

const b64 = (bytes: Uint8Array) => { let s = ''; for (const b of bytes) s += String.fromCharCode(b); return btoa(s); };
const unb64 = (s: string) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
const hex = (bytes: Uint8Array) => [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
const PKCS8_PREFIX = '302e020100300506032b657004220420';

export async function sha256HexOf(text: string): Promise<string> {
  return hex(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text))));
}

export function receiptMessage(bodySha256: string, timestamp: string, route: string, verdict: string): string {
  return bodySha256 + '\n' + timestamp + '\n' + route + '\n' + verdict;
}

async function importPrivateKey(raw: string): Promise<CryptoKey> {
  const s = raw.trim();
  let bytes: Uint8Array;
  if (/^(0x)?[0-9a-fA-F]+$/.test(s) && s.replace(/^0x/, '').length % 2 === 0) {
    const h = s.replace(/^0x/, '');
    bytes = Uint8Array.from(h.match(/../g) || [], (b) => parseInt(b, 16));
  } else {
    bytes = unb64(s);
  }
  let pkcs8: Uint8Array;
  if (bytes.length === 32) {
    const prefix = Uint8Array.from(PKCS8_PREFIX.match(/../g) || [], (b) => parseInt(b, 16));
    pkcs8 = new Uint8Array(prefix.length + 32); pkcs8.set(prefix); pkcs8.set(bytes, prefix.length);
  } else if (bytes.length === 48) pkcs8 = bytes;
  else throw new Error('RECEIPT_SIGNING_PRIVATE_KEY must be a 32-byte Ed25519 seed or 48-byte PKCS8 key (hex or base64)');
  return crypto.subtle.importKey('pkcs8', pkcs8 as unknown as ArrayBuffer, { name: 'Ed25519' }, false, ['sign']);
}

export interface ReceiptSigner {
  enabled: boolean;
  keyId: string | null;
  publicKeyB64: string | null;
  error: string | null;
  sign(body: string, route: string, verdict: string, timestamp: string): Promise<Record<string, string>>;
}

const disabled = (error: string | null = null): ReceiptSigner => ({
  enabled: false, keyId: null, publicKeyB64: null, error,
  async sign() { return {}; },
});

export async function loadReceiptSigner(env: { RECEIPT_SIGNING_PRIVATE_KEY?: string; RECEIPT_SIGNING_KEY_ID?: string }): Promise<ReceiptSigner> {
  const raw = (env.RECEIPT_SIGNING_PRIVATE_KEY || '').trim();
  if (!raw) return disabled();
  try {
    const priv = await importPrivateKey(raw);
    // Derive the public key via JWK of... private key is non-extractable; derive by signing a probe is not possible.
    // Instead import the seed into a JWK if we have the seed; otherwise compute from PKCS8 seed bytes.
    const pub = await derivePublic(raw);
    const keyId = (env.RECEIPT_SIGNING_KEY_ID || '').trim() || ('ed25519-' + (await sha256HexOf(pub)).slice(0, 16));
    return {
      enabled: true, keyId, publicKeyB64: pub, error: null,
      async sign(body, route, verdict, timestamp) {
        const msg = receiptMessage(await sha256HexOf(body), timestamp, route, verdict);
        const sig = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, priv, new TextEncoder().encode(msg)));
        return { [RECEIPT_HEADERS.signature]: b64(sig), [RECEIPT_HEADERS.keyId]: keyId, [RECEIPT_HEADERS.timestamp]: timestamp };
      },
    };
  } catch (e: any) {
    // Bad key: do not break the paid route; receipts stay disabled and the error is reported (without key material).
    return disabled('RECEIPT_SIGNING_PRIVATE_KEY invalid: ' + String(e?.message || 'import failed').slice(0, 120));
  }
}

async function derivePublic(raw: string): Promise<string> {
  const s = raw.trim();
  let bytes: Uint8Array;
  if (/^(0x)?[0-9a-fA-F]+$/.test(s) && s.replace(/^0x/, '').length % 2 === 0) bytes = Uint8Array.from(s.replace(/^0x/, '').match(/../g) || [], (b) => parseInt(b, 16));
  else bytes = unb64(s);
  const seed = bytes.length === 48 ? bytes.slice(16) : bytes;
  // Import seed as JWK with a placeholder public part is not allowed; use Node-free approach:
  // WebCrypto cannot export a public key from a private CryptoKey that is non-extractable, but extractable works.
  const prefix = Uint8Array.from(PKCS8_PREFIX.match(/../g) || [], (b) => parseInt(b, 16));
  const pkcs8 = new Uint8Array(prefix.length + 32); pkcs8.set(prefix); pkcs8.set(seed, prefix.length);
  const extractable = await crypto.subtle.importKey('pkcs8', pkcs8 as unknown as ArrayBuffer, { name: 'Ed25519' }, true, ['sign']);
  const jwk: any = await crypto.subtle.exportKey('jwk', extractable);
  if (!jwk.x) throw new Error('could not derive public key');
  return btoa(String.fromCharCode(...unb64(jwk.x)));
}

export async function verifyReceipt(opts: { body: string; route: string; verdict: string; timestamp: string; signatureB64: string; publicKeyB64: string }): Promise<boolean> {
  try {
    const pub = await crypto.subtle.importKey('raw', unb64(opts.publicKeyB64) as unknown as ArrayBuffer, { name: 'Ed25519' }, false, ['verify']);
    const msg = receiptMessage(await sha256HexOf(opts.body), opts.timestamp, opts.route, opts.verdict);
    return await crypto.subtle.verify({ name: 'Ed25519' }, pub, unb64(opts.signatureB64) as unknown as ArrayBuffer, new TextEncoder().encode(msg));
  } catch { return false; }
}

export function receiptAdvertisement(signer: ReceiptSigner) {
  if (!signer.enabled) return { enabled: false, algorithm: 'Ed25519', ...(signer.error ? { note: 'signing key not usable' } : {}) };
  return {
    enabled: true, algorithm: 'Ed25519', keyId: signer.keyId,
    receiptSigningPubkey: signer.publicKeyB64, ed25519PublicKey: signer.publicKeyB64,
    signedMessage: 'sha256hex(responseBody) + "\\n" + timestamp + "\\n" + route + "\\n" + verdict',
    headers: Object.values(RECEIPT_HEADERS),
  };
}
