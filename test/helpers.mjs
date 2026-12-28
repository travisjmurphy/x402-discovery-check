export const TEST_PAY_TO = '0x1111111111111111111111111111111111111111';

export function makeMockFacilitator(opts = {}) {
  const events = opts.events ?? [];
  const state = { verifyCalls: 0, settleCalls: 0 };
  return {
    state,
    client: {
      url: 'https://facilitator.test',
      getSupported: async () => ({ kinds: [{ x402Version: 2, scheme: 'exact', network: 'eip155:8453' }], extensions: ['bazaar'], signers: {} }),
      verify: async () => {
        state.verifyCalls++; events.push('verify');
        if (opts.verifyInvalid) return { isValid: false, invalidReason: 'invalid_signature' };
        return { isValid: true, payer: '0x9999999999999999999999999999999999999999' };
      },
      settle: async () => {
        state.settleCalls++; events.push('settle');
        return { success: true, transaction: '0x' + 'ab'.repeat(32), network: 'eip155:8453', payer: '0x9999999999999999999999999999999999999999' };
      },
    },
  };
}

export function makePaymentHeader(paymentRequiredHeader) {
  const pr = JSON.parse(Buffer.from(paymentRequiredHeader, 'base64').toString('utf8'));
  const req = pr.accepts[0];
  const payload = {
    x402Version: 2,
    resource: pr.resource,
    accepted: req,
    payload: {
      signature: '0x' + '11'.repeat(65),
      authorization: {
        from: '0x9999999999999999999999999999999999999999',
        to: req.payTo,
        value: req.amount,
        validAfter: '0',
        validBefore: String(Math.floor(Date.now() / 1000) + 300),
        nonce: '0x' + '22'.repeat(32),
      },
    },
  };
  return Buffer.from(JSON.stringify(payload), 'utf8').toString('base64');
}

export const ORIGIN = 'https://seller.example.com';

export function bazaarBlock(opts = {}) {
  const b = {
    info: {
      input: { type: 'http', method: 'GET', queryParams: { q: 'x' } },
      output: { type: 'json', example: { ok: true } },
    },
    schema: { type: 'object', properties: { input: { type: 'object' }, output: { type: 'object' } } },
  };
  if (opts.noInput) { delete b.info.input; delete b.schema.properties.input; }
  if (opts.noOutput) { delete b.info.output; delete b.schema.properties.output; }
  return b;
}

export function challenge(opts = {}) {
  const c = {
    x402Version: 2,
    error: 'Payment required',
    resource: { url: ORIGIN + (opts.path ?? '/v1/thing'), description: 'Thing' },
    accepts: [{ scheme: 'exact', network: 'eip155:8453', amount: '5000', asset: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913', payTo: TEST_PAY_TO, maxTimeoutSeconds: 60 }],
  };
  if (!opts.noBazaar) {
    const b = bazaarBlock(opts);
    if (opts.bazaarLocation === 'accepts.extensions') c.accepts[0].extensions = { bazaar: b };
    else if (opts.bazaarLocation === 'accepts.extra') c.accepts[0].extra = { bazaar: b };
    else c.extensions = { bazaar: b };
  }
  return c;
}

export function openapiDoc(opts = {}) {
  const paths = {};
  for (const p of opts.paths ?? ['/v1/thing']) {
    const op = { summary: 'thing', responses: { '200': { description: 'ok' }, '402': { description: 'Payment Required' } }, 'x-payment-info': { price: { mode: 'fixed', currency: 'USD', amount: '0.005' } } };
    if (opts.noPaymentInfo) delete op['x-payment-info'];
    if (opts.no402) delete op.responses['402'];
    paths[p] = { get: op };
  }
  return { openapi: '3.1.0', info: { title: 'Seller', version: '1' }, paths };
}

/** Mock fetch of a seller origin. Records every requested URL. */
export function makeSellerFetch(opts = {}) {
  const calls = [];
  const origin = opts.origin ?? ORIGIN;
  const routes = opts.routes ?? ['/v1/thing'];
  const json = (body, status = 200, headers = {}) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', ...headers } });
  const impl = async (input, init = {}) => {
    const url = String(input);
    const method = (init.method || 'GET').toUpperCase();
    calls.push({ url, method, redirect: init.redirect });
    if (opts.networkFail) throw new TypeError('fetch failed');
    if (opts.handler) { const r = await opts.handler(url, method, init); if (r) return r; }
    const u = new URL(url);
    if (u.origin !== origin) return new Response('not found', { status: 404 });
    const p = u.pathname;
    if (p === '/openapi.json') return opts.openapi404 ? new Response('nope', { status: 404 }) : json(opts.openapi ?? openapiDoc({ paths: routes, ...opts }));
    if (p === '/.well-known/x402') {
      if (opts.wk404) return json({ error: 'not found' }, 404);
      return json(opts.wk ?? { version: 1, resources: (opts.wkRoutes ?? routes).map((r) => origin + r) });
    }
    if (p === '/.well-known/x402.json') {
      if (opts.wkJson404) return json({ error: 'not found' }, 404);
      return json(opts.wkJson ?? { version: 1, resources: (opts.wkJsonRoutes ?? routes).map((r) => ({ url: origin + r, method: 'GET' })) });
    }
    if (p === '/llms.txt') {
      if (opts.llms404) return new Response('not found', { status: 404 });
      if (opts.llmsHtml) return new Response('<!DOCTYPE html><html><body>App</body></html>', { status: 200, headers: { 'content-type': 'text/html' } });
      return new Response('# Seller\n\n- ' + routes.map((r) => origin + r).join('\n- ') + '\n', { status: 200, headers: { 'content-type': 'text/plain' } });
    }
    if (p === '/.well-known/mcp.json' || p === '/.well-known/mcp/server-card.json') return json({ name: 'seller' });
    if (routes.includes(p) || p === '/') {
      if (opts.routeStatus && opts.routeStatus !== 402) return json({ ok: true }, opts.routeStatus);
      if (method === 'POST' && opts.postOnly) { /* fine */ }
      if (method === 'GET' && opts.postOnly) return json({ error: 'method not allowed' }, 405);
      const c = challenge({ path: p, ...opts });
      const headers = { 'payment-required': Buffer.from(JSON.stringify(c)).toString('base64') };
      if (!opts.noCors) headers['access-control-expose-headers'] = 'PAYMENT-REQUIRED, PAYMENT-RESPONSE';
      if (opts.bodyOnly) return json(c, 402, opts.noCors ? {} : { 'access-control-expose-headers': 'PAYMENT-REQUIRED, PAYMENT-RESPONSE' });
      return json({ error: 'Payment required' }, 402, headers);
    }
    return json({ error: 'not found' }, 404);
  };
  impl.calls = calls;
  return impl;
}
