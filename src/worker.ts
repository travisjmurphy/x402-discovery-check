// Cloudflare Worker entry for x402-base-safety-suite.
// Fails closed (HTTP 503 JSON, $0 settled) with CORS headers if X402_PAY_TO is unset or invalid.
import { HTTPFacilitatorClient } from '@x402/core/server';
import { createFacilitatorConfig } from '@coinbase/x402';
import { createApp } from './app.js';
import { applyCors, corsPreflightResponse } from './discovery.js';
import { BASE_CAIP2, CDP_FACILITATOR_URL, ConfigError, settings, type Env } from './config.js';

export function facilitatorFor(env: Env, cfg = settings(env)) {
  if (env.CDP_API_KEY_ID && env.CDP_API_KEY_SECRET && cfg.facilitatorUrl === CDP_FACILITATOR_URL) {
    return new HTTPFacilitatorClient(createFacilitatorConfig(env.CDP_API_KEY_ID, env.CDP_API_KEY_SECRET) as any);
  }
  const inner = new HTTPFacilitatorClient({ url: cfg.facilitatorUrl });
  return {
    url: cfg.facilitatorUrl,
    verify: (...a: any[]) => (inner as any).verify(...a),
    settle: (...a: any[]) => (inner as any).settle(...a),
    getSupported: async () => {
      try { return await inner.getSupported(); }
      catch { return { kinds: [{ x402Version: 2, scheme: 'exact', network: BASE_CAIP2 }], extensions: ['bazaar'], signers: {} }; }
    },
  };
}

let cached: { env: Env; app: Awaited<ReturnType<typeof createApp>> } | null = null;
export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    if (request.method === 'OPTIONS') return corsPreflightResponse();
    try {
      if (env.NODE_ENV === 'test') {
        return applyCors(Response.json({ error: 'MISCONFIGURED', reason: 'NODE_ENV_TEST', charged: false, settled: false }, { status: 503 }));
      }
      if (!cached || cached.env !== env) {
        const cfg = settings(env);
        cached = { env, app: await createApp(env, { facilitatorClient: facilitatorFor(env, cfg), hosted: true }) };
      }
      return await cached.app.fetch(request, env as any);
    } catch (e: any) {
      const code = e instanceof ConfigError ? e.code : 'MISCONFIGURED';
      const message = e instanceof ConfigError ? e.message : 'Worker configuration error.';
      return applyCors(Response.json({ error: 'MISCONFIGURED', reason: code, message, charged: false, settled: false }, { status: 503 }));
    }
  },
};
