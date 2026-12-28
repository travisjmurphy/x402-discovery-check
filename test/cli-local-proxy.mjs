// Test-only preload: forwards requests for the public test hostnames to the local mock HTTP
// server on 127.0.0.1:$MOCK_PORT. The CLI's SSRF guard still sees the public hostname.
const port = process.env.MOCK_PORT;
const hosts = new Set((process.env.MOCK_HOSTS || '').split(',').filter(Boolean));
const realFetch = globalThis.fetch;
globalThis.fetch = async (input, init) => {
  const u = new URL(typeof input === 'string' ? input : input.url ?? String(input));
  if (!hosts.has(u.hostname)) return realFetch(input, init);
  if (u.hostname === 'down.example.com') throw new TypeError('fetch failed');
  return realFetch('http://127.0.0.1:' + port + u.pathname + u.search, init);
};
