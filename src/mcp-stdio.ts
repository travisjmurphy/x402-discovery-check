#!/usr/bin/env node
// Standalone stdio MCP server for x402-discovery-check.
// Fetches only the user-supplied public origin ($0, unpaid probes only).
import { createInterface } from 'node:readline';
import { handleMcpJsonRpc, type JsonRpcRequest } from './mcp-core.js';

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });

rl.on('line', async (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let parsed: JsonRpcRequest;
  try { parsed = JSON.parse(trimmed); } catch {
    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }) + '\n');
    return;
  }
  try {
    const response = await handleMcpJsonRpc(parsed, { mode: 'stdio' });
    if (response !== null) process.stdout.write(JSON.stringify(response) + '\n');
  } catch (e: any) {
    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: parsed?.id ?? null, error: { code: -32603, message: e?.message || 'Internal error' } }) + '\n');
  }
});
