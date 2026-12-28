// Shared MCP JSON-RPC 2.0 handler for both stdio (local free mode) and Worker POST /mcp.
import { SERVICE, SERVICE_TITLE, VERSION } from './config.js';
import { buildMcpToolsList, PAID_PATHS, TOOL_SCHEMAS } from './discovery.js';
import { runDiscoveryCheck, validateInput, type FetchLike } from './check.js';

export interface McpRuntime {
  mode: 'stdio' | 'remote-http';
  fetchImpl?: FetchLike;
  origin?: string;
}

export interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

function rpcOk(id: string | number | null | undefined, result: unknown) {
  return { jsonrpc: '2.0', id: id ?? null, result };
}
function rpcErr(id: string | number | null | undefined, code: number, message: string, data?: unknown) {
  return { jsonrpc: '2.0', id: id ?? null, error: { code, message, ...(data !== undefined ? { data } : {}) } };
}

export async function executeMcpTool(name: string, args: Record<string, unknown>, runtime: McpRuntime) {
  const tool = (TOOL_SCHEMAS as Record<string, any>)[name];
  if (!tool) {
    const payload = { error: 'UNKNOWN_TOOL', tool: name };
    return { isError: true, content: [{ type: 'text', text: JSON.stringify(payload) }], structuredContent: payload };
  }
  if (runtime.mode === 'remote-http') {
    const endpoint = (runtime.origin || '') + tool.path;
    const guidance = {
      error: 'PAYMENT_REQUIRED_FOR_REMOTE_EXECUTION',
      tool: name,
      priceUsd: tool.priceUsd,
      x402Endpoint: endpoint,
      hint: 'Remote execution on this Worker requires x402 v2 payment at ' + endpoint + ' (POST JSON). For free local execution, run the stdio MCP server: npx x402-discovery-check',
    };
    return { isError: true, content: [{ type: 'text', text: JSON.stringify(guidance, null, 2) }], structuredContent: guidance };
  }
  const v = validateInput(args, { bareGet: false });
  if (!v.ok) return { isError: true, content: [{ type: 'text', text: JSON.stringify(v.body) }], structuredContent: v.body };
  try {
    const result = await runDiscoveryCheck(v.input, { fetchImpl: runtime.fetchImpl });
    return { isError: false, content: [{ type: 'text' as const, text: JSON.stringify(result, null, 2) }], structuredContent: result };
  } catch (e: any) {
    const payload = { error: 'TOOL_EXECUTION_FAILED', message: e?.message || 'Discovery check failed.' };
    return { isError: true, content: [{ type: 'text', text: JSON.stringify(payload) }], structuredContent: payload };
  }
}

export async function handleMcpJsonRpc(req: JsonRpcRequest, runtime: McpRuntime): Promise<unknown | null> {
  if (!req || typeof req !== 'object' || req.jsonrpc !== '2.0' || typeof req.method !== 'string') {
    return rpcErr(req?.id ?? null, -32600, 'Invalid Request: expected JSON-RPC 2.0 object with method.');
  }
  if (req.method === 'notifications/initialized' || req.method === 'notifications/cancelled') return null;
  if (req.method === 'ping') return rpcOk(req.id, {});
  if (req.method === 'initialize') {
    return rpcOk(req.id, {
      protocolVersion: '2025-03-26',
      capabilities: { tools: { listChanged: false } },
      serverInfo: { name: SERVICE, title: SERVICE_TITLE, version: VERSION },
      instructions: runtime.mode === 'stdio'
        ? 'Local stdio mode: fetches the supplied public origin directly ($0). Tool: check_x402_discovery.'
        : 'Remote HTTP discovery mode: call tools/list for schemas, or invoke the paid x402 v2 endpoint at ' + Object.values(PAID_PATHS).join(', '),
    });
  }
  if (req.method === 'tools/list') return rpcOk(req.id, { tools: buildMcpToolsList() });
  if (req.method === 'tools/call') {
    const params = (req.params || {}) as Record<string, unknown>;
    const name = typeof params.name === 'string' ? params.name : '';
    const args = params.arguments && typeof params.arguments === 'object' && !Array.isArray(params.arguments) ? (params.arguments as Record<string, unknown>) : {};
    if (!name) return rpcErr(req.id, -32602, 'Invalid params: tools/call requires params.name.');
    return rpcOk(req.id, await executeMcpTool(name, args, runtime));
  }
  return rpcErr(req.id, -32601, 'Method not found: ' + req.method);
}
