import http from 'node:http';
import readline from 'node:readline';
import { executeGuardAudit } from './guardOrchestrator.mjs';

export const MCP_TOOLS = [
  {
    name: 'registry-existence-age-batch',
    description: 'Check up to 50 npm or PyPI packages for AI-hallucinated 404 packages, missing versions (npm ETARGET), and newly-registered slopsquatting risks.',
    inputSchema: {
      type: 'object',
      properties: {
        ecosystem: { type: 'string', enum: ['npm', 'pypi', 'mixed'] },
        packages: { type: 'array', items: { type: 'object' } },
        rawManifestText: { type: 'string' },
        minPackageAgeDays: { type: 'integer' },
      },
    },
  },
  {
    name: 'osv-cve-query',
    description: 'Query OSV.dev (api.osv.dev/v1/querybatch) for CVEs and security advisories across up to 50 npm or PyPI packages.',
    inputSchema: {
      type: 'object',
      properties: {
        ecosystem: { type: 'string', enum: ['npm', 'pypi', 'mixed'] },
        packages: { type: 'array', items: { type: 'object' } },
        rawManifestText: { type: 'string' },
      },
    },
  },
  {
    name: 'license-contamination-audit',
    description: 'Check npm/PyPI package SPDX licenses against blocked commercial copyleft policies (GPL-3.0, AGPL-3.0, SSPL-1.0).',
    inputSchema: {
      type: 'object',
      properties: {
        ecosystem: { type: 'string', enum: ['npm', 'pypi', 'mixed'] },
        packages: { type: 'array', items: { type: 'object' } },
        rawManifestText: { type: 'string' },
        blockCopyleftLicenses: { type: 'array', items: { type: 'string' } },
      },
    },
  },
];

export async function handleMcpJsonRpc(request, { ppeBilling = null, fetchImpl = fetch } = {}) {
  if (!request || typeof request !== 'object') {
    return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid JSON-RPC request' } };
  }
  const id = request.id ?? null;
  const method = request.method;

  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2024-11-05',
        serverInfo: { name: 'ai-slopsquat-osv-license-guard-mcp', version: '1.0.0' },
        capabilities: { tools: {} },
      },
    };
  }

  if (method === 'notifications/initialized') {
    return null;
  }

  if (method === 'tools/list') {
    return {
      jsonrpc: '2.0',
      id,
      result: { tools: MCP_TOOLS },
    };
  }

  if (method === 'tools/call') {
    const toolName = request.params?.name;
    const args = request.params?.arguments || {};

    if (!['registry-existence-age-batch', 'osv-cve-query', 'license-contamination-audit'].includes(toolName)) {
      return { jsonrpc: '2.0', id, error: { code: -32601, message: `Unknown MCP tool: ${toolName}` } };
    }

    const res = await executeGuardAudit(args, { mode: toolName, ppeBilling, fetchImpl });
    return {
      jsonrpc: '2.0',
      id,
      result: {
        content: [{ type: 'text', text: JSON.stringify(res, null, 2) }],
        isError: res.verdict === 'HALTED_BY_CHARGE_LIMIT' || res.verdict === 'INVALID_INPUT',
      },
    };
  }

  return { jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } };
}

export function startMcpStdioServer({ ppeBilling = null, fetchImpl = fetch } = {}) {
  const rl = readline.createInterface({ input: process.stdin, terminal: false });
  rl.on('line', async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const req = JSON.parse(trimmed);
      const res = await handleMcpJsonRpc(req, { ppeBilling, fetchImpl });
      if (res) process.stdout.write(JSON.stringify(res) + '\n');
    } catch (err) {
      process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: err.message } }) + '\n');
    }
  });
  return rl;
}

export function createMcpHttpServer({ ppeBilling = null, fetchImpl = fetch } = {}) {
  return http.createServer(async (req, res) => {
    if (req.method === 'GET' && (req.url === '/' || req.url === '/health')) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, actor: 'ai-slopsquat-osv-license-guard-mcp', mcpReady: true, tools: MCP_TOOLS.map((t) => t.name) }));
      return;
    }
    if (req.method === 'POST' && req.url?.startsWith('/mcp')) {
      const chunks = [];
      for await (const ch of req) chunks.push(ch);
      try {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        const rpcRes = await handleMcpJsonRpc(body, { ppeBilling, fetchImpl });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(rpcRes ? JSON.stringify(rpcRes) : '');
      } catch (err) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: err.message } }));
      }
      return;
    }
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Not found' }));
  });
}
