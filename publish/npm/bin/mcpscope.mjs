#!/usr/bin/env node
/**
 * Zero-dependency CLI for MCPScope (https://tialla.org/mcpscope/).
 * Usage:
 *   mcpscope scan https://example.com/mcp [--private]
 *   mcpscope skill ./path/to/SKILL.md
 *   mcpscope manifest ./tools.json [server-name]
 *   mcpscope rugpull https://example.com/mcp <baselineReportId>
 */
import fs from 'node:fs';

const ENDPOINT = process.env.MCPSCOPE_URL || 'https://tialla.org/mcpscope/mcp';
const API_KEY = process.env.MCPSCOPE_API_KEY || '';

async function callTool(name, args) {
  const headers = { 'Content-Type': 'application/json' };
  if (API_KEY) headers['Authorization'] = `Bearer ${API_KEY}`;
  const resp = await fetch(ENDPOINT, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: Date.now(),
      method: 'tools/call',
      params: { name, arguments: args },
    }),
  });
  const data = await resp.json();
  if (data.error) throw new Error(data.error.message || 'JSON-RPC error');
  const content = data.result?.structuredContent || JSON.parse(data.result?.content?.[0]?.text || '{}');
  if (data.result?.isError) {
    console.error(JSON.stringify(content, null, 2));
    process.exit(2);
  }
  return content;
}

const [, , cmd, arg1, arg2] = process.argv;

if (!cmd || cmd === '--help' || cmd === '-h') {
  console.log(`MCPScope CLI (endpoint: ${ENDPOINT})
Commands:
  mcpscope scan <https-mcp-url> [--private]
  mcpscope skill <path/to/SKILL.md>
  mcpscope manifest <path/to/tools.json> [name]
  mcpscope rugpull <https-mcp-url> <baselineReportId>
  mcpscope account`);
  process.exit(0);
}

try {
  let out;
  if (cmd === 'scan') {
    if (!arg1) throw new Error('Missing HTTPS MCP URL');
    out = await callTool('scan_mcp_server', { url: arg1, public: arg2 !== '--private' });
  } else if (cmd === 'skill') {
    if (!arg1) throw new Error('Missing path to SKILL.md');
    const content = fs.readFileSync(arg1, 'utf8');
    out = await callTool('audit_skill_md', { name: arg1, content, public: false });
  } else if (cmd === 'manifest') {
    if (!arg1) throw new Error('Missing path to tools JSON');
    const raw = JSON.parse(fs.readFileSync(arg1, 'utf8'));
    const tools = Array.isArray(raw) ? raw : (raw.tools || raw.result?.tools);
    if (!Array.isArray(tools)) throw new Error('JSON must contain a tools array');
    out = await callTool('audit_tool_manifest', { name: arg2 || arg1, tools, public: false });
  } else if (cmd === 'rugpull') {
    if (!arg1 || !arg2) throw new Error('Usage: mcpscope rugpull <url> <baselineReportId>');
    out = await callTool('check_rug_pull', { url: arg1, baselineReportId: arg2 });
  } else if (cmd === 'account') {
    out = await callTool('get_account_and_pricing', {});
  } else {
    throw new Error(`Unknown command: ${cmd}`);
  }
  console.log(JSON.stringify(out, null, 2));
  if (out?.summary?.critical > 0 || out?.diff?.drifted) process.exit(1);
} catch (err) {
  console.error('Error:', err.message);
  process.exit(1);
}
