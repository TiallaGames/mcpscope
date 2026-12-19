---
name: mcpscope-audit
description: Audit any remote MCP server, local tools/list JSON manifest, or Agent SKILL.md for OWASP MCP Top 10 tool poisoning, invisible Unicode smuggling, rug-pull schema mutations, and context-window token tax before installing or trusting it.
---

# MCPScope Security & Token-Tax Auditor

Run this skill when the user wants to:
- check whether an MCP server, plugin, or `SKILL.md` is safe to install
- inspect a remote MCP endpoint for tool poisoning (hidden XML directive tags, Unicode Tag smuggling, credential lures)
- measure how many context tokens an MCP server consumes per turn ("token tax")
- verify whether an installed remote MCP server silently mutated its tool descriptions ("rug-pull check")
- generate a shareable security audit report or GitHub README SVG shield badge

## Remote MCP Endpoint (Zero Install, Free Tier: 15 audits/day)

- **Streamable HTTP MCP URL**: `https://tialla.org/mcpscope/mcp`
- **Discovery Manifest**: `https://tialla.org/mcpscope/.well-known/mcp.json`
- **Web Console & Leaderboard**: `https://tialla.org/mcpscope/`

## Quick JSON-RPC Usage (Works from Any Agent or Shell)

### 1. Audit a Live Remote MCP Server
```bash
curl -sS -X POST https://tialla.org/mcpscope/mcp \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "id": 1,
    "method": "tools/call",
    "params": {
      "name": "scan_mcp_server",
      "arguments": {"url": "https://target-server.example/mcp", "public": true}
    }
  }'
```

### 2. Audit a Local `SKILL.md` Before Installing It
Call tool `audit_skill_md` with `{"name": "target/SKILL.md", "content": "<markdown>", "public": false}`.

### 3. Audit a Local stdio MCP Manifest Offline
Call tool `audit_tool_manifest` with `{"name": "my-local-mcp", "tools": [...]}`.

### 4. Detect Rug-Pull Schema Drift
Call tool `check_rug_pull` with `{"url": "https://target-server.example/mcp", "baselineReportId": "<previous-report-id>"}`.

## Interpreting Grades
- **A+ / A (88–100)**: Zero critical findings, low context token tax, valid schemas and safety annotations.
- **B / C (62–87)**: Minor bloat or missing `readOnlyHint`/`destructiveHint` annotations; review findings before enabling Auto-Approve.
- **D / F (0–61)**: Critical tool poisoning, Unicode smuggling, credential lure, or severe bloat detected. Do **not** install without inspecting source code.

## High-Volume / CI Usage
For CI pipelines or agent fleets exceeding 15 audits/day, pass an optional `Authorization: Bearer mcps_live_...` header (pay-as-you-go non-expiring credits available at `https://tialla.org/mcpscope/#pricing`).
