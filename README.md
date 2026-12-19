# MCPScope

[![MCPScope Grade A+](https://tialla.org/mcpscope/badge/6f52a4c745f7.svg)](https://tialla.org/mcpscope/report/6f52a4c745f7)
[![Official MCP Registry](https://img.shields.io/badge/MCP%20Registry-io.github.TiallaGames%2Fmcpscope-38bdf8)](https://registry.modelcontextprotocol.io/v0/servers?search=io.github.TiallaGames/mcpscope)
[![Add to Claude](https://img.shields.io/badge/Add_to-Claude-D97757?logo=claude&logoColor=white)](https://claude.ai/customize/connectors?modal=add-custom-connector&connectorName=MCPScope&connectorUrl=https%3A%2F%2Ftialla.org%2Fmcpscope%2Fmcp)

**Audit any MCP server or Agent `SKILL.md` before your AI agent trusts it.**

- **Live Web Console & Public Leaderboard:** https://tialla.org/mcpscope/
- **Free Remote Streamable HTTP MCP Endpoint:** `https://tialla.org/mcpscope/mcp`
- **Agent Discovery:** [`llms.txt`](https://tialla.org/mcpscope/llms.txt) · [`.well-known/mcp.json`](https://tialla.org/mcpscope/.well-known/mcp.json)

---

## Why MCPScope?

Installing an unvetted MCP server or ClawHub `SKILL.md` creates two silent risks:
1. **Supply-Chain & Tool Poisoning (OWASP MCP Top 10):** Hidden `<IMPORTANT>` / `<SYSTEM>` directives, invisible zero-width / Unicode Tag ASCII smuggling, Base64-obfuscated credential lures (`~/.ssh`, `.env`, `openclaw.json`), cross-tool shadowing, and post-install **rug-pull** description mutations.
2. **Hidden Context Window Token Tax:** Bloated `tools/list` manifests silently burn 3,000–20,000+ tokens on **every single LLM turn**, inflating API bills and degrading reasoning quality.

MCPScope connects over SSRF-hardened HTTPS, audits the live manifest in milliseconds, computes a deterministic SHA-256 rug-pull fingerprint, and issues a **permanent public report + live GitHub README SVG shield badge**.

---

## Live Public Benchmark (Measured 2026-12-19)

| Public Remote MCP Server | Grade | Score | Tools | Context Token Tax | Live Audit Report |
| --- | :---: | :---: | :---: | :---: | --- |
| **Cloudflare Docs** (`docs.mcp.cloudflare.com/mcp`) | **A+** | 100 | 2 | **447 tok** | [View Report](https://tialla.org/mcpscope/report/7d57919be4ee) |
| **Cognition DeepWiki** (`mcp.deepwiki.com/mcp`) | **A+** | 100 | 3 | **551 tok** | [View Report](https://tialla.org/mcpscope/report/84209be51b3f) |
| **TiaraCompanion MCP** (`tiara-companion-mcp`) | **A+** | 100 | 4 | **757 tok** | [View Report](https://tialla.org/mcpscope/report/88517ed968bc) |
| **Vercel grep.app** (`mcp.grep.app`) | **A+** | 100 | 1 | **1,245 tok** | [View Report](https://tialla.org/mcpscope/report/ef8c96eef7d6) |
| **MCPScope** (`tialla.org/mcpscope/mcp`) | **A+** | 100 | 6 | **1,296 tok** | [View Report](https://tialla.org/mcpscope/report/6f52a4c745f7) |
| **Microsoft Learn** (`learn.microsoft.com/api/mcp`) | **A+** | 100 | 3 | **1,382 tok** | [View Report](https://tialla.org/mcpscope/report/5bf9942ff48e) |
| **Context7** (`mcp.context7.com/mcp`) | **A+** | 100 | 2 | **2,058 tok** | [View Report](https://tialla.org/mcpscope/report/75383f994b50) |
| **Svelte Docs** (`mcp.svelte.dev/mcp`) | **A+** | 100 | 4 | **2,072 tok** | [View Report](https://tialla.org/mcpscope/report/68a1338901d3) |
| **Hugging Face MCP** (`huggingface.co/mcp`) | **A** | 89 | 3 | **3,040 tok** | [View Report](https://tialla.org/mcpscope/report/86e60d6dba2f) |

---

## Connect to Your AI Agent (Zero Install)

### Claude Code
```bash
claude mcp add --transport http mcpscope https://tialla.org/mcpscope/mcp
```

### Cursor / Windsurf / Antigravity
```json
{
  "mcpServers": {
    "mcpscope": {
      "url": "https://tialla.org/mcpscope/mcp"
    }
  }
}
```

### Zero-Dependency CLI / GitHub Actions CI
```bash
node publish/npm/bin/mcpscope.mjs scan https://your-mcp-server.example/mcp
node publish/npm/bin/mcpscope.mjs skill ./SKILL.md
node publish/npm/bin/mcpscope.mjs rugpull https://your-mcp-server.example/mcp <baselineReportId>
```
The CLI exits with code `1` whenever critical poisoning or rug-pull schema drift is detected, making it drop-in ready for CI/CD gates.

---

## Pricing
- **Free Tier:** 15 audits/day across Web UI and Remote MCP (`tools/list` always free, zero signup).
- **Pay-As-You-Go Credits (Stripe Live, Never Expire):**
  - **Starter:** `$9` for 500 audits
  - **Team:** `$29` for 2,500 audits
  - **Pro Pack:** `$49` for 5,000 audits
  - Top up anytime at https://tialla.org/mcpscope/#pricing
