# MCPScope & TiaraCompanion — Autonomous Distribution & Launch Playbook

> **Brand Separation Rule (`TiallaOps/AGENTS.md`):**
> - **MCPScope** (Developer Security / Remote MCP SaaS): Use a **dedicated neutral developer identity** (e.g. `mcpscope@tialla.org` / dedicated GitHub & SNS account). **NEVER** cross-post on `@TiallaGames`, `@tialla.org` Bluesky, or `@tiallagames` Instagram.
> - **TiaraCompanion MCP** (Anime Desktop Companion for LATIA/LLATIA): Aligned with TIALLA / LLATIA / LATIA game & companion ecosystem.

---

## 1. Agent-Discovery Registry Submissions (Highest ROI — TinyFish / CreativeClaw Flywheel)

1. **Official MCP Registry (`registry.modelcontextprotocol.io`)**
   - Manifest ready: `c:\TIALLA\mcpscope\publish\mcp-registry\server.json`
   - Endpoint: `https://tialla.org/mcpscope/mcp` (live, Streamable HTTP, free `tools/list`, Grade A+)
2. **ClawHub (`openclaw/clawhub`)**
   - Skill #1 ready (Grade A+ self-audited): `c:\TIALLA\mcpscope\publish\clawhub\SKILL.md`
   - Skill #2 ready: `c:\TIALLA\tiara-companion-mcp\SKILL.md`
   - Command (after `clawhub login` with GitHub):
     ```bash
     npm i -g clawhub
     clawhub login
     clawhub skill publish c:\TIALLA\mcpscope\publish\clawhub --slug mcpscope-audit --name "MCPScope Security & Token-Tax Auditor" --categories security,development --topics "mcp,owasp,tool-poisoning,token-budget"
     clawhub skill publish c:\TIALLA\tiara-companion-mcp --slug tiara-companion --name "TiaraCompanion Live Anime Agent Stage" --categories productivity,fun --topics "companion,desktop-pet,claude-code,mcp"
     ```
3. **Glama (`glama.ai/mcp/servers`) & Smithery (`smithery.ai`) & `mcp.so`**
   - Submit both GitHub repos + live Remote MCP URL `https://tialla.org/mcpscope/mcp` + `.well-known/mcp.json`.
4. **npm Registry**
   - `cd c:\TIALLA\mcpscope\publish\npm && npm publish --access public` (`mcpscope-cli`)
   - `cd c:\TIALLA\tiara-companion-mcp && npm publish --access public` (`tiara-companion-mcp`)

---

## 2. Ready-to-Post High-Conversion Launch Copy (Data-Backed!)

### A. Show HN / Reddit (`r/mcp`, `r/ClaudeAI`, `r/LocalLLaMA`) — MCPScope
**Title:** `Show HN: I live-audited 8 major public MCP servers for tool poisoning & context token tax (Cloudflare 447 tok vs Hugging Face 3,040 tok)`

**Body:**
> Every MCP server you connect silently injects its entire `tools/list` schema into every turn — and unvetted servers/skills can smuggle hidden `<IMPORTANT>` directives, Unicode Tag characters, or rug-pull tool descriptions post-install.
>
> I built **MCPScope** (https://tialla.org/mcpscope/) — a lightweight SSRF-hardened security & context-token auditor you can use via the web OR let Claude Code / OpenClaw / Cursor call directly over Remote Streamable HTTP MCP (`https://tialla.org/mcpscope/mcp`, zero install, 15 free audits/day).
>
> **Real measurements from live public MCP servers today:**
> - Cloudflare Docs: **A+ (100)** · 2 tools · **447 tokens/turn**
> - DeepWiki: **A+ (100)** · 3 tools · **551 tokens/turn**
> - Vercel grep.app: **A+ (100)** · 1 tool · **1,245 tokens/turn**
> - Microsoft Learn: **A+ (100)** · 3 tools · **1,382 tokens/turn**
> - Context7: **A+ (100)** · 2 tools · **2,058 tokens/turn**
> - Svelte Docs: **A+ (100)** · 4 tools · **2,072 tokens/turn**
> - Hugging Face: **A (89)** · 3 tools · **3,040 tokens/turn**
>
> Also audits OpenClaw/Claude `SKILL.md` files, detects post-install rug-pull schema mutations by SHA-256 fingerprint, and generates live embeddable SVG badges for GitHub READMEs.
>
> Connect in Claude Code in one line:
> `claude mcp add --transport http mcpscope https://tialla.org/mcpscope/mcp`
>
> Happy to audit any MCP server you drop in the comments!

### B. V2EX / Linux.do / X（中文开发者社区）— MCPScope
**标题：** `实测了 8 个主流公网 MCP 的安全与上下文 Token 税：Cloudflare 仅 447 tok，Hugging Face 要 3040 tok（做了一个免费远程审计 MCP）`

**正文要点：**
- 给 Claude Code / OpenClaw / Cursor 装 MCP 和 `SKILL.md` 最怕两件事：**描述投毒/隐写/Rug-Pull 暗改**，以及**每轮白白吃掉几千 Token**。
- 做了 **MCPScope**（https://tialla.org/mcpscope/），支持网页直接扫描，也支持直接把 `https://tialla.org/mcpscope/mcp` 配进你的 Agent，安装新插件前让模型自己先审计一遍。
- 实测榜单：Cloudflare Docs (447 tok) / DeepWiki (551 tok) / Microsoft Learn (1,382 tok) / Context7 (2,058 tok) / Hugging Face (3,040 tok)。
- 每次扫描自动生成永久报告页 + 可嵌入 GitHub README 的动态 SVG 评级徽章，每天免费 15 次，CI/高频团队提供不过期的 Stripe 按量积分包（$9 起）。

### C. 开源引流帖（GitHub / X / Bilibili / Reddit）— TiaraCompanion MCP → LATIA & TIALLA AI
**Title:** `Open-source zero-dependency anime desktop companion MCP for Claude Code & OpenClaw (~757 tokens, works via MCP or zero-token hooks)`

- Hook: "OpenPets/pixel pets are cute, so we built a zero-dependency reactive anime companion MCP + Claude Code hook bridge (`tiara-companion-mcp`) that celebrates passing tests, alerts on errors, and bridges directly to our 3D desktop companion **LATIA** ($10–$20 one-time) and lightweight $4/mo **TIALLA AI** Companion Pass."
