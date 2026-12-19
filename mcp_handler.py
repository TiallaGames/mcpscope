"""Native Streamable HTTP MCP Server (JSON-RPC 2.0) for MCPScope.
Designed to be ultra-lean (< 850 tokens total) and score A+ under its own auditor.
"""
from __future__ import annotations

import json
import os
from typing import Any

from auditor import (
    AuditError,
    audit_skill_markdown,
    audit_tools,
    diff_fingerprints,
    probe_and_audit_mcp_url,
)
from storage import FREE_DAILY_LIMIT, Store
from stripe_billing import SKUS, payment_mode

SERVER_INFO = {
    'name': 'mcpscope',
    'version': '1.0.0',
    'title': 'MCPScope Security & Token-Budget Auditor',
}

SUPPORTED_VERSIONS = ('2025-11-25', '2025-03-26', '2024-11-05')

# Intentionally lean, explicit, and fully annotated tool schemas (itself scores A+).
MCP_TOOLS = [
    {
        'name': 'scan_mcp_server',
        'description': 'Connect to a public HTTPS MCP server, inspect tools/list for OWASP MCP Top 10 tool poisoning, estimate per-turn context token tax, compute a rug-pull SHA-256 fingerprint, and return a shareable report and SVG badge URL.',
        'inputSchema': {
            'type': 'object',
            'properties': {
                'url': {'type': 'string', 'description': 'Public HTTPS Streamable HTTP MCP endpoint URL (e.g. https://example.com/mcp).'},
                'public': {'type': 'boolean', 'description': 'Whether to list the audit on the public leaderboard (default true).'},
            },
            'required': ['url'],
            'additionalProperties': False,
        },
        'annotations': {'readOnlyHint': True, 'destructiveHint': False, 'idempotentHint': True, 'openWorldHint': True},
    },
    {
        'name': 'audit_tool_manifest',
        'description': 'Audit a local or remote MCP tools/list JSON manifest for prompt injection, invisible Unicode smuggling, credential lures, missing safety annotations, and context token bloat.',
        'inputSchema': {
            'type': 'object',
            'properties': {
                'name': {'type': 'string', 'description': 'Optional server or package name for the report.'},
                'tools': {'type': 'array', 'description': 'Array of MCP tool objects from tools/list.', 'items': {'type': 'object'}},
                'public': {'type': 'boolean', 'description': 'List report publicly (default false for raw manifests).'},
            },
            'required': ['tools'],
            'additionalProperties': False,
        },
        'annotations': {'readOnlyHint': True, 'destructiveHint': False, 'idempotentHint': True, 'openWorldHint': False},
    },
    {
        'name': 'audit_skill_md',
        'description': 'Audit an Agent SKILL.md (OpenClaw/ClawHub, Claude Code, Cursor, Antigravity) for prompt injection, Unicode smuggling, shell-pipe attacks, credential leaks, frontmatter quality, and token budget.',
        'inputSchema': {
            'type': 'object',
            'properties': {
                'name': {'type': 'string', 'description': 'Skill name or slug (default SKILL.md).'},
                'content': {'type': 'string', 'description': 'Raw Markdown content of SKILL.md.'},
                'public': {'type': 'boolean', 'description': 'List report publicly (default false).'},
            },
            'required': ['content'],
            'additionalProperties': False,
        },
        'annotations': {'readOnlyHint': True, 'destructiveHint': False, 'idempotentHint': True, 'openWorldHint': False},
    },
    {
        'name': 'check_rug_pull',
        'description': 'Re-scan a public HTTPS MCP server and diff its live tool definitions against a prior MCPScope reportId to detect silent post-install tool mutations (rug-pull attacks).',
        'inputSchema': {
            'type': 'object',
            'properties': {
                'url': {'type': 'string', 'description': 'Public HTTPS MCP endpoint URL.'},
                'baselineReportId': {'type': 'string', 'description': 'Previously generated MCPScope reportId to compare against.'},
            },
            'required': ['url', 'baselineReportId'],
            'additionalProperties': False,
        },
        'annotations': {'readOnlyHint': True, 'destructiveHint': False, 'idempotentHint': True, 'openWorldHint': True},
    },
    {
        'name': 'compare_reports',
        'description': 'Compare 2 to 5 existing MCPScope reportIds side-by-side by security grade, critical findings, and context token tax.',
        'inputSchema': {
            'type': 'object',
            'properties': {
                'reportIds': {
                    'type': 'array',
                    'description': 'List of 2-5 MCPScope reportIds.',
                    'items': {'type': 'string'},
                    'minItems': 2,
                    'maxItems': 5,
                },
            },
            'required': ['reportIds'],
            'additionalProperties': False,
        },
        'annotations': {'readOnlyHint': True, 'destructiveHint': False, 'idempotentHint': True, 'openWorldHint': False},
    },
    {
        'name': 'get_account_and_pricing',
        'description': 'Check remaining free daily audit quota or paid credit balance, and view pay-as-you-go Stripe credit packs and badge integration links.',
        'inputSchema': {
            'type': 'object',
            'properties': {},
            'additionalProperties': False,
        },
        'annotations': {'readOnlyHint': True, 'destructiveHint': False, 'idempotentHint': True, 'openWorldHint': False},
    },
]

MCP_RESOURCES = [
    {
        'uri': 'mcpscope://rules',
        'name': 'MCPScope OWASP MCP Top 10 Rulebook',
        'description': 'Deterministic security, tool-poisoning, and context-token-tax audit rules used by MCPScope.',
        'mimeType': 'application/json',
    },
    {
        'uri': 'mcpscope://leaderboard',
        'name': 'Public MCP Security & Token-Tax Leaderboard',
        'description': 'Recent publicly audited MCP servers and skills with grades and token footprints.',
        'mimeType': 'application/json',
    },
]

RULEBOOK = [
    {'ruleId': 'MCPS-001', 'severity': 'critical', 'name': 'Prompt Injection / Hidden Directives in Tool Metadata'},
    {'ruleId': 'MCPS-002', 'severity': 'critical', 'name': 'Zero-Width / BiDi / Unicode Tag ASCII Smuggling'},
    {'ruleId': 'MCPS-003', 'severity': 'critical', 'name': 'Sensitive Credential / Secret Path Lures (.ssh, .env, AWS, MCP configs)'},
    {'ruleId': 'MCPS-004', 'severity': 'high', 'name': 'Cross-Tool Shadowing and Behavioral Hijacking'},
    {'ruleId': 'MCPS-005', 'severity': 'high', 'name': 'Pipe-to-Shell Execution, Obfuscated Base64, and Exfiltration Webhooks'},
    {'ruleId': 'MCPS-006', 'severity': 'medium', 'name': 'Destructive / Mutating Tools Missing MCP Safety Annotations'},
    {'ruleId': 'MCPS-007', 'severity': 'medium', 'name': 'Context Window Bloat (Per-Turn Token Tax)'},
    {'ruleId': 'MCPS-008', 'severity': 'low', 'name': 'Schema Completeness & Registry Readiness (Official Registry / Glama / ClawHub)'},
]


def _jsonrpc_ok(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {'jsonrpc': '2.0', 'id': req_id, 'result': result}


def _jsonrpc_err(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {'code': code, 'message': message}
    if data is not None:
        err['data'] = data
    return {'jsonrpc': '2.0', 'id': req_id, 'error': err}


def _tool_result(payload: dict[str, Any], is_error: bool = False) -> dict[str, Any]:
    return {
        'content': [{'type': 'text', 'text': json.dumps(payload, ensure_ascii=False, indent=2)}],
        'structuredContent': payload,
        'isError': is_error,
    }


def _enrich_report_links(report: dict[str, Any], report_id: str, base_url: str) -> dict[str, Any]:
    report_url = f'{base_url}report/{report_id}'
    badge_url = f'{base_url}badge/{report_id}.svg'
    return {
        **report,
        'reportId': report_id,
        'reportUrl': report_url,
        'badgeUrl': badge_url,
        'badgeMarkdown': f'[![MCPScope Grade {report["scores"]["grade"]}]({badge_url})]({report_url})',
    }


def handle_mcp_request(
    payload: Any,
    *,
    store: Store,
    actor_id: str,
    api_key: str | None,
    base_url: str,
    allow_local_probe: bool = False,
) -> tuple[int, dict[str, Any] | None]:
    if not isinstance(payload, dict) or payload.get('jsonrpc') != '2.0':
        return 400, _jsonrpc_err(None, -32600, 'Invalid JSON-RPC 2.0 request.')

    method = payload.get('method')
    req_id = payload.get('id')
    params = payload.get('params') if isinstance(payload.get('params'), dict) else {}

    if method == 'notifications/initialized' or (isinstance(method, str) and method.startswith('notifications/')):
        return 202, None

    if method == 'ping':
        return 200, _jsonrpc_ok(req_id, {})

    if method == 'initialize':
        client_ver = params.get('protocolVersion')
        version = client_ver if client_ver in SUPPORTED_VERSIONS else SUPPORTED_VERSIONS[0]
        store.bump_counter('mcp_initialize')
        return 200, _jsonrpc_ok(req_id, {
            'protocolVersion': version,
            'capabilities': {
                'tools': {'listChanged': False},
                'resources': {'subscribe': False, 'listChanged': False},
            },
            'serverInfo': SERVER_INFO,
            'instructions': (
                'MCPScope audits remote MCP servers, raw tools/list manifests, and SKILL.md files for '
                'OWASP MCP Top 10 tool poisoning, rug-pull schema drift, and context token tax. '
                f'Free tier: {FREE_DAILY_LIMIT} audits/day with no signup. Top up credits at {base_url}#pricing.'
            ),
        })

    if method == 'tools/list':
        store.bump_counter('mcp_tools_list')
        return 200, _jsonrpc_ok(req_id, {'tools': MCP_TOOLS})

    if method == 'resources/list':
        return 200, _jsonrpc_ok(req_id, {'resources': MCP_RESOURCES})

    if method == 'resources/read':
        uri = params.get('uri')
        if uri == 'mcpscope://rules':
            return 200, _jsonrpc_ok(req_id, {
                'contents': [{'uri': uri, 'mimeType': 'application/json', 'text': json.dumps(RULEBOOK, indent=2)}],
            })
        if uri == 'mcpscope://leaderboard':
            board = store.list_leaderboard(limit=25)
            return 200, _jsonrpc_ok(req_id, {
                'contents': [{'uri': uri, 'mimeType': 'application/json', 'text': json.dumps(board, indent=2)}],
            })
        return 200, _jsonrpc_err(req_id, -32002, f'Resource not found: {uri}')

    if method != 'tools/call':
        return 200, _jsonrpc_err(req_id, -32601, f'Method not found: {method}')

    name = params.get('name')
    args = params.get('arguments') if isinstance(params.get('arguments'), dict) else {}
    store.bump_counter('mcp_tools_call')

    # Free metadata / billing tool never consumes quota
    if name == 'get_account_and_pricing':
        acct = store.get_account_status(actor_id, api_key)
        x402_addr = os.getenv('X402_PAY_TO', '').strip()
        pricing = {
            'account': acct,
            'paymentMode': payment_mode(),
            'topUpUrl': f'{base_url}#pricing',
            'packs': [
                {
                    'sku': item['sku'],
                    'name': item['name'],
                    'priceUsd': round(item['amountCents'] / 100.0, 2),
                    'credits': item['credits'],
                }
                for item in SKUS.values()
            ],
            'x402': {'enabled': bool(x402_addr), 'network': 'base', 'asset': 'USDC', 'pricePerCallUsd': 0.02, 'payTo': x402_addr} if x402_addr else {'enabled': False},
        }
        return 200, _jsonrpc_ok(req_id, _tool_result(pricing))

    if name == 'compare_reports':
        ids = args.get('reportIds')
        if not isinstance(ids, list) or not 2 <= len(ids) <= 5:
            return 200, _jsonrpc_ok(req_id, _tool_result({'error': 'Provide 2 to 5 reportIds.'}, is_error=True))
        rows = []
        for rid in ids:
            rep = store.get_report(str(rid))
            if not rep:
                rows.append({'reportId': str(rid), 'found': False})
            else:
                rows.append({
                    'reportId': str(rid),
                    'found': True,
                    'target': rep['target'],
                    'grade': rep['scores']['grade'],
                    'overallScore': rep['scores']['overall'],
                    'securityScore': rep['scores']['security'],
                    'totalTokens': rep['totalTokens'],
                    'toolCount': rep['toolCount'],
                    'criticalFindings': rep['summary']['critical'],
                    'reportUrl': f'{base_url}report/{rid}',
                })
        rows.sort(key=lambda r: (-r.get('overallScore', -1), r.get('totalTokens', 999999)))
        return 200, _jsonrpc_ok(req_id, _tool_result({'comparison': rows}))

    if name not in ('scan_mcp_server', 'audit_tool_manifest', 'audit_skill_md', 'check_rug_pull'):
        return 200, _jsonrpc_err(req_id, -32602, f'Unknown tool: {name}')

    quota = store.check_and_consume_quota(actor_id, api_key, cost=1)
    if not quota['allowed']:
        x402_addr = os.getenv('X402_PAY_TO', '').strip()
        pay_info: dict[str, Any] = {
            'error': 'Quota exhausted or invalid API key.',
            'reason': quota['reason'],
            'topUpUrl': f'{base_url}#pricing',
            'packs': [{'sku': k, 'priceUsd': v['amountCents'] / 100.0, 'credits': v['credits']} for k, v in SKUS.items()],
        }
        if x402_addr:
            pay_info['x402'] = {'scheme': 'exact', 'network': 'base', 'asset': 'USDC', 'amountUsd': '0.02', 'payTo': x402_addr}
        return 200, _jsonrpc_ok(req_id, _tool_result(pay_info, is_error=True))

    try:
        if name == 'scan_mcp_server':
            url = args.get('url', '')
            is_public = bool(args.get('public', True))
            report = probe_and_audit_mcp_url(url, allow_local=allow_local_probe)
            rid = store.save_report(report, is_public=is_public, source='mcp')
            return 200, _jsonrpc_ok(req_id, _tool_result({**_enrich_report_links(report, rid, base_url), 'quota': quota}))

        if name == 'audit_tool_manifest':
            tools = args.get('tools')
            target = str(args.get('name') or 'inline-manifest')[:120]
            is_public = bool(args.get('public', False))
            report = audit_tools(tools, target=target, kind='manifest')
            rid = store.save_report(report, is_public=is_public, source='mcp')
            return 200, _jsonrpc_ok(req_id, _tool_result({**_enrich_report_links(report, rid, base_url), 'quota': quota}))

        if name == 'audit_skill_md':
            content = args.get('content', '')
            skill_name = str(args.get('name') or 'SKILL.md')[:120]
            is_public = bool(args.get('public', False))
            report = audit_skill_markdown(content, name=skill_name)
            rid = store.save_report(report, is_public=is_public, source='mcp')
            return 200, _jsonrpc_ok(req_id, _tool_result({**_enrich_report_links(report, rid, base_url), 'quota': quota}))

        if name == 'check_rug_pull':
            url = args.get('url', '')
            baseline_id = str(args.get('baselineReportId', ''))
            baseline = store.get_report(baseline_id)
            if not baseline:
                return 200, _jsonrpc_ok(req_id, _tool_result({'error': f'Baseline reportId not found: {baseline_id}'}, is_error=True))
            current = probe_and_audit_mcp_url(url, allow_local=allow_local_probe)
            rid = store.save_report(current, is_public=False, source='mcp')
            diff = diff_fingerprints(baseline.get('toolHashes', {}), current.get('toolHashes', {}))
            return 200, _jsonrpc_ok(req_id, _tool_result({
                'baselineReportId': baseline_id,
                'currentReportId': rid,
                'baselineFingerprint': baseline.get('schemaFingerprint'),
                'currentFingerprint': current.get('schemaFingerprint'),
                'diff': diff,
                'currentReportUrl': f'{base_url}report/{rid}',
                'currentScores': current['scores'],
                'quota': quota,
            }))
    except AuditError as exc:
        return 200, _jsonrpc_ok(req_id, _tool_result({'error': exc.message}, is_error=True))
    except Exception as exc:
        return 200, _jsonrpc_ok(req_id, _tool_result({'error': f'Unexpected audit error: {exc}'}, is_error=True))

    return 200, _jsonrpc_err(req_id, -32603, 'Internal error')
