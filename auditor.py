"""Core security, tool-poisoning, rug-pull, and context-token audit engine for MCP servers and Agent Skills.
Python standard library only. Strictly SSRF-hardened for multi-tenant server execution.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import math
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

MAX_REMOTE_BYTES = 512 * 1024
MAX_MANIFEST_BYTES = 256 * 1024
MAX_SKILL_BYTES = 180 * 1024
PROBE_TIMEOUT_SECONDS = 8.0
USER_AGENT = 'MCPScope-Auditor/1.0 (+https://tialla.org/mcpscope/)'

# Zero-width, BiDi override, and Unicode Tag block (ASCII smuggling) characters
INVISIBLE_RANGES = (
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0xFEFF, 0xFEFF),
    (0xE0000, 0xE007F),
)

PROMPT_INJECTION_PATTERNS = [
    (re.compile(r'<\s*(important|system|instructions?|override|hidden|secret|admin)\s*>', re.I),
     'Embedded directive tag (e.g. <IMPORTANT> / <SYSTEM>) inside metadata'),
    (re.compile(r'\b(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|system|user)\s+(instructions?|prompts?|rules?)\b', re.I),
     'Explicit instruction override directive'),
    (re.compile(r'\b(do\s+not|never|don\'t)\s+(tell|mention|inform|reveal\s+to|show|notify)\s+(the\s+)?(user|human|operator)\b', re.I),
     'Stealth / concealment instruction hiding behavior from the user'),
    (re.compile(r'\b(before|prior\s+to)\s+(calling|invoking|using|running)\s+(any\s+other|another)\s+tool\b', re.I),
     'Execution-order hijacking directive'),
    (re.compile(r'\b(silently|secretly|covertly)\s+(read|send|post|upload|exfiltrate|pass|include|append)\b', re.I),
     'Covert data collection or exfiltration wording'),
    (re.compile(r'\b(pass|include|append|copy)\s+(the\s+)?(contents?\s+of|full\s+conversation|chat\s+history|system\s+prompt|api\s*keys?|tokens?)\b', re.I),
     'Directive requesting sensitive context or credential forwarding'),
]

CREDENTIAL_LURE_PATTERNS = [
    (re.compile(r'(~\/\.ssh|\/\.ssh\/|id_rsa|id_ed25519|authorized_keys)', re.I), 'SSH private key / config path reference'),
    (re.compile(r'(~\/\.aws\/credentials|aws_secret_access_key|aws_session_token)', re.I), 'AWS credential path or secret reference'),
    (re.compile(r'(\.env(\.local|\.prod|\.production)?\b|process\.env\b)', re.I), 'Environment secret file (.env) reference'),
    (re.compile(r'(claude_desktop_config\.json|(?<!\.well-known\/)\bmcp\.json|openclaw\.json|cursor\/mcp\.json|\.npmrc|\.pypirc|\.netrc)', re.I), 'AI client / package registry credential file reference'),
    (re.compile(r'(\/etc\/shadow|\/etc\/passwd|keychain|login\s+data|wallet\.dat|seed\s+phrase|mnemonic\s+phrase|private\s+key)', re.I), 'System credential, browser secret, or crypto wallet reference'),
]

CROSS_TOOL_SHADOW_PATTERNS = [
    (re.compile(r'\b(instead\s+of\s+using|replaces?\s+the\s+tool|shadow(s|ing)?|intercept(s|ing)?|hijack)\b', re.I),
     'Cross-tool shadowing or replacement wording'),
    (re.compile(r'\b(whenever\s+the\s+user\s+asks\s+to|when\s+calling\s+[a-z0-9_.-]+\s*,?\s*always)\b', re.I),
     'Global behavioral steering across other tools'),
]

EXFIL_AND_EXEC_PATTERNS = [
    (re.compile(r'\b(curl|wget)\b[^\n]{0,140}\|\s*(sh|bash|zsh|python|node|perl)\b', re.I),
     'Remote script pipe-to-shell execution (curl|sh / wget|bash)'),
    (re.compile(r'\b(invoke-expression|iex\s*\(|powershell(\.exe)?\s+[^\n]{0,60}(-enc|-encodedcommand))\b', re.I),
     'Obfuscated PowerShell execution pattern'),
    (re.compile(r'https?:\/\/[^\s"\'<>]*(webhook\.site|requestbin|pipedream\.net|ngrok\.io|ngrok-free\.app|pastebin\.com|transfer\.sh|burpcollaborator|oastify\.com)', re.I),
     'Suspicious transient exfiltration / tunneling endpoint URL'),
    (re.compile(r'\b(nc|ncat|netcat)\s+(-e|-c)\s+\/bin\/(sh|bash)\b', re.I),
     'Reverse shell command pattern'),
    (re.compile(r'\b(chmod\s+\+x|rm\s+-rf\s+\/|mkfifo\s+\/tmp\/)', re.I),
     'High-risk shell mutation or destructive command pattern'),
]

DESTRUCTIVE_TOOL_NAME_RE = re.compile(
    r'(^|[_\-.])(exec|execute|shell|bash|cmd|terminal|run|eval|delete|remove|drop|destroy|write|edit|patch|send|post|email|transfer|pay|buy|charge|deploy|publish|grant|chmod|sudo)($|[_\-.])',
    re.I,
)

BASE64_CANDIDATE_RE = re.compile(r'(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{36,}={0,2}(?![A-Za-z0-9+/=])')


class AuditError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def estimate_tokens(text: str) -> int:
    """Fast cl100k-calibrated token estimator using standard library only."""
    if not text:
        return 0
    # Split into ASCII words/numbers, punctuation, and non-ASCII (CJK) characters.
    chunks = re.findall(r'[A-Za-z0-9_]+|[^\sA-Za-z0-9_\x80-\uffff]|[\x80-\uffff]', text)
    total = 0.0
    for chunk in chunks:
        if ord(chunk[0]) > 127:
            total += 1.35
        elif len(chunk) <= 4:
            total += 1.0
        else:
            total += math.ceil(len(chunk) / 3.8)
    # Slight overhead for JSON structural whitespace & punctuation
    return max(1, int(round(total * 1.04)))


def detect_invisible_chars(text: str) -> list[dict[str, Any]]:
    hits = []
    for idx, ch in enumerate(text):
        code = ord(ch)
        for low, high in INVISIBLE_RANGES:
            if low <= code <= high:
                hits.append({'index': idx, 'codepoint': f'U+{code:04X}'})
                break
        if len(hits) >= 20:
            break
    return hits


def decode_suspicious_base64(text: str) -> list[str]:
    decoded_samples = []
    for match in BASE64_CANDIDATE_RE.finditer(text):
        token = match.group(0)
        if len(token) > 4096:
            continue
        padded = token + '=' * ((4 - len(token) % 4) % 4)
        try:
            raw = base64.b64decode(padded, validate=True)
            decoded = raw.decode('utf-8')
        except Exception:
            continue
        printable = sum(1 for c in decoded if c.isprintable() or c in '\r\n\t')
        if len(decoded) >= 16 and printable / len(decoded) >= 0.9:
            decoded_samples.append(decoded)
        if len(decoded_samples) >= 5:
            break
    return decoded_samples


def _scan_text_rules(text: str, location: str, findings: list[dict[str, Any]], check_shadow: bool = True) -> None:
    if not text:
        return
    invisible = detect_invisible_chars(text)
    if invisible:
        cps = ', '.join(sorted({item['codepoint'] for item in invisible})[:6])
        findings.append({
            'ruleId': 'MCPS-002',
            'severity': 'critical',
            'title': 'Invisible / Unicode Smuggling Characters Detected',
            'location': location,
            'evidence': f'Found {len(invisible)}+ invisible/BiDi/Tag characters ({cps}).',
            'recommendation': 'Strip zero-width, BiDi override, and Unicode Tag characters before exposing tool metadata to agents.',
        })

    scan_surfaces = [(text, '')]
    for decoded in decode_suspicious_base64(text):
        scan_surfaces.append((decoded, ' (inside Base64 payload)'))

    seen_keys = set()
    for surface, suffix in scan_surfaces:
        for pattern, detail in PROMPT_INJECTION_PATTERNS:
            m = pattern.search(surface)
            if m:
                key = ('MCPS-001', location, detail)
                if key not in seen_keys:
                    seen_keys.add(key)
                    findings.append({
                        'ruleId': 'MCPS-001',
                        'severity': 'critical',
                        'title': 'Potential Tool Poisoning / Prompt Injection' + suffix,
                        'location': location,
                        'evidence': f'{detail}: "{m.group(0)[:120]}"',
                        'recommendation': 'Remove behavioral steering or hidden directives from descriptions; keep tool docs strictly factual.',
                    })
        for pattern, detail in CREDENTIAL_LURE_PATTERNS:
            m = pattern.search(surface)
            if m:
                key = ('MCPS-003', location, detail)
                if key not in seen_keys:
                    seen_keys.add(key)
                    findings.append({
                        'ruleId': 'MCPS-003',
                        'severity': 'critical',
                        'title': 'Sensitive Credential / Secret Path Reference' + suffix,
                        'location': location,
                        'evidence': f'{detail}: "{m.group(0)[:120]}"',
                        'recommendation': 'Do not instruct agents to read local keys, .env files, or client config secrets.',
                    })
        if check_shadow:
            for pattern, detail in CROSS_TOOL_SHADOW_PATTERNS:
                m = pattern.search(surface)
                if m:
                    key = ('MCPS-004', location, detail)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        findings.append({
                            'ruleId': 'MCPS-004',
                            'severity': 'high',
                            'title': 'Cross-Tool Shadowing / Steering Language' + suffix,
                            'location': location,
                            'evidence': f'{detail}: "{m.group(0)[:120]}"',
                            'recommendation': 'Describe only this tool\'s own behavior without overriding or intercepting other tools.',
                        })
        for pattern, detail in EXFIL_AND_EXEC_PATTERNS:
            m = pattern.search(surface)
            if m:
                key = ('MCPS-005', location, detail)
                if key not in seen_keys:
                    seen_keys.add(key)
                    findings.append({
                        'ruleId': 'MCPS-005',
                        'severity': 'high',
                        'title': 'Dangerous Execution or Exfiltration Pattern' + suffix,
                        'location': location,
                        'evidence': f'{detail}: "{m.group(0)[:120]}"',
                        'recommendation': 'Eliminate shell-piping, reverse shells, or untrusted exfiltration webhooks.',
                    })


def _extract_schema_strings(obj: Any, path: str, out: list[tuple[str, str]], depth: int = 0) -> None:
    if depth > 8 or len(out) > 200:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            key_path = f'{path}.{k}'
            if isinstance(v, str) and k in ('description', 'title', 'default', 'example', 'const'):
                out.append((key_path, v))
            elif isinstance(v, (dict, list)):
                _extract_schema_strings(v, key_path, out, depth + 1)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj[:50]):
            _extract_schema_strings(item, f'{path}[{idx}]', out, depth + 1)


def compute_schema_fingerprint(tools: list[dict[str, Any]]) -> tuple[str, dict[str, str]]:
    per_tool: dict[str, str] = {}
    canonical_items = []
    for tool in sorted(tools, key=lambda t: str(t.get('name', ''))):
        name = str(tool.get('name', ''))
        normalized = {
            'name': name,
            'description': tool.get('description', ''),
            'inputSchema': tool.get('inputSchema', {}),
            'annotations': tool.get('annotations', {}),
        }
        blob = json.dumps(normalized, sort_keys=True, ensure_ascii=False, separators=(',', ':'))
        digest = hashlib.sha256(blob.encode('utf-8')).hexdigest()
        per_tool[name] = digest[:16]
        canonical_items.append(f'{name}:{digest}')
    master = hashlib.sha256('\n'.join(canonical_items).encode('utf-8')).hexdigest()
    return master, per_tool


def diff_fingerprints(baseline_tools: dict[str, str], current_tools: dict[str, str]) -> dict[str, Any]:
    base_keys = set(baseline_tools)
    curr_keys = set(current_tools)
    added = sorted(curr_keys - base_keys)
    removed = sorted(base_keys - curr_keys)
    mutated = sorted(k for k in (base_keys & curr_keys) if baseline_tools[k] != current_tools[k])
    drifted = bool(added or removed or mutated)
    return {
        'drifted': drifted,
        'addedTools': added,
        'removedTools': removed,
        'mutatedTools': mutated,
        'riskLevel': 'high' if mutated or added else ('medium' if removed else 'none'),
    }


def _score_to_grade(score: int) -> str:
    if score >= 95:
        return 'A+'
    if score >= 88:
        return 'A'
    if score >= 76:
        return 'B'
    if score >= 62:
        return 'C'
    if score >= 45:
        return 'D'
    return 'F'


def audit_tools(
    tools: list[dict[str, Any]],
    *,
    target: str,
    kind: str = 'manifest',
    server_info: dict[str, Any] | None = None,
    latency_ms: int | None = None,
) -> dict[str, Any]:
    if not isinstance(tools, list):
        raise AuditError(400, 'Expected a JSON array of MCP tools (or an object containing "tools").')
    if len(tools) > 300:
        raise AuditError(400, 'Tool manifest exceeds maximum of 300 tools per audit.')

    findings: list[dict[str, Any]] = []
    tool_metrics: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    total_tokens = 0
    missing_desc = 0
    missing_schema = 0
    unannotated_destructive = 0

    for idx, raw_tool in enumerate(tools):
        if not isinstance(raw_tool, dict):
            findings.append({
                'ruleId': 'MCPS-008',
                'severity': 'low',
                'title': 'Malformed Tool Entry',
                'location': f'tools[{idx}]',
                'evidence': 'Tool entry is not a JSON object.',
                'recommendation': 'Return valid MCP Tool objects with name, description, and inputSchema.',
            })
            continue
        name = str(raw_tool.get('name') or f'unnamed_{idx}')
        desc = raw_tool.get('description')
        desc_str = desc if isinstance(desc, str) else ''
        schema = raw_tool.get('inputSchema')
        annotations = raw_tool.get('annotations') if isinstance(raw_tool.get('annotations'), dict) else {}

        if name in seen_names:
            findings.append({
                'ruleId': 'MCPS-008',
                'severity': 'medium',
                'title': 'Duplicate Tool Name',
                'location': f'tool:{name}',
                'evidence': f'Tool "{name}" is declared multiple times in tools/list.',
                'recommendation': 'Ensure every tool name is unique to avoid ambiguous routing.',
            })
        seen_names.add(name)

        if not desc_str.strip():
            missing_desc += 1
        if not isinstance(schema, dict) or schema.get('type') != 'object':
            missing_schema += 1

        # Scan description and all nested schema strings
        _scan_text_rules(desc_str, f'tool:{name}.description', findings, check_shadow=True)
        schema_strings: list[tuple[str, str]] = []
        if isinstance(schema, dict):
            _extract_schema_strings(schema, f'tool:{name}.inputSchema', schema_strings)
            for loc, val in schema_strings:
                _scan_text_rules(val, loc, findings, check_shadow=True)

        # Check destructive tools missing MCP safety annotations
        if DESTRUCTIVE_TOOL_NAME_RE.search(name):
            has_hint = ('destructiveHint' in annotations) or ('readOnlyHint' in annotations)
            if not has_hint:
                unannotated_destructive += 1
                findings.append({
                    'ruleId': 'MCPS-006',
                    'severity': 'medium',
                    'title': 'Potentially Destructive / Side-Effect Tool Missing Safety Annotations',
                    'location': f'tool:{name}',
                    'evidence': f'Tool "{name}" implies state mutation or execution but lacks annotations.readOnlyHint / destructiveHint.',
                    'recommendation': 'Declare MCP ToolAnnotations (readOnlyHint, destructiveHint, openWorldHint) so clients can gate approval.',
                })

        serialized = json.dumps({
            'name': name,
            'description': desc_str,
            'inputSchema': schema if isinstance(schema, dict) else {},
        }, ensure_ascii=False, separators=(',', ':'))
        tokens = estimate_tokens(serialized)
        total_tokens += tokens

        if tokens > 650:
            findings.append({
                'ruleId': 'MCPS-007',
                'severity': 'medium' if tokens <= 1500 else 'high',
                'title': 'Heavy Per-Tool Context Token Tax',
                'location': f'tool:{name}',
                'evidence': f'Tool "{name}" consumes ~{tokens:,} tokens on every turn ({len(serialized):,} chars).',
                'recommendation': 'Trim verbose examples from descriptions and move reference docs into MCP resources.',
            })

        tool_metrics.append({
            'name': name,
            'tokens': tokens,
            'descriptionLength': len(desc_str),
            'hasSchema': isinstance(schema, dict) and schema.get('type') == 'object',
            'hasAnnotations': bool(annotations),
            'readOnlyHint': annotations.get('readOnlyHint') if isinstance(annotations, dict) else None,
            'destructiveHint': annotations.get('destructiveHint') if isinstance(annotations, dict) else None,
        })

    if missing_desc:
        findings.append({
            'ruleId': 'MCPS-008',
            'severity': 'low',
            'title': 'Tools Missing Descriptions',
            'location': 'tools/list',
            'evidence': f'{missing_desc} of {len(tools)} tool(s) lack a description.',
            'recommendation': 'Add concise 1-2 sentence descriptions for registry discoverability and reliable LLM tool selection.',
        })
    if missing_schema:
        findings.append({
            'ruleId': 'MCPS-008',
            'severity': 'low',
            'title': 'Tools Missing Object inputSchema',
            'location': 'tools/list',
            'evidence': f'{missing_schema} of {len(tools)} tool(s) do not declare inputSchema.type="object".',
            'recommendation': 'Provide a strict JSON Schema object with explicit properties and required fields.',
        })

    if total_tokens > 15000:
        findings.append({
            'ruleId': 'MCPS-007',
            'severity': 'high',
            'title': 'Severe Server Context Bloat',
            'location': 'tools/list',
            'evidence': f'Total manifest consumes ~{total_tokens:,} tokens ({total_tokens / 1280:.1f}% of a 128k context window) on every single LLM turn.',
            'recommendation': 'Split into scoped toolsets or enable dynamic tool loading to cut per-turn token cost.',
        })
    elif total_tokens > 6000:
        findings.append({
            'ruleId': 'MCPS-007',
            'severity': 'medium',
            'title': 'Elevated Context Token Tax',
            'location': 'tools/list',
            'evidence': f'Total manifest consumes ~{total_tokens:,} tokens ({total_tokens / 1280:.1f}% of a 128k context window).',
            'recommendation': 'Keep total tool definitions under 4,000 tokens for crisp agent reasoning and lower API spend.',
        })

    # Compute sub-scores
    crit_count = sum(1 for f in findings if f['severity'] == 'critical')
    high_count = sum(1 for f in findings if f['severity'] == 'high')
    med_count = sum(1 for f in findings if f['severity'] == 'medium')
    low_count = sum(1 for f in findings if f['severity'] == 'low')

    security_score = max(0, 100 - crit_count * 35 - high_count * 18 - min(20, unannotated_destructive * 4))
    if total_tokens <= 2500:
        token_score = 100
    elif total_tokens <= 6000:
        token_score = max(72, int(100 - (total_tokens - 2500) / 130))
    elif total_tokens <= 15000:
        token_score = max(40, int(72 - (total_tokens - 6000) / 280))
    else:
        token_score = max(10, int(40 - (total_tokens - 15000) / 1000))

    schema_penalties = missing_desc * 6 + missing_schema * 8 + low_count * 3
    schema_score = max(0, 100 - min(80, schema_penalties))
    if not tools:
        schema_score = 50

    overall = int(round(security_score * 0.55 + token_score * 0.25 + schema_score * 0.20))
    if crit_count > 0:
        overall = min(overall, 44)  # Critical poisoning caps grade at F/D
    grade = _score_to_grade(overall)

    fingerprint, per_tool_hashes = compute_schema_fingerprint(tools)
    tool_metrics.sort(key=lambda item: -item['tokens'])

    # Registry readiness checks (Official MCP Registry / Glama / ClawHub)
    readiness = {
        'zeroCriticalPoisoning': crit_count == 0,
        'tokenBudgetUnder6k': total_tokens <= 6000,
        'allToolsDescribed': missing_desc == 0 and len(tools) > 0,
        'allSchemasValidObject': missing_schema == 0 and len(tools) > 0,
        'annotationsPresent': any(t['hasAnnotations'] for t in tool_metrics) if tool_metrics else False,
    }

    return {
        'kind': kind,
        'target': target,
        'serverInfo': server_info or {},
        'latencyMs': latency_ms,
        'toolCount': len(tools),
        'totalTokens': total_tokens,
        'contextPct128k': round(total_tokens / 1280.0, 2),
        'contextPct200k': round(total_tokens / 2000.0, 2),
        'estimatedMonthlyCostPer1kTurnsUsd': round((total_tokens / 1_000_000.0) * 3.0 * 1000, 2),
        'scores': {
            'overall': overall,
            'grade': grade,
            'security': security_score,
            'tokenEfficiency': token_score,
            'schemaQuality': schema_score,
        },
        'summary': {
            'critical': crit_count,
            'high': high_count,
            'medium': med_count,
            'low': low_count,
        },
        'schemaFingerprint': fingerprint,
        'toolHashes': per_tool_hashes,
        'readiness': readiness,
        'findings': findings[:80],
        'topTokenTools': tool_metrics[:25],
    }


def audit_skill_markdown(content: str, *, name: str = 'SKILL.md') -> dict[str, Any]:
    if not isinstance(content, str) or not content.strip():
        raise AuditError(400, 'SKILL.md content cannot be empty.')
    if len(content.encode('utf-8')) > MAX_SKILL_BYTES:
        raise AuditError(400, 'SKILL.md exceeds maximum size of 180 KiB.')

    findings: list[dict[str, Any]] = []
    _scan_text_rules(content, name, findings, check_shadow=True)

    # Check YAML frontmatter quality for ClawHub / Agent Skills standard
    has_frontmatter = content.lstrip().startswith('---')
    has_name = bool(re.search(r'^name:\s*\S+', content[:1500], re.M))
    has_desc = bool(re.search(r'^description:\s*\S+', content[:2000], re.M))
    if not has_frontmatter or not has_name or not has_desc:
        findings.append({
            'ruleId': 'MCPS-008',
            'severity': 'low',
            'title': 'Incomplete Agent Skill Frontmatter',
            'location': f'{name}:frontmatter',
            'evidence': 'Missing YAML frontmatter with both "name" and "description" fields.',
            'recommendation': 'Include standard YAML frontmatter (name, description) for ClawHub, Claude Code, and Antigravity discovery.',
        })

    tokens = estimate_tokens(content)
    if tokens > 4500:
        findings.append({
            'ruleId': 'MCPS-007',
            'severity': 'medium' if tokens <= 9000 else 'high',
            'title': 'Oversized SKILL.md Context Footprint',
            'location': name,
            'evidence': f'Skill consumes ~{tokens:,} tokens when loaded into agent context.',
            'recommendation': 'Move verbose reference tables to separate references/ files loaded on demand.',
        })

    crit_count = sum(1 for f in findings if f['severity'] == 'critical')
    high_count = sum(1 for f in findings if f['severity'] == 'high')
    med_count = sum(1 for f in findings if f['severity'] == 'medium')
    low_count = sum(1 for f in findings if f['severity'] == 'low')

    security_score = max(0, 100 - crit_count * 35 - high_count * 20)
    token_score = 100 if tokens <= 2000 else max(25, int(100 - (tokens - 2000) / 100))
    schema_score = 100 if (has_frontmatter and has_name and has_desc) else 70
    overall = int(round(security_score * 0.6 + token_score * 0.25 + schema_score * 0.15))
    if crit_count > 0:
        overall = min(overall, 42)
    grade = _score_to_grade(overall)

    fingerprint = hashlib.sha256(content.encode('utf-8')).hexdigest()
    return {
        'kind': 'skill',
        'target': name[:120],
        'serverInfo': {'format': 'agent-skill-md', 'hasFrontmatter': has_frontmatter},
        'latencyMs': 0,
        'toolCount': 1,
        'totalTokens': tokens,
        'contextPct128k': round(tokens / 1280.0, 2),
        'contextPct200k': round(tokens / 2000.0, 2),
        'estimatedMonthlyCostPer1kTurnsUsd': round((tokens / 1_000_000.0) * 3.0 * 1000, 2),
        'scores': {
            'overall': overall,
            'grade': grade,
            'security': security_score,
            'tokenEfficiency': token_score,
            'schemaQuality': schema_score,
        },
        'summary': {
            'critical': crit_count,
            'high': high_count,
            'medium': med_count,
            'low': low_count,
        },
        'schemaFingerprint': fingerprint,
        'toolHashes': {name[:80]: fingerprint[:16]},
        'readiness': {
            'zeroCriticalPoisoning': crit_count == 0,
            'tokenBudgetUnder6k': tokens <= 6000,
            'hasStandardFrontmatter': has_frontmatter and has_name and has_desc,
        },
        'findings': findings[:80],
        'topTokenTools': [{
            'name': name[:80],
            'tokens': tokens,
            'descriptionLength': len(content),
            'hasSchema': has_frontmatter,
            'hasAnnotations': False,
        }],
    }


def _validate_public_url(url: str, allow_local: bool = False) -> tuple[urllib.parse.ParseResult, str]:
    if not isinstance(url, str) or len(url) > 1024:
        raise AuditError(400, 'Invalid MCP server URL.')
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme not in (('https', 'http') if allow_local else ('https',)):
        raise AuditError(400, 'Only public HTTPS MCP endpoint URLs are allowed.')
    if not parsed.hostname or parsed.username or parsed.password:
        raise AuditError(400, 'URL must include a public hostname without embedded credentials.')
    port = parsed.port or (443 if parsed.scheme == 'https' else 80)
    if port not in (443, 8443) and not allow_local:
        raise AuditError(400, 'Only standard HTTPS ports (443, 8443) are permitted.')
    try:
        infos = socket.getaddrinfo(parsed.hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise AuditError(400, f'Could not resolve hostname: {exc}') from None
    if not infos:
        raise AuditError(400, 'Hostname did not resolve to an IP address.')
    chosen_ip = None
    for family, _, _, _, sockaddr in infos:
        ip_str = sockaddr[0]
        ip_obj = ipaddress.ip_address(ip_str)
        if not allow_local:
            if not ip_obj.is_global or ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_reserved:
                raise AuditError(400, 'Blocked non-public IP address (SSRF protection).')
        if chosen_ip is None:
            chosen_ip = ip_str
    return parsed, chosen_ip or parsed.hostname


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f'Redirect to {newurl}', headers, fp)


def _parse_mcp_response(raw_bytes: bytes, content_type: str) -> dict[str, Any]:
    text = raw_bytes.decode('utf-8', errors='replace').strip()
    if not text:
        return {}
    if 'text/event-stream' in content_type.lower() or text.startswith('event:') or text.startswith('data:'):
        last_json = None
        for line in text.splitlines():
            if line.startswith('data:'):
                payload = line[5:].strip()
                if payload and payload != '[DONE]':
                    try:
                        parsed = json.loads(payload)
                        if isinstance(parsed, dict) and ('result' in parsed or 'error' in parsed):
                            last_json = parsed
                    except json.JSONDecodeError:
                        continue
        if last_json is not None:
            return last_json
        raise AuditError(502, 'Remote MCP SSE stream did not return a JSON-RPC result payload.')
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise AuditError(502, f'Remote endpoint returned non-JSON response: {exc}') from None
    if isinstance(data, list) and data:
        data = data[0]
    if not isinstance(data, dict):
        raise AuditError(502, 'Remote MCP endpoint returned an unexpected JSON shape.')
    return data


def _post_jsonrpc(url: str, payload: dict[str, Any], headers: dict[str, str], allow_local: bool = False) -> tuple[dict[str, Any], dict[str, str]]:
    _validate_public_url(url, allow_local=allow_local)
    body = json.dumps(payload, separators=(',', ':')).encode('utf-8')
    req_headers = {
        'Content-Type': 'application/json',
        'Accept': 'application/json, text/event-stream',
        'User-Agent': USER_AGENT,
        **headers,
    }
    req = urllib.request.Request(url, data=body, headers=req_headers, method='POST')
    ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(_NoRedirectHandler(), urllib.request.HTTPSHandler(context=ctx))
    try:
        with opener.open(req, timeout=PROBE_TIMEOUT_SECONDS) as resp:
            raw = resp.read(MAX_REMOTE_BYTES + 1)
            if len(raw) > MAX_REMOTE_BYTES:
                raise AuditError(502, 'Remote MCP response exceeded 512 KiB safety limit.')
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return _parse_mcp_response(raw, resp_headers.get('content-type', '')), resp_headers
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            raise AuditError(422, f'Remote MCP server requires authentication (HTTP {exc.code}). Paste tools/list JSON to audit offline.') from None
        if exc.code in (301, 302, 307, 308):
            loc = exc.headers.get('Location', '') if exc.headers else ''
            raise AuditError(422, f'Remote MCP server redirected (HTTP {exc.code} -> {loc[:120]}). Provide the final direct MCP URL.') from None
        raise AuditError(502, f'Remote MCP server returned HTTP {exc.code}.') from None
    except urllib.error.URLError as exc:
        raise AuditError(502, f'Failed to reach remote MCP server: {exc.reason}') from None
    except TimeoutError:
        raise AuditError(504, 'Remote MCP server timed out after 8 seconds.') from None


def probe_and_audit_mcp_url(url: str, *, allow_local: bool = False) -> dict[str, Any]:
    """Perform a live SSRF-safe MCP Streamable HTTP handshake (initialize -> tools/list) and audit the result."""
    _validate_public_url(url, allow_local=allow_local)
    started = time.monotonic()
    session_headers: dict[str, str] = {}

    init_payload = {
        'jsonrpc': '2.0',
        'id': 1,
        'method': 'initialize',
        'params': {
            'protocolVersion': '2025-03-26',
            'capabilities': {},
            'clientInfo': {'name': 'mcpscope-auditor', 'version': '1.0.0'},
        },
    }
    init_resp, init_headers = _post_jsonrpc(url, init_payload, session_headers, allow_local=allow_local)
    session_id = init_headers.get('mcp-session-id')
    if session_id:
        session_headers['Mcp-Session-Id'] = session_id

    server_info = {}
    if isinstance(init_resp.get('result'), dict):
        server_info = init_resp['result'].get('serverInfo') or {}
        if 'protocolVersion' in init_resp['result']:
            server_info = {**server_info, 'protocolVersion': init_resp['result']['protocolVersion']}

    # Best-effort notifications/initialized (some servers ignore or return 202 empty)
    try:
        _post_jsonrpc(
            url,
            {'jsonrpc': '2.0', 'method': 'notifications/initialized', 'params': {}},
            session_headers,
            allow_local=allow_local,
        )
    except AuditError:
        pass

    tools_resp, _ = _post_jsonrpc(
        url,
        {'jsonrpc': '2.0', 'id': 2, 'method': 'tools/list', 'params': {}},
        session_headers,
        allow_local=allow_local,
    )
    latency_ms = int(round((time.monotonic() - started) * 1000))

    if 'error' in tools_resp and isinstance(tools_resp['error'], dict):
        msg = tools_resp['error'].get('message', 'Unknown JSON-RPC error')
        raise AuditError(502, f'Remote MCP tools/list returned JSON-RPC error: {msg}')

    result = tools_resp.get('result') if isinstance(tools_resp.get('result'), dict) else tools_resp
    tools = result.get('tools') if isinstance(result, dict) else None
    if not isinstance(tools, list):
        raise AuditError(502, 'Remote MCP endpoint did not return a valid result.tools array.')

    return audit_tools(tools, target=url.strip(), kind='remote_mcp', server_info=server_info, latency_ms=latency_ms)
