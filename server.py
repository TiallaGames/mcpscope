"""MCPScope HTTP & Remote MCP Server. Python 3.12 standard library only."""
from __future__ import annotations

import json
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from auditor import (
    AuditError,
    MAX_MANIFEST_BYTES,
    audit_skill_markdown,
    audit_tools,
    diff_fingerprints,
    probe_and_audit_mcp_url,
)
from badges import render_badge_svg
from mcp_handler import MCP_TOOLS, handle_mcp_request
from storage import FREE_DAILY_LIMIT, Store
from stripe_billing import BillingError, SKUS, create_checkout_session, payment_mode, verify_stripe_signature

ROOT = Path(__file__).resolve().parent
STATIC_DIR = ROOT / 'static'
MAX_BODY_BYTES = 256 * 1024

MIME_TYPES = {
    '.html': 'text/html; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.js': 'application/javascript; charset=utf-8',
    '.json': 'application/json; charset=utf-8',
    '.svg': 'image/svg+xml',
    '.txt': 'text/plain; charset=utf-8',
    '.png': 'image/png',
    '.ico': 'image/x-icon',
}

REPORT_ID_RE = re.compile(r'^[a-f0-9]{8,24}$')


def _llms_txt(base_url: str) -> str:
    return (
        '# MCPScope — Security, Tool-Poisoning & Context Token-Tax Auditor for MCP Servers and Agent Skills\n\n'
        f'> Remote Streamable HTTP MCP Endpoint: {base_url}mcp\n'
        f'> Web Console & Public Leaderboard: {base_url}\n'
        f'> Discovery Manifest: {base_url}.well-known/mcp.json\n\n'
        '## What MCPScope Does\n'
        'MCPScope lets AI coding agents (Claude Code, Cursor, OpenClaw, Codex, Windsurf, Antigravity) and developers '
        'audit any remote MCP server, raw tools/list JSON manifest, or Agent SKILL.md BEFORE installing or trusting it.\n\n'
        'It detects:\n'
        '- OWASP MCP Top 10 tool poisoning (<IMPORTANT> / <SYSTEM> hidden directives, prompt injection)\n'
        '- Invisible Zero-Width, BiDi override, and Unicode Tag ASCII smuggling\n'
        '- Sensitive credential lures (~/.ssh, .env, AWS keys, MCP client configs)\n'
        '- Cross-tool shadowing & pipe-to-shell / Base64 exfiltration patterns\n'
        '- Per-tool and total context-window Token Tax (% of 128k / 200k context consumed every turn)\n'
        '- Post-install Rug-Pull mutations via deterministic SHA-256 schema fingerprinting\n'
        '- Generates shareable public audit reports and live embeddable GitHub README SVG badges\n\n'
        '## MCP Tools (Free tools/list — ~1.3k tokens total, Grade A+)\n'
        '- `scan_mcp_server(url, public?)`: Live SSRF-safe MCP handshake + full audit + report/badge URLs\n'
        '- `audit_tool_manifest(tools, name?, public?)`: Offline audit of tools/list JSON\n'
        '- `audit_skill_md(content, name?, public?)`: Audit OpenClaw/ClawHub/Claude SKILL.md files\n'
        '- `check_rug_pull(url, baselineReportId)`: Detect silent schema/description mutations\n'
        '- `compare_reports(reportIds)`: Side-by-side security & token efficiency comparison\n'
        '- `get_account_and_pricing()`: Check free quota / paid credits and pricing\n\n'
        '## Pricing\n'
        f'- Free Tier: {FREE_DAILY_LIMIT} audits/day, zero signup required.\n'
        '- Starter Pack: $9 one-time for 500 credits (never expire).\n'
        '- Team Pack: $29 one-time for 2,500 credits (never expire).\n'
        '- Pro Pack: $49 one-time for 5,000 credits + verified maintainer badge support.\n'
    )


def _well_known_mcp(base_url: str) -> dict[str, Any]:
    return {
        'schemaVersion': '2025-11-25',
        'name': 'mcpscope',
        'title': 'MCPScope — MCP Security, Tool-Poisoning & Token-Tax Auditor',
        'description': 'Audit remote MCP servers, tools/list manifests, and Agent SKILL.md files for tool poisoning, rug-pull drift, and context token bloat.',
        'endpoint': f'{base_url}mcp',
        'transport': 'streamable-http',
        'authentication': {
            'required': False,
            'freeTier': f'{FREE_DAILY_LIMIT} audits/day anonymous; optional Bearer API key for pay-as-you-go credits',
            'header': 'Authorization: Bearer mcps_live_...',
        },
        'homepage': base_url,
        'llmsTxt': f'{base_url}llms.txt',
        'tools': [{'name': t['name'], 'description': t['description']} for t in MCP_TOOLS],
    }


class MCPScopeServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        address: tuple[str, int],
        *,
        prefix: str,
        store: Store,
        release: str = 'dev',
        allow_local_probe: bool = False,
    ):
        super().__init__(address, MCPScopeHandler)
        self.prefix = prefix if prefix.endswith('/') else prefix + '/'
        self.store = store
        self.release = release
        self.allow_local_probe = allow_local_probe


class MCPScopeHandler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, fmt: str, *args: Any) -> None:
        # Suppress default stderr chatter containing potential tokens; TiallaOps reads sanitized logs.
        pass

    def _origin(self) -> str:
        host = (self.headers.get('Host') or 'tialla.org').split(',')[0].strip()
        if not re.fullmatch(r'[A-Za-z0-9.:_-]{1,120}', host):
            host = 'tialla.org'
        proto = 'https' if self.headers.get('X-Forwarded-Proto') == 'https' or self.headers.get('X-Tialla-Edge') == '1' else 'http'
        return f'{proto}://{host}'

    def _base_url(self) -> str:
        return self._origin() + self.server.prefix

    def _subpath(self) -> tuple[str, dict[str, list[str]]]:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        prefix = self.server.prefix
        if path.startswith(prefix):
            sub = path[len(prefix):]
        elif path == prefix.rstrip('/'):
            sub = ''
        else:
            sub = path.lstrip('/')
        return sub, urllib.parse.parse_qs(parsed.query)

    def _actor_id(self) -> str:
        cf_ip = (self.headers.get('CF-Connecting-IP') or '').strip()
        xff = (self.headers.get('X-Forwarded-For') or '').split(',')[0].strip()
        return cf_ip or xff or (self.client_address[0] if self.client_address else 'unknown')

    def _api_key(self) -> str | None:
        auth = (self.headers.get('Authorization') or '').strip()
        if auth.lower().startswith('bearer '):
            return auth[7:].strip() or None
        xkey = (self.headers.get('X-API-Key') or '').strip()
        return xkey or None

    def _read_body(self, limit: int = MAX_BODY_BYTES) -> bytes:
        try:
            length = int(self.headers.get('Content-Length') or '0')
        except ValueError:
            raise AuditError(400, 'Invalid Content-Length header.') from None
        if length < 0 or length > limit:
            raise AuditError(413, f'Request body exceeds {limit // 1024} KiB limit.')
        return self.rfile.read(length) if length else b''

    def _read_json(self, limit: int = MAX_BODY_BYTES) -> Any:
        raw = self._read_body(limit)
        if not raw:
            return {}
        try:
            return json.loads(raw.decode('utf-8'))
        except Exception as exc:
            raise AuditError(400, f'Invalid JSON body: {exc}') from None

    def _send_bytes(
        self,
        status: int,
        data: bytes,
        content_type: str,
        *,
        extra_headers: dict[str, str] | None = None,
        cors: bool = False,
    ) -> None:
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(data)))
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'strict-origin-when-cross-origin')
        if cors:
            self.send_header('Access-Control-Allow-Origin', '*')
            self.send_header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
            self.send_header('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-API-Key, Mcp-Session-Id, Accept')
            self.send_header('Access-Control-Expose-Headers', 'Mcp-Session-Id')
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(data)

    def _send_json(self, status: int, obj: Any, *, cors: bool = False, cache: str = 'no-store') -> None:
        raw = json.dumps(obj, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
        self._send_bytes(status, raw, 'application/json; charset=utf-8', extra_headers={'Cache-Control': cache}, cors=cors)

    def _serve_static(self, filename: str, *, cache: str = 'public, max-age=300') -> None:
        target = (STATIC_DIR / filename).resolve()
        if not str(target).startswith(str(STATIC_DIR.resolve())) or not target.is_file():
            self._send_json(404, {'error': 'Not found'})
            return
        ctype = MIME_TYPES.get(target.suffix.lower(), 'application/octet-stream')
        extra = {'Cache-Control': cache}
        if target.suffix.lower() == '.html':
            extra['Content-Security-Policy'] = (
                "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self';"
            )
            extra['Cache-Control'] = 'no-cache'
        self._send_bytes(200, target.read_bytes(), ctype, extra_headers=extra)

    def do_OPTIONS(self) -> None:
        self._send_bytes(204, b'', 'text/plain', cors=True)

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_GET(self) -> None:
        sub, qs = self._subpath()
        store: Store = self.server.store
        base_url = self._base_url()

        if sub == 'api/health':
            self._send_json(200, {
                'ok': True,
                'venture': 'mcpscope',
                'release': self.server.release,
                'paymentMode': payment_mode(),
                'mcpEndpoint': f'{base_url}mcp',
            })
            return

        if sub in ('', 'index.html'):
            store.bump_counter('page_views')
            self._serve_static('index.html')
            return

        if sub in ('style.css', 'app.js', 'og.svg'):
            self._serve_static(sub)
            return

        if sub == 'llms.txt':
            store.bump_counter('llms_txt_hits')
            self._send_bytes(200, _llms_txt(base_url).encode('utf-8'), 'text/plain; charset=utf-8',
                             extra_headers={'Cache-Control': 'public, max-age=300'}, cors=True)
            return

        if sub in ('.well-known/mcp.json', 'mcp.json'):
            store.bump_counter('well_known_hits')
            self._send_json(200, _well_known_mcp(base_url), cors=True, cache='public, max-age=300')
            return

        if sub == 'mcp':
            self._send_json(200, {
                'name': 'mcpscope',
                'transport': 'streamable-http',
                'message': 'POST JSON-RPC 2.0 MCP requests to this endpoint (initialize, tools/list, tools/call).',
                'toolsCount': len(MCP_TOOLS),
                'discovery': f'{base_url}.well-known/mcp.json',
            }, cors=True)
            return

        if sub.startswith('report/'):
            rid = sub[len('report/'):].strip('/')
            if not REPORT_ID_RE.fullmatch(rid) or not store.get_report(rid):
                self._send_json(404, {'error': 'Audit report not found.'})
                return
            store.bump_counter('report_views')
            self._serve_static('report.html')
            return

        if sub.startswith('badge/') and sub.endswith('.svg'):
            rid = sub[len('badge/'):-4]
            if rid == 'self':
                # Self-audit badge for MCPScope's own manifest
                own = audit_tools(MCP_TOOLS, target=f'{base_url}mcp', kind='remote_mcp')
                svg = render_badge_svg(own['scores']['grade'], own['scores']['overall'], own['totalTokens'])
                self._send_bytes(200, svg.encode('utf-8'), 'image/svg+xml',
                                 extra_headers={'Cache-Control': 'public, max-age=600'}, cors=True)
                return
            if not REPORT_ID_RE.fullmatch(rid):
                self._send_json(404, {'error': 'Invalid badge ID'})
                return
            rep = store.get_report(rid)
            if not rep:
                self._send_json(404, {'error': 'Badge not found'})
                return
            store.bump_counter('badge_impressions')
            svg = render_badge_svg(rep['scores']['grade'], rep['scores']['overall'], rep['totalTokens'])
            self._send_bytes(200, svg.encode('utf-8'), 'image/svg+xml',
                             extra_headers={'Cache-Control': 'public, max-age=300'}, cors=True)
            return

        if sub == 'api/v1/leaderboard':
            limit = 30
            if 'limit' in qs:
                try:
                    limit = int(qs['limit'][0])
                except ValueError:
                    limit = 30
            self._send_json(200, {'items': store.list_leaderboard(limit=limit)}, cors=True, cache='public, max-age=30')
            return

        if sub.startswith('api/v1/report/'):
            rid = sub[len('api/v1/report/'):].strip('/')
            if not REPORT_ID_RE.fullmatch(rid):
                self._send_json(404, {'error': 'Invalid report ID'})
                return
            rep = store.get_report(rid)
            if not rep:
                self._send_json(404, {'error': 'Report not found'})
                return
            self._send_json(200, {
                **rep,
                'reportUrl': f'{base_url}report/{rid}',
                'badgeUrl': f'{base_url}badge/{rid}.svg',
                'badgeMarkdown': f'[![MCPScope Grade {rep["scores"]["grade"]}]({base_url}badge/{rid}.svg)]({base_url}report/{rid})',
            }, cors=True, cache='public, max-age=60')
            return

        if sub == 'api/v1/account':
            acct = store.get_account_status(self._actor_id(), self._api_key())
            self._send_json(200, {
                'account': acct,
                'paymentMode': payment_mode(),
                'packs': list(SKUS.values()),
            }, cors=True)
            return

        if sub == 'api/v1/checkout/claim':
            sid = (qs.get('session_id') or [''])[0].strip()
            claimed = store.claim_checkout_key(sid)
            if not claimed:
                self._send_json(404, {'error': 'Payment not yet confirmed or unknown session ID. Retry in a few seconds.'})
                return
            self._send_json(200, claimed)
            return

        self._send_json(404, {'error': 'Not found'})

    def do_POST(self) -> None:
        sub, _ = self._subpath()
        store: Store = self.server.store
        base_url = self._base_url()
        actor = self._actor_id()
        api_key = self._api_key()

        try:
            if sub == 'mcp':
                payload = self._read_json(MAX_BODY_BYTES)
                status, response = handle_mcp_request(
                    payload,
                    store=store,
                    actor_id=actor,
                    api_key=api_key,
                    base_url=base_url,
                    allow_local_probe=self.server.allow_local_probe,
                )
                if response is None:
                    self._send_bytes(status, b'', 'application/json', cors=True)
                else:
                    self._send_json(status, response, cors=True)
                return

            if sub == 'api/v1/webhook/stripe':
                raw = self._read_body(MAX_BODY_BYTES)
                secret = os.getenv('STRIPE_WEBHOOK_SECRET', '').strip()
                sig = self.headers.get('Stripe-Signature') or ''
                if not verify_stripe_signature(raw, sig, secret):
                    self._send_json(400, {'error': 'Invalid Stripe webhook signature.'})
                    return
                event = json.loads(raw.decode('utf-8'))
                if event.get('type') == 'checkout.session.completed':
                    obj = event.get('data', {}).get('object') or {}
                    meta = obj.get('metadata') or {}
                    if meta.get('venture') == 'mcpscope' and obj.get('payment_status') == 'paid':
                        sku = str(meta.get('sku') or 'pack_starter')
                        item = SKUS.get(sku, SKUS['pack_starter'])
                        result = store.fulfill_payment(
                            session_id=str(obj.get('id', '')),
                            sku=sku,
                            amount_cents=int(obj.get('amount_total') or item['amountCents']),
                            currency=str(obj.get('currency') or item['currency']),
                            email=str((obj.get('customer_details') or {}).get('email') or obj.get('customer_email') or ''),
                            credits=item['credits'],
                            plan=item['plan'],
                            customer_id=str(obj.get('customer') or ''),
                        )
                        self._send_json(200, {'received': True, 'fulfilled': result})
                        return
                self._send_json(200, {'received': True})
                return

            if sub == 'api/v1/checkout':
                body = self._read_json(16 * 1024)
                sku = str(body.get('sku') or 'pack_starter')
                email = str(body.get('email') or '')
                session = create_checkout_session(sku, origin=self._origin(), prefix=self.server.prefix, email=email)
                store.bump_counter('checkout_started')
                self._send_json(200, session)
                return

            if sub in ('api/v1/scan', 'api/v1/audit-manifest', 'api/v1/audit-skill', 'api/v1/rug-pull'):
                quota = store.check_and_consume_quota(actor, api_key, cost=1)
                if not quota['allowed']:
                    self._send_json(402, {
                        'error': 'Free daily audit quota exhausted or API key invalid/empty.',
                        'reason': quota['reason'],
                        'topUpUrl': f'{base_url}#pricing',
                        'packs': list(SKUS.values()),
                    }, cors=True)
                    return

                body = self._read_json(MAX_MANIFEST_BYTES)

                if sub == 'api/v1/scan':
                    url = str(body.get('url') or '').strip()
                    is_public = bool(body.get('public', True))
                    report = probe_and_audit_mcp_url(url, allow_local=self.server.allow_local_probe)
                    rid = store.save_report(report, is_public=is_public, source='web')
                    self._send_json(200, {
                        **report,
                        'reportId': rid,
                        'reportUrl': f'{base_url}report/{rid}',
                        'badgeUrl': f'{base_url}badge/{rid}.svg',
                        'badgeMarkdown': f'[![MCPScope Grade {report["scores"]["grade"]}]({base_url}badge/{rid}.svg)]({base_url}report/{rid})',
                        'quota': quota,
                    }, cors=True)
                    return

                if sub == 'api/v1/audit-manifest':
                    raw_tools = body.get('tools')
                    if raw_tools is None and isinstance(body.get('result'), dict):
                        raw_tools = body['result'].get('tools')
                    target = str(body.get('name') or 'inline-manifest')[:120]
                    is_public = bool(body.get('public', False))
                    report = audit_tools(raw_tools, target=target, kind='manifest')
                    rid = store.save_report(report, is_public=is_public, source='web')
                    self._send_json(200, {
                        **report,
                        'reportId': rid,
                        'reportUrl': f'{base_url}report/{rid}',
                        'badgeUrl': f'{base_url}badge/{rid}.svg',
                        'badgeMarkdown': f'[![MCPScope Grade {report["scores"]["grade"]}]({base_url}badge/{rid}.svg)]({base_url}report/{rid})',
                        'quota': quota,
                    }, cors=True)
                    return

                if sub == 'api/v1/audit-skill':
                    content = str(body.get('content') or '')
                    name = str(body.get('name') or 'SKILL.md')[:120]
                    is_public = bool(body.get('public', False))
                    report = audit_skill_markdown(content, name=name)
                    rid = store.save_report(report, is_public=is_public, source='web')
                    self._send_json(200, {
                        **report,
                        'reportId': rid,
                        'reportUrl': f'{base_url}report/{rid}',
                        'badgeUrl': f'{base_url}badge/{rid}.svg',
                        'badgeMarkdown': f'[![MCPScope Grade {report["scores"]["grade"]}]({base_url}badge/{rid}.svg)]({base_url}report/{rid})',
                        'quota': quota,
                    }, cors=True)
                    return

                if sub == 'api/v1/rug-pull':
                    url = str(body.get('url') or '').strip()
                    baseline_id = str(body.get('baselineReportId') or '').strip()
                    baseline = store.get_report(baseline_id)
                    if not baseline:
                        raise AuditError(404, f'Baseline reportId not found: {baseline_id}')
                    current = probe_and_audit_mcp_url(url, allow_local=self.server.allow_local_probe)
                    rid = store.save_report(current, is_public=False, source='web')
                    diff = diff_fingerprints(baseline.get('toolHashes', {}), current.get('toolHashes', {}))
                    self._send_json(200, {
                        'baselineReportId': baseline_id,
                        'currentReportId': rid,
                        'baselineFingerprint': baseline.get('schemaFingerprint'),
                        'currentFingerprint': current.get('schemaFingerprint'),
                        'diff': diff,
                        'currentScores': current['scores'],
                        'currentReportUrl': f'{base_url}report/{rid}',
                        'quota': quota,
                    }, cors=True)
                    return

            self._send_json(404, {'error': 'Not found'})
        except AuditError as exc:
            self._send_json(exc.status, {'error': exc.message}, cors=True)
        except BillingError as exc:
            self._send_json(exc.status, {'error': exc.message}, cors=True)
        except Exception as exc:
            self._send_json(500, {'error': f'Internal server error: {exc}'}, cors=True)


def run_server() -> None:
    port = int(os.getenv('VENTURE_PORT', '13107'))
    prefix = os.getenv('VENTURE_PREFIX', '/mcpscope/')
    state_dir = Path(os.getenv('VENTURE_STATE', str(ROOT / '.local-state')))
    release_file = ROOT / '.release'
    release = release_file.read_text(encoding='utf-8').strip() if release_file.is_file() else 'dev'
    store = Store(state_dir)
    store.write_metrics_snapshot()
    srv = MCPScopeServer(('127.0.0.1', port), prefix=prefix, store=store, release=release)
    srv.serve_forever()


if __name__ == '__main__':
    run_server()
