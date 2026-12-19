"""Stripe Checkout & webhook fulfillment using Python stdlib only."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

SKUS = {
    'pack_starter': {
        'sku': 'pack_starter',
        'name': 'MCPScope Starter Credits (500 Audits)',
        'description': '500 pay-as-you-go API / MCP audits, CI scans, rug-pull diffs, and verified SVG badges. Credits never expire.',
        'amountCents': 900,
        'currency': 'usd',
        'credits': 500,
        'plan': 'payg',
        'mode': 'payment',
    },
    'pack_team': {
        'sku': 'pack_team',
        'name': 'MCPScope Team Credits (2,500 Audits)',
        'description': '2,500 pay-as-you-go API / MCP audits for CI pipelines, agent fleets, and registry maintainers. Credits never expire.',
        'amountCents': 2900,
        'currency': 'usd',
        'credits': 2500,
        'plan': 'payg_team',
        'mode': 'payment',
    },
    'pro_monitor': {
        'sku': 'pro_monitor',
        'name': 'MCPScope Pro Pack (5,000 Audits + Priority Support)',
        'description': '5,000 deep audits + maintainer verification badge support for published MCP servers.',
        'amountCents': 4900,
        'currency': 'usd',
        'credits': 5000,
        'plan': 'pro',
        'mode': 'payment',
    },
}


class BillingError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def payment_mode() -> str:
    mode = os.getenv('PAYMENT_MODE', 'preview').strip().lower()
    if mode == 'live' and os.getenv('STRIPE_API_KEY', '').strip() and os.getenv('STRIPE_WEBHOOK_SECRET', '').strip():
        return 'live'
    if mode == 'test' and os.getenv('STRIPE_API_KEY', '').strip():
        return 'test'
    return 'preview'


def create_checkout_session(sku_id: str, *, origin: str, prefix: str, email: str = '') -> dict[str, Any]:
    item = SKUS.get(sku_id)
    if not item:
        raise BillingError(400, f'Unknown credit pack: {sku_id}')
    mode = payment_mode()
    if mode == 'preview':
        raise BillingError(503, 'Stripe live checkout is awaiting merchant key activation. Free tier (15 audits/day) is active right now.')
    api_key = os.getenv('STRIPE_API_KEY', '').strip()
    success_url = f'{origin}{prefix}?checkout=success&session_id={{CHECKOUT_SESSION_ID}}'
    cancel_url = f'{origin}{prefix}?checkout=cancelled'

    form = {
        'mode': item['mode'],
        'success_url': success_url,
        'cancel_url': cancel_url,
        'line_items[0][quantity]': '1',
        'line_items[0][price_data][currency]': item['currency'],
        'line_items[0][price_data][unit_amount]': str(item['amountCents']),
        'line_items[0][price_data][product_data][name]': item['name'],
        'line_items[0][price_data][product_data][description]': item['description'],
        'metadata[venture]': 'mcpscope',
        'metadata[sku]': item['sku'],
        'metadata[credits]': str(item['credits']),
        'metadata[plan]': item['plan'],
    }
    if email and '@' in email:
        form['customer_email'] = email.strip()[:160]

    data = urllib.parse.urlencode(form).encode('utf-8')
    req = urllib.request.Request(
        'https://api.stripe.com/v1/checkout/sessions',
        data=data,
        headers={
            'Authorization': f'Bearer {api_key}',
            'Content-Type': 'application/x-www-form-urlencoded',
        },
        method='POST',
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            payload = json.loads(resp.read().decode('utf-8'))
            return {'url': payload['url'], 'sessionId': payload['id'], 'mode': mode}
    except urllib.error.HTTPError as exc:
        body = exc.read().decode('utf-8', errors='replace')[:240]
        raise BillingError(502, f'Stripe Checkout creation failed ({exc.code}): {body}') from None
    except Exception as exc:
        raise BillingError(502, f'Stripe connection error: {exc}') from None


def verify_stripe_signature(raw_body: bytes, sig_header: str, secret: str, tolerance_seconds: int = 300) -> bool:
    if not sig_header or not secret:
        return False
    parts = {}
    v1_sigs = []
    for item in sig_header.split(','):
        k, _, v = item.strip().partition('=')
        if k == 't':
            parts['t'] = v
        elif k == 'v1':
            v1_sigs.append(v)
    if 't' not in parts or not v1_sigs:
        return False
    try:
        ts = int(parts['t'])
    except ValueError:
        return False
    if abs(int(time.time()) - ts) > tolerance_seconds:
        return False
    signed_payload = f'{ts}.'.encode('utf-8') + raw_body
    expected = hmac.new(secret.encode('utf-8'), signed_payload, hashlib.sha256).hexdigest()
    return any(hmac.compare_digest(expected, sig) for sig in v1_sigs)
