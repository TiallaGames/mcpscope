"""SQLite persistence, rate limiting, credit accounting, and metrics snapshot for MCPScope."""
from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import json
import os
import secrets
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Iterator

FREE_DAILY_LIMIT = 15


def utc_day() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%d')


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def hash_secret(value: str) -> str:
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


class Store:
    def __init__(self, state_dir: Path):
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.state_dir / 'mcpscope.sqlite3'
        self.metrics_path = self.state_dir / 'metrics.json'
        self._lock = threading.Lock()
        self._init_db()

    @contextlib.contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=15)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute('PRAGMA journal_mode=WAL;')
            conn.execute('PRAGMA synchronous=NORMAL;')
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                '''
                CREATE TABLE IF NOT EXISTS reports (
                    id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    target TEXT NOT NULL,
                    grade TEXT NOT NULL,
                    overall_score INTEGER NOT NULL,
                    security_score INTEGER NOT NULL,
                    token_score INTEGER NOT NULL,
                    total_tokens INTEGER NOT NULL,
                    tool_count INTEGER NOT NULL,
                    critical_count INTEGER NOT NULL,
                    schema_fingerprint TEXT NOT NULL,
                    is_public INTEGER NOT NULL DEFAULT 1,
                    source TEXT NOT NULL DEFAULT 'web',
                    report_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_reports_public_created ON reports (is_public, created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_reports_target ON reports (target, created_at DESC);

                CREATE TABLE IF NOT EXISTS api_keys (
                    key_hash TEXT PRIMARY KEY,
                    key_prefix TEXT NOT NULL,
                    email TEXT NOT NULL DEFAULT '',
                    plan TEXT NOT NULL DEFAULT 'payg',
                    credits INTEGER NOT NULL DEFAULT 0,
                    total_used INTEGER NOT NULL DEFAULT 0,
                    stripe_customer_id TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS payments (
                    session_id TEXT PRIMARY KEY,
                    sku TEXT NOT NULL,
                    amount_cents INTEGER NOT NULL,
                    currency TEXT NOT NULL,
                    email TEXT NOT NULL DEFAULT '',
                    credits_granted INTEGER NOT NULL,
                    key_hash TEXT NOT NULL,
                    raw_key_once TEXT NOT NULL DEFAULT '',
                    claimed INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS daily_quota (
                    day TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    used INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (day, actor)
                );

                CREATE TABLE IF NOT EXISTS counters (
                    day TEXT NOT NULL,
                    metric TEXT NOT NULL,
                    count INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (day, metric)
                );
                '''
            )

    def bump_counter(self, metric: str, amount: int = 1) -> None:
        day = utc_day()
        with self._lock, self._connect() as conn:
            conn.execute(
                '''
                INSERT INTO counters (day, metric, count) VALUES (?, ?, ?)
                ON CONFLICT(day, metric) DO UPDATE SET count = count + excluded.count
                ''',
                (day, metric, amount),
            )

    def check_and_consume_quota(self, actor_id: str, api_key: str | None = None, cost: int = 1) -> dict[str, Any]:
        """Authorize a paid API key (deducting credits) or an anonymous free daily quota."""
        with self._lock, self._connect() as conn:
            if api_key:
                key_h = hash_secret(api_key.strip())
                row = conn.execute('SELECT * FROM api_keys WHERE key_hash = ?', (key_h,)).fetchone()
                if not row:
                    return {'allowed': False, 'reason': 'invalid_api_key', 'remaining': 0}
                if row['credits'] < cost:
                    return {'allowed': False, 'reason': 'insufficient_credits', 'remaining': row['credits'], 'plan': row['plan']}
                conn.execute(
                    'UPDATE api_keys SET credits = credits - ?, total_used = total_used + ?, updated_at = ? WHERE key_hash = ?',
                    (cost, cost, utc_now(), key_h),
                )
                return {'allowed': True, 'tier': row['plan'], 'remaining': row['credits'] - cost}

            day = utc_day()
            actor_hash = hash_secret(actor_id or 'anon')[:24]
            row = conn.execute('SELECT used FROM daily_quota WHERE day = ? AND actor = ?', (day, actor_hash)).fetchone()
            used = row['used'] if row else 0
            if used + cost > FREE_DAILY_LIMIT:
                return {'allowed': False, 'reason': 'free_quota_exceeded', 'remaining': max(0, FREE_DAILY_LIMIT - used), 'limit': FREE_DAILY_LIMIT}
            conn.execute(
                '''
                INSERT INTO daily_quota (day, actor, used) VALUES (?, ?, ?)
                ON CONFLICT(day, actor) DO UPDATE SET used = used + excluded.used
                ''',
                (day, actor_hash, cost),
            )
            return {'allowed': True, 'tier': 'free', 'remaining': FREE_DAILY_LIMIT - (used + cost), 'limit': FREE_DAILY_LIMIT}

    def get_account_status(self, actor_id: str, api_key: str | None = None) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            if api_key:
                key_h = hash_secret(api_key.strip())
                row = conn.execute('SELECT key_prefix, plan, credits, total_used, created_at FROM api_keys WHERE key_hash = ?', (key_h,)).fetchone()
                if not row:
                    return {'authenticated': False, 'error': 'Invalid API key'}
                return {
                    'authenticated': True,
                    'keyPrefix': row['key_prefix'],
                    'plan': row['plan'],
                    'creditsRemaining': row['credits'],
                    'totalAuditsUsed': row['total_used'],
                    'createdAt': row['created_at'],
                }
            day = utc_day()
            actor_hash = hash_secret(actor_id or 'anon')[:24]
            row = conn.execute('SELECT used FROM daily_quota WHERE day = ? AND actor = ?', (day, actor_hash)).fetchone()
            used = row['used'] if row else 0
            return {
                'authenticated': False,
                'tier': 'free',
                'freeDailyLimit': FREE_DAILY_LIMIT,
                'freeUsedToday': used,
                'freeRemainingToday': max(0, FREE_DAILY_LIMIT - used),
            }

    def save_report(self, report: dict[str, Any], *, is_public: bool = True, source: str = 'web') -> str:
        report_id = secrets.token_hex(6)
        now = utc_now()
        scores = report['scores']
        summary = report['summary']
        payload = {**report, 'reportId': report_id, 'createdAt': now, 'isPublic': is_public}
        with self._lock, self._connect() as conn:
            conn.execute(
                '''
                INSERT INTO reports (
                    id, kind, target, grade, overall_score, security_score, token_score,
                    total_tokens, tool_count, critical_count, schema_fingerprint,
                    is_public, source, report_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''',
                (
                    report_id,
                    report['kind'],
                    report['target'][:240],
                    scores['grade'],
                    scores['overall'],
                    scores['security'],
                    scores['tokenEfficiency'],
                    report['totalTokens'],
                    report['toolCount'],
                    summary['critical'],
                    report['schemaFingerprint'],
                    1 if is_public else 0,
                    source,
                    json.dumps(payload, ensure_ascii=False, separators=(',', ':')),
                    now,
                ),
            )
        self.bump_counter('audits_total')
        self.bump_counter(f'audits_{source}')
        self.write_metrics_snapshot()
        return report_id

    def get_report(self, report_id: str) -> dict[str, Any] | None:
        if not report_id or len(report_id) > 32:
            return None
        with self._lock, self._connect() as conn:
            row = conn.execute('SELECT report_json FROM reports WHERE id = ?', (report_id,)).fetchone()
            if not row:
                return None
            return json.loads(row['report_json'])

    def list_leaderboard(self, limit: int = 30) -> list[dict[str, Any]]:
        limit = max(1, min(100, limit))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                '''
                SELECT r.id, r.kind, r.target, r.grade, r.overall_score, r.security_score, r.token_score,
                       r.total_tokens, r.tool_count, r.critical_count, r.schema_fingerprint, r.created_at
                FROM reports r
                INNER JOIN (
                    SELECT target, MAX(created_at) AS latest
                    FROM reports
                    WHERE is_public = 1
                    GROUP BY target
                ) latest_per_target
                  ON r.target = latest_per_target.target AND r.created_at = latest_per_target.latest
                WHERE r.is_public = 1
                ORDER BY r.overall_score DESC, r.total_tokens ASC, r.created_at DESC
                LIMIT ?
                ''',
                (limit,),
            ).fetchall()
            return [
                {
                    'reportId': r['id'],
                    'kind': r['kind'],
                    'target': r['target'],
                    'grade': r['grade'],
                    'overallScore': r['overall_score'],
                    'securityScore': r['security_score'],
                    'tokenScore': r['token_score'],
                    'totalTokens': r['total_tokens'],
                    'toolCount': r['tool_count'],
                    'criticalCount': r['critical_count'],
                    'schemaFingerprint': r['schema_fingerprint'][:16],
                    'createdAt': r['created_at'],
                }
                for r in rows
            ]

    def fulfill_payment(
        self,
        *,
        session_id: str,
        sku: str,
        amount_cents: int,
        currency: str,
        email: str,
        credits: int,
        plan: str,
        customer_id: str = '',
    ) -> dict[str, Any]:
        """Idempotently issue or top-up an API key for a verified Stripe Checkout session."""
        with self._lock, self._connect() as conn:
            existing = conn.execute('SELECT * FROM payments WHERE session_id = ?', (session_id,)).fetchone()
            if existing:
                return {'duplicate': True, 'sessionId': session_id, 'creditsGranted': existing['credits_granted']}
            raw_key = 'mcps_live_' + secrets.token_urlsafe(24)
            key_h = hash_secret(raw_key)
            key_prefix = raw_key[:16] + '...'
            now = utc_now()
            conn.execute(
                '''
                INSERT INTO api_keys (key_hash, key_prefix, email, plan, credits, total_used, stripe_customer_id, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?)
                ''',
                (key_h, key_prefix, email, plan, credits, customer_id, now, now),
            )
            conn.execute(
                '''
                INSERT INTO payments (session_id, sku, amount_cents, currency, email, credits_granted, key_hash, raw_key_once, claimed, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
                ''',
                (session_id, sku, amount_cents, currency, email, credits, key_h, raw_key, now),
            )
        self.bump_counter('payments_completed')
        self.write_metrics_snapshot()
        return {'duplicate': False, 'sessionId': session_id, 'keyPrefix': key_prefix, 'creditsGranted': credits}

    def claim_checkout_key(self, session_id: str) -> dict[str, Any] | None:
        """One-time reveal of the API key issued for a completed Stripe Checkout session."""
        if not session_id or len(session_id) > 128:
            return None
        with self._lock, self._connect() as conn:
            row = conn.execute('SELECT * FROM payments WHERE session_id = ?', (session_id,)).fetchone()
            if not row:
                return None
            if row['claimed']:
                return {'claimedAlready': True, 'sku': row['sku'], 'creditsGranted': row['credits_granted']}
            raw_key = row['raw_key_once']
            conn.execute("UPDATE payments SET claimed = 1, raw_key_once = '' WHERE session_id = ?", (session_id,))
            return {
                'claimedAlready': False,
                'apiKey': raw_key,
                'sku': row['sku'],
                'creditsGranted': row['credits_granted'],
            }

    def write_metrics_snapshot(self) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            total_reports = conn.execute('SELECT COUNT(*) FROM reports').fetchone()[0]
            total_keys = conn.execute('SELECT COUNT(*) FROM api_keys').fetchone()[0]
            total_payments = conn.execute('SELECT COUNT(*), COALESCE(SUM(amount_cents), 0) FROM payments').fetchone()
            since_day = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=6)).strftime('%Y-%m-%d')
            rows = conn.execute('SELECT day, metric, count FROM counters WHERE day >= ? ORDER BY day ASC', (since_day,)).fetchall()
        days: dict[str, dict[str, int]] = {}
        for r in rows:
            days.setdefault(r['day'], {})[r['metric']] = r['count']
        snapshot = {
            'updatedAt': utc_now(),
            'totalReports': total_reports,
            'paidApiKeys': total_keys,
            'paidOrders': total_payments[0],
            'paidVolumeCents': total_payments[1],
            'daysUTC': days,
        }
        tmp = self.metrics_path.with_suffix('.tmp')
        tmp.write_text(json.dumps(snapshot, indent=2), encoding='utf-8')
        os.replace(tmp, self.metrics_path)
        return snapshot
