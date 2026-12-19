"""Dynamic SVG shield badge renderer for audited MCP servers & Agent Skills."""
from __future__ import annotations

import html


def _grade_color(grade: str) -> str:
    if grade in ('A+', 'A'):
        return '#10b981'
    if grade == 'B':
        return '#0ea5e9'
    if grade == 'C':
        return '#f59e0b'
    return '#ef4444'


def _format_tokens(tokens: int) -> str:
    if tokens >= 1000:
        return f'{tokens / 1000.0:.1f}k tok'
    return f'{tokens} tok'


def render_badge_svg(grade: str, score: int, total_tokens: int, label: str = 'MCPScope') -> str:
    right_text = f'Grade {grade} · {score}/100 · {_format_tokens(total_tokens)}'
    left_w = max(72, len(label) * 7 + 16)
    right_w = max(142, len(right_text) * 6.5 + 18)
    total_w = int(round(left_w + right_w))
    left_x = left_w / 2.0
    right_x = left_w + right_w / 2.0
    color = _grade_color(grade)
    safe_label = html.escape(label)
    safe_right = html.escape(right_text)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total_w}" height="22" role="img" aria-label="{safe_label}: {safe_right}">'
        f'<title>{safe_label}: {safe_right}</title>'
        f'<linearGradient id="s" x2="0" y2="100%">'
        f'<stop offset="0" stop-color="#fff" stop-opacity=".08"/>'
        f'<stop offset="1" stop-opacity=".14"/>'
        f'</linearGradient>'
        f'<clipPath id="r"><rect width="{total_w}" height="22" rx="4" fill="#fff"/></clipPath>'
        f'<g clip-path="url(#r)">'
        f'<rect width="{int(left_w)}" height="22" fill="#0f172a"/>'
        f'<rect x="{int(left_w)}" width="{int(round(right_w))}" height="22" fill="{color}"/>'
        f'<rect width="{total_w}" height="22" fill="url(#s)"/>'
        f'</g>'
        f'<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" text-rendering="geometricPrecision" font-size="11">'
        f'<text x="{left_x:.1f}" y="15" fill="#010101" fill-opacity=".35">{safe_label}</text>'
        f'<text x="{left_x:.1f}" y="14">{safe_label}</text>'
        f'<text x="{right_x:.1f}" y="15" fill="#010101" fill-opacity=".35" font-weight="bold">{safe_right}</text>'
        f'<text x="{right_x:.1f}" y="14" font-weight="bold">{safe_right}</text>'
        f'</g></svg>'
    )
