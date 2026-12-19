"""Build verified mcpscope.zip and mcpscope.zip.sha256 for TIALLA Ops venture-deploy."""
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parent

FILES = [
    'venture.json',
    'server.py',
    'auditor.py',
    'storage.py',
    'badges.py',
    'mcp_handler.py',
    'stripe_billing.py',
    'static/index.html',
    'static/report.html',
    'static/style.css',
    'static/app.js',
    'static/og.svg',
]


def build_package(output_dir: Path) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    target = output_dir / 'mcpscope.zip'
    with ZipFile(target, 'w', ZIP_DEFLATED) as zf:
        for rel in FILES:
            src = ROOT / rel
            if not src.is_file():
                raise FileNotFoundError(f'Missing required package file: {rel}')
            zf.write(src, rel)
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    target.with_suffix('.zip.sha256').write_text(f'{digest}  {target.name}\n', encoding='ascii')
    print(f'Built {target} ({target.stat().st_size} bytes) sha256={digest}')
    return target


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('output_dir', type=Path)
    args = parser.parse_args()
    build_package(args.output_dir)
