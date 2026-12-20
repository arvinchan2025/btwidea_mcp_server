"""Build a clean Odoo Apps Store zip package for `btwidea_mcp_server`."""

from __future__ import annotations

import ast
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXCLUDE_DIRS = {'.git', '.github', '__pycache__', 'dist', 'build', '.pytest_cache', '.venv', 'venv', '_relay_btwidea_mcp_server'}
EXCLUDE_FILES = {'.env', '.gitignore', '.DS_Store', 'Thumbs.db'}
EXCLUDE_SUFFIXES = {'.pyc', '.pyo', '.zip', '.log'}


def _read_version() -> str:
    manifest = ast.literal_eval((ROOT / '__manifest__.py').read_text(encoding='utf-8'))
    return str(manifest['version'])


def build_zip() -> Path:
    version = _read_version()
    dist_dir = ROOT / 'dist'
    dist_dir.mkdir(exist_ok=True)
    out_zip = dist_dir / f'btwidea_mcp_server-{version}.zip'
    if out_zip.exists():
        out_zip.unlink()

    added = 0
    with zipfile.ZipFile(out_zip, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(ROOT.rglob('*')):
            if not path.is_file():
                continue
            rel = path.relative_to(ROOT)
            if any(part in EXCLUDE_DIRS or part.startswith('_relay_') for part in rel.parts):
                continue
            if path.name in EXCLUDE_FILES or path.suffix in EXCLUDE_SUFFIXES:
                continue
            zf.write(path, arcname=f'btwidea_mcp_server/{rel.as_posix()}')
            added += 1

    print(f'Built {out_zip} ({added} files, {out_zip.stat().st_size} bytes)')
    return out_zip


if __name__ == '__main__':
    build_zip()
