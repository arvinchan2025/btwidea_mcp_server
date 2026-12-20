"""One-command smoke test for a live BTWIdea MCP Server `/mcp` endpoint (stdlib only).

Usage:
    python scripts/smoke_test_mcp.py --url http://localhost:8069 --token btwmcp_xxx
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from typing import Any


def _http_json(url: str, method: str = 'GET', payload: dict[str, Any] | None = None, headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
    hdrs = {'Accept': 'application/json', **(headers or {})}
    data = None
    if payload is not None:
        data = json.dumps(payload).encode('utf-8')
        hdrs['Content-Type'] = 'application/json'
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read().decode('utf-8')
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode('utf-8', errors='replace')
        try:
            body = json.loads(raw)
        except ValueError:
            body = {'raw': raw}
        return exc.code, body


def main() -> int:
    parser = argparse.ArgumentParser(description='Smoke-test a BTWIdea Odoo MCP Server endpoint.')
    parser.add_argument('--url', required=True, help='Base Odoo URL, e.g. https://odoo.example.com')
    parser.add_argument('--token', required=True, help='Scoped btwmcp_ bearer token')
    parser.add_argument('--protocol', default='2026-07-28', help='MCP-Protocol-Version header (default: 2026-07-28)')
    args = parser.parse_args()

    base = args.url.rstrip('/')
    auth_hdrs = {
        'Authorization': f'Bearer {args.token}',
        'MCP-Protocol-Version': args.protocol,
    }
    checks: list[tuple[str, bool, str]] = []

    st, body = _http_json(f'{base}/mcp/health')
    checks.append(('Health probe (/mcp/health)', st == 200 and body.get('status') == 'ok', f'HTTP {st} {body}'))

    st, body = _http_json(f'{base}/mcp', 'POST', {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list'}, auth_hdrs)
    tools = [t['name'] for t in (body.get('result') or {}).get('tools', [])]
    checks.append(('tools/list', st == 200 and 'odoo_whoami' in tools, f'HTTP {st}, {len(tools)} tools: {tools}'))

    st, body = _http_json(
        f'{base}/mcp',
        'POST',
        {'jsonrpc': '2.0', 'id': 2, 'method': 'tools/call', 'params': {'name': 'odoo_whoami', 'arguments': {}}},
        auth_hdrs,
    )
    who_text = (((body.get('result') or {}).get('content') or [{}])[0]).get('text', '{}')
    who = json.loads(who_text) if who_text.startswith('{') else {}
    non_su = st == 200 and who.get('is_superuser') is False
    checks.append(('odoo_whoami (non-superuser)', non_su, f'uid={who.get("uid")} login={who.get("login")} su={who.get("is_superuser")}'))

    st, body = _http_json(
        f'{base}/mcp',
        'POST',
        {
            'jsonrpc': '2.0',
            'id': 3,
            'method': 'tools/call',
            'params': {'name': 'odoo_search_read', 'arguments': {'model': 'ir.config_parameter'}},
        },
        auth_hdrs,
    )
    denied = st == 200 and (body.get('result') or {}).get('isError') is True
    checks.append(('Default-deny ir.config_parameter', denied, f'HTTP {st} isError={(body.get("result") or {}).get("isError")}'))

    failed = 0
    for label, ok, detail in checks:
        mark = 'PASS' if ok else 'FAIL'
        if not ok:
            failed += 1
        print(f'[{mark}] {label}: {detail}')
    return 1 if failed else 0


if __name__ == '__main__':
    raise SystemExit(main())
