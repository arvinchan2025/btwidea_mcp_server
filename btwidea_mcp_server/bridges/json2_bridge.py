"""Standalone stdio MCP bridge for Odoo 19 / 20 JSON-2 API.

Uses only the Python standard library + `mcp_core`. Enforces the exact same
default-deny policy engine locally before sending any `/json/2/...` request.

Usage:
    ODOO_URL=https://mycompany.odoo.com \
    ODOO_API_KEY=<key> \
    ODOO_DB=<db> \
    MCP_POLICY_FILE=policy.json \
    python bridges/json2_bridge.py
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

# Allow running directly from repo root without installing as a package.
_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from mcp_core.json2_client import OdooJSON2Backend
from mcp_core.policy import Policy
from mcp_core.protocol import MCPDispatcher


def load_policy_from_file(path: str | None) -> Policy:
    if not path:
        # Fail closed: default-deny empty policy if no policy file is provided.
        return Policy(name='default-deny-empty', active=True, rules={})
    with open(path, 'r', encoding='utf-8') as fh:
        data: dict[str, Any] = json.load(fh)
    return Policy.from_dict(data)


def run_stdio(dispatcher: MCPDispatcher) -> int:
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        try:
            message = json.loads(raw)
        except json.JSONDecodeError:
            err = {
                'jsonrpc': '2.0',
                'id': None,
                'error': {'code': -32700, 'message': 'Parse error'},
            }
            sys.stdout.write(json.dumps(err) + '\n')
            sys.stdout.flush()
            continue

        response, _ = dispatcher.dispatch(message)
        if response is not None:
            sys.stdout.write(json.dumps(response, ensure_ascii=False, default=str) + '\n')
            sys.stdout.flush()
    return 0


def main() -> int:
    base_url = os.environ.get('ODOO_URL', '').strip()
    api_key = os.environ.get('ODOO_API_KEY', '').strip()
    database = os.environ.get('ODOO_DB', '').strip() or None
    policy_file = os.environ.get('MCP_POLICY_FILE', '').strip() or None

    if not base_url or not api_key:
        sys.stderr.write('Error: ODOO_URL and ODOO_API_KEY environment variables are required.\n')
        return 2

    backend = OdooJSON2Backend(base_url=base_url, api_key=api_key, database=database)
    policy = load_policy_from_file(policy_file)
    dispatcher = MCPDispatcher(backend=backend, policy=policy)
    return run_stdio(dispatcher)


if __name__ == '__main__':
    raise SystemExit(main())
