"""Zero-dependency Odoo 19/20 JSON-2 API client adapter (`POST /json/2/<model>/<method>`).

Implements `MCPBackendProtocol` so the exact same `mcp_core` default-deny policy engine
and MCP dispatcher can run in front of Odoo 19 and Odoo 20 databases over JSON-2 API
without relying on deprecated XML-RPC/JSON-RPC endpoints.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any


class OdooJSON2Error(Exception):
    def __init__(self, status: int, message: str, payload: Any = None) -> None:
        super().__init__(f'HTTP {status}: {message}')
        self.status = status
        self.message = message
        self.payload = payload


class OdooJSON2Backend:
    """Calls Odoo 19/20 `/json/2/<model>/<method>` using Bearer API key authentication."""

    def __init__(
        self,
        base_url: str,
        api_key: str,
        database: str | None = None,
        timeout: float = 30.0,
    ) -> None:
        self.base_url = base_url.rstrip('/')
        self.api_key = api_key
        self.database = database
        self.timeout = timeout

    def call(self, model: str, method: str, payload: dict[str, Any] | None = None) -> Any:
        url = f'{self.base_url}/json/2/{model}/{method}'
        body = json.dumps(payload or {}).encode('utf-8')
        headers = {
            'Authorization': f'bearer {self.api_key}',
            'Content-Type': 'application/json',
            'Accept': 'application/json',
        }
        if self.database:
            headers['X-Odoo-Database'] = self.database

        req = urllib.request.Request(url, data=body, headers=headers, method='POST')
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode('utf-8')
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode('utf-8', errors='replace')
            try:
                parsed = json.loads(raw)
                msg = parsed.get('message') or parsed.get('name') or raw
            except ValueError:
                parsed = raw
                msg = raw
            raise OdooJSON2Error(exc.code, msg, parsed) from exc

    def get_whoami(self) -> dict[str, Any]:
        ctx = self.call('res.users', 'context_get', {}) or {}
        return {
            'transport': 'json-2',
            'base_url': self.base_url,
            'database': self.database,
            'lang': ctx.get('lang'),
            'tz': ctx.get('tz'),
            'odoo_version': '19+/20+',
        }

    def get_model_fields(self, model: str) -> dict[str, dict[str, Any]]:
        return self.call(model, 'fields_get', {
            'attributes': ['type', 'string', 'required', 'readonly', 'relation', 'selection'],
        }) or {}

    def search_read(
        self,
        model: str,
        domain: list[Any],
        fields: list[str],
        limit: int,
        offset: int,
        order: str | None,
    ) -> list[dict[str, Any]]:
        payload: dict[str, Any] = {
            'domain': domain,
            'fields': fields,
            'limit': limit,
            'offset': offset,
        }
        if order:
            payload['order'] = order
        return self.call(model, 'search_read', payload) or []

    def read_group(
        self,
        model: str,
        domain: list[Any],
        fields: list[str],
        groupby: list[str],
        limit: int,
        orderby: str | None,
    ) -> list[dict[str, Any]]:
        # Odoo 19/20 formatted_read_group fallback to read_group for compatibility
        payload: dict[str, Any] = {
            'domain': domain,
            'groupby': groupby,
            'aggregates': fields,
            'limit': limit,
        }
        if orderby:
            payload['order'] = orderby
        try:
            return self.call(model, 'formatted_read_group', payload) or []
        except OdooJSON2Error as exc:
            if exc.status not in (404, 400):
                raise
            legacy_payload: dict[str, Any] = {
                'domain': domain,
                'fields': fields,
                'groupby': groupby,
                'limit': limit,
            }
            if orderby:
                legacy_payload['orderby'] = orderby
            return self.call(model, 'read_group', legacy_payload) or []

    def search_ids(self, model: str, domain: list[Any], limit: int) -> list[int]:
        return self.call(model, 'search', {'domain': domain, 'limit': limit}) or []

    def create(self, model: str, values: dict[str, Any]) -> int:
        res = self.call(model, 'create', {'vals_list': [values]})
        if isinstance(res, list):
            return int(res[0])
        return int(res)

    def write(self, model: str, ids: list[int], values: dict[str, Any]) -> bool:
        return bool(self.call(model, 'write', {'ids': ids, 'vals': values}))

    def unlink(self, model: str, ids: list[int]) -> bool:
        return bool(self.call(model, 'unlink', {'ids': ids}))
