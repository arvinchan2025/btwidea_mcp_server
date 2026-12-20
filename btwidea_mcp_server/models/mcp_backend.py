"""Odoo ORM adapter implementing `MCPBackendProtocol` with ZERO sudo() calls.

Every single ORM call executes strictly under the authenticated caller's `user_env`
so native Odoo ACLs, record rules (`ir.rule` / `ir.access`), and multi-company rules
are always enforced alongside `mcp_core.Policy`.
"""

from __future__ import annotations

from datetime import date, datetime, timezone
from decimal import Decimal
from typing import Any

from odoo.exceptions import AccessDenied, AccessError

from ..mcp_core.policy import PolicyDecisionError
from .compat import get_odoo_version_string, safe_read_group


def _serialize_value(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc).isoformat().replace('+00:00', 'Z')
        return value.astimezone(timezone.utc).isoformat().replace('+00:00', 'Z')
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, Decimal):
        return float(value)
    if isinstance(value, tuple):
        return list(value)
    if isinstance(value, list):
        return [_serialize_value(v) for v in value]
    if isinstance(value, dict):
        return {str(k): _serialize_value(v) for k, v in value.items()}
    return str(value)


class OdooMCPBackend:
    """Strict non-privileged backend bound to a single authenticated Odoo user `env`."""

    def __init__(self, user_env: Any) -> None:
        if user_env.su:
            raise PolicyDecisionError('Refusing to run MCP backend in superuser (sudo) context.', 'sudo_forbidden')
        self.env = user_env

    def _model(self, model_name: str):
        if model_name not in self.env:
            raise PolicyDecisionError(f'Model "{model_name}" does not exist in this database.', 'model_not_found')
        return self.env[model_name]

    def get_whoami(self) -> dict[str, Any]:
        user = self.env.user
        allowed_company_ids = list(self.env.context.get('allowed_company_ids') or [user.company_id.id])
        companies = self.env['res.company'].browse(allowed_company_ids).read(['id', 'name'])
        return {
            'uid': user.id,
            'name': user.name,
            'login': user.login,
            'company': {'id': user.company_id.id, 'name': user.company_id.name},
            'allowed_companies': companies,
            'lang': user.lang,
            'tz': user.tz,
            'odoo_version': get_odoo_version_string(),
            'is_superuser': bool(self.env.su),
        }

    def get_model_fields(self, model: str) -> dict[str, dict[str, Any]]:
        try:
            return self._model(model).fields_get(
                attributes=['type', 'string', 'required', 'readonly', 'relation', 'selection'],
            )
        except (AccessError, AccessDenied) as exc:
            raise PolicyDecisionError(str(exc), 'odoo_access_denied') from exc

    def search_read(
        self,
        model: str,
        domain: list[Any],
        fields: list[str],
        limit: int,
        offset: int,
        order: str | None,
    ) -> list[dict[str, Any]]:
        try:
            records = self._model(model).search_read(
                domain=domain,
                fields=fields,
                limit=limit,
                offset=offset,
                order=order or None,
            )
        except (AccessError, AccessDenied) as exc:
            raise PolicyDecisionError(str(exc), 'odoo_access_denied') from exc
        return [{k: _serialize_value(v) for k, v in rec.items()} for rec in records]

    def read_group(
        self,
        model: str,
        domain: list[Any],
        fields: list[str],
        groupby: list[str],
        limit: int,
        orderby: str | None,
    ) -> list[dict[str, Any]]:
        try:
            return safe_read_group(
                self._model(model),
                domain=domain,
                fields=fields,
                groupby=groupby,
                limit=limit,
                orderby=orderby,
            )
        except (AccessError, AccessDenied) as exc:
            raise PolicyDecisionError(str(exc), 'odoo_access_denied') from exc

    def search_ids(self, model: str, domain: list[Any], limit: int) -> list[int]:
        try:
            return list(self._model(model).search(domain, limit=limit).ids)
        except (AccessError, AccessDenied) as exc:
            raise PolicyDecisionError(str(exc), 'odoo_access_denied') from exc

    def create(self, model: str, values: dict[str, Any]) -> int:
        try:
            rec = self._model(model).create(values)
        except (AccessError, AccessDenied) as exc:
            raise PolicyDecisionError(str(exc), 'odoo_access_denied') from exc
        return int(rec.id)

    def write(self, model: str, ids: list[int], values: dict[str, Any]) -> bool:
        try:
            records = self._model(model).browse(ids)
            return bool(records.write(values))
        except (AccessError, AccessDenied) as exc:
            raise PolicyDecisionError(str(exc), 'odoo_access_denied') from exc

    def unlink(self, model: str, ids: list[int]) -> bool:
        try:
            records = self._model(model).browse(ids)
            return bool(records.unlink())
        except (AccessError, AccessDenied) as exc:
            raise PolicyDecisionError(str(exc), 'odoo_access_denied') from exc
