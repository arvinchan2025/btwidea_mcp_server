"""Version-agnostic Odoo compatibility helpers (Odoo 18 / 19 / 20)."""

from __future__ import annotations

from datetime import date, datetime, timezone
from decimal import Decimal
from typing import Any

import odoo.release


def get_odoo_major_version() -> int:
    info = getattr(odoo.release, 'version_info', (18, 0, 0))
    return int(info[0]) if info else 18


def get_odoo_version_string() -> str:
    return str(getattr(odoo.release, 'version', 'unknown'))


def safe_read_group(
    model_env: Any,
    domain: list[Any],
    fields: list[str],
    groupby: list[str],
    limit: int,
    orderby: str | None = None,
) -> list[dict[str, Any]]:
    """Run aggregation safely across Odoo 18 (`read_group`) and 19/20 (`formatted_read_group`)."""
    major = get_odoo_major_version()
    if major >= 19 and hasattr(model_env, 'formatted_read_group'):
        kwargs: dict[str, Any] = {
            'domain': domain,
            'groupby': groupby,
            'aggregates': fields,
            'limit': limit,
        }
        if orderby:
            kwargs['order'] = orderby
        rows = model_env.formatted_read_group(**kwargs)
        return _json_safe_rows(rows)

    rows = model_env.read_group(
        domain=domain,
        fields=fields,
        groupby=groupby,
        limit=limit,
        orderby=orderby or False,
        lazy=False,
    )
    cleaned = []
    for row in rows:
        item = {k: v for k, v in row.items() if k != '__domain'}
        cleaned.append(_json_safe_value(item))
    return cleaned


def _json_safe_rows(rows: Any) -> list[dict[str, Any]]:
    return [_json_safe_value(dict(r)) for r in (rows or [])]


def _json_safe_value(val: Any) -> Any:
    if isinstance(val, dict):
        return {str(k): _json_safe_value(v) for k, v in val.items()}
    if isinstance(val, (list, tuple)):
        return [_json_safe_value(v) for v in val]
    if isinstance(val, datetime):
        if val.tzinfo is None:
            return val.replace(tzinfo=timezone.utc).isoformat().replace('+00:00', 'Z')
        return val.astimezone(timezone.utc).isoformat().replace('+00:00', 'Z')
    if isinstance(val, date):
        return val.isoformat()
    if isinstance(val, Decimal):
        return float(val)
    if val is False or val is None or isinstance(val, (str, int, float, bool)):
        return val
    return str(val)


def normalize_security_model_name() -> str:
    """Informational helper: Odoo 20 merged ir.model.access + ir.rule into ir.access."""
    return 'ir.access' if get_odoo_major_version() >= 20 else 'ir.model.access+ir.rule'
