# Odoo 18 → 19 → 20 Compatibility Guide

## Key Breaking Changes Across Target Versions

| Area | Odoo 18.0 | Odoo 19.0 | Odoo 20.0 |
| --- | --- | --- | --- |
| Access control | `ir.model.access.csv` + `ir.rule` XML | `ir.model.access.csv` + `ir.rule` (merged in late 19.4/20) | Unified `ir.access` (`ir.rule` removed) |
| External API | XML-RPC / JSON-RPC + native `auth='bearer'` | JSON-2 API (`/json/2/<model>/<method>`) introduced; XML-RPC/JSON-RPC deprecated | JSON-2 primary; `db` RPC service removed |
| Grouping API | `read_group(..., lazy=False)` | `formatted_read_group` introduced | `formatted_read_group` |
| Backend views | `<list>` replaces `<tree>`; `invisible="..."` replaces `attrs` | `<list>` | `<list>` |

## How `btwidea_mcp_server` Stays Ready

1. **Zero-Odoo Core (`mcp_core/`)**: Protocol parsing, dual-era MCP version negotiation (`2026-07-28` + `2025-11-25`), policy enforcement, domain sanitization, and token hashing are completely decoupled from Odoo internals.
2. **Aggregation Adapter (`models/compat.py`)**: `safe_read_group()` automatically switches to `formatted_read_group()` on Odoo 19+ and uses `read_group(..., lazy=False)` on Odoo 18.
3. **JSON-2 Client & Stdio Bridge (`mcp_core/json2_client.py`, `bridges/json2_bridge.py`)**: Talks directly to `POST /json/2/<model>/<method>` using `Authorization: bearer <api_key>`, named JSON payloads, and standard HTTP status codes — ready for Odoo 19 and Odoo 20 without touching deprecated RPC endpoints.
4. **Odoo 20 `ir.access` Template (`compat/odoo20/security/ir.access.csv`)**: Uses the Odoo 20 unified schema (`id,name,model_id,group_id/id,operation,domain`, where `operation` combines `c`/`r`/`u`/`d`, e.g. `crud` or `rd` for logs, and `model_id` is the dotted technical model name). Intentionally NOT referenced in the Odoo 18.0 `__manifest__.py`.

## Porting Checklist (`18.0` → `19.0` → `20.0`)

- **To `19.0`**: Bump manifest version to `19.0.1.0.0`, test `safe_read_group()` against `formatted_read_group()`, verify `res.config.settings` XML inheritance, and run the integration suite on `odoo:19.0`.
- **To `20.0`**: Bump manifest version to `20.0.1.0.0`, copy `compat/odoo20/security/ir.access.csv` to `security/ir.access.csv` (replacing `security/ir.model.access.csv`), test `btwidea.mcp.log` (`rd`) rules, and run integration tests on `odoo:20.0`.
