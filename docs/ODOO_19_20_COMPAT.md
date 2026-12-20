# Odoo 18 → 19 → 20 Compatibility Guide

## Key Breaking Changes Across Target Versions

| Area | Odoo 18.0 (`18.0-20261215`) | Odoo 19.0 (`19.0-20261215`) | Odoo 20.0 (`20.0-20261215`) |
| --- | --- | --- | --- |
| Access control | `ir.model.access.csv` + `ir.rule` XML | `ir.model.access.csv` + `ir.rule` | Unified `ir.access.csv` (`id,name,model_id,group_id/id,operation,domain`; `ir.rule` removed) |
| SQL constraints | `_sql_constraints = [...]` | `models.Constraint(...)` (`_sql_constraints` removed) | `models.Constraint(...)` |
| Groups / Users | `res.groups.category_id`, `.users`, `res.users.groups_id` | `res.groups.privilege_id`, `.user_ids`, `res.users.group_ids` | `res.groups.privilege_id`, `.user_ids`, `res.users.group_ids` |
| External API | XML-RPC / JSON-RPC + native `auth='bearer'` | `/json/2/<model>/<method>` (`auth='bearer'`) | `/json/2/<model>/<method>` (`auth='bearer'`, `bearer_scope='rpc'`) |
| Grouping API | `read_group(..., lazy=False)` | `formatted_read_group` | `formatted_read_group` |
| Default auth models | `res.users.apikeys`, `auth_totp.*` | + `auth_passkey.key` (hard-denied) | + `auth_passkey.key` (hard-denied) |
| Config parameters | `get_param()` / `set_param()` | `get_param()` / `set_param()` | Typed only: `get_bool/int/float/str`, `set_bool/int/float/str` |
| Settings action target | `target="inline"` | `target="current"` (`inline` removed) | `target="current"` |
| CLI demo flag | `--without-demo=all` | `--without-demo=True` | `--without-demo=True` |

## How `btwidea_mcp_server` Stays Ready

1. **Zero-Odoo Core (`mcp_core/`)**: Protocol parsing, dual-era MCP version negotiation (`2026-07-28` + `2025-11-25`), policy enforcement, domain sanitization, and token hashing are completely decoupled from Odoo internals.
2. **Aggregation Adapter (`models/compat.py`)**: `safe_read_group()` automatically switches to `formatted_read_group()` on Odoo 19+ and uses `read_group(..., lazy=False)` on Odoo 18.
3. **JSON-2 Client & Stdio Bridge (`mcp_core/json2_client.py`, `bridges/json2_bridge.py`)**: Talks directly to `POST /json/2/<model>/<method>` using `Authorization: bearer <api_key>`, named JSON payloads, and standard HTTP status codes — ready for Odoo 19 and Odoo 20 without touching deprecated RPC endpoints.
4. **Odoo 20 `ir.access` Template (`compat/odoo20/security/ir.access.csv`)**: Uses the Odoo 20 unified schema (`id,name,model_id,group_id/id,operation,domain`, where `operation` combines `c`/`r`/`u`/`d`, e.g. `crud` or `rd` for logs, and `model_id` is the dotted technical model name). Intentionally NOT referenced in the Odoo 18.0 `__manifest__.py`.

## Porting Checklist (`18.0` → `19.0` → `20.0`)

- **To `19.0`**: Bump manifest version to `19.0.1.0.0`, test `safe_read_group()` against `formatted_read_group()`, verify `res.config.settings` XML inheritance, and run the integration suite on `odoo:19.0`.
- **To `20.0`**: Bump manifest version to `20.0.1.0.0`, copy `compat/odoo20/security/ir.access.csv` to `security/ir.access.csv` (replacing `security/ir.model.access.csv`), test `btwidea.mcp.log` (`rd`) rules, and run integration tests on `odoo:20.0`.
