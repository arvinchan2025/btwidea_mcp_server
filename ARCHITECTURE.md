# Architecture — `btwidea_mcp_server`

## Design Goals

1. **Default-Deny / Fail-Closed**: Nothing is reachable until explicitly enabled and allowlisted (endpoint kill-switch, token scope, model rule, operation flag, field rule, domain filter).
2. **Protocol Fidelity**: Single Streamable HTTP `/mcp` endpoint supporting both modern stateless MCP (`2026-07-28`) and handshake-era MCP (`2025-11-25`, `2025-06-18`, `2025-03-26`).
3. **Version-Portable Core**: Pure-Python `mcp_core/` (zero Odoo imports) powers both the native Odoo addon and the Odoo 19/20 JSON-2 bridge.
4. **Clean OSS / Pro Boundary**: Pluggable hook protocols in `mcp_core/hooks.py` (`AuditHook`, `WriteApprovalHook`).

## Request Pipeline (4-Layer Security)

```text
Client (POST /mcp, Bearer btwmcp_...)
  │
  ├─ Layer 1: Transport & Origin Guards
  │    • Origin validation (DNS rebinding -> 403)
  │    • Global kill-switch (default OFF -> 503)
  │    • OPTIONS preflight / GET & DELETE -> 405
  │    • Reject JSON-RPC batch arrays -> 400
  │
  ├─ Layer 2: Scoped Identity & Abuse Control
  │    • SHA-256 + constant-time token lookup (`btwmcp_` prefix)
  │    • Active / not revoked / not expired / non-public user / active policy
  │    • Client IP / CIDR allowlist -> 403
  │    • Per-token sliding-window rate limit -> 429
  │
  ├─ Layer 3: Policy Engine (`mcp_core.Policy`)
  │    • Protocol version check (`MCP-Protocol-Version` / `_meta`)
  │    • Least-privilege `tools/list` filtering
  │    • Hard-denied models & sensitive fields blocked unconditionally
  │    • Domain syntax/operator/dotted-field validation (anti-oracle)
  │    • Prefix `'&'` domain merge (anti OR-injection)
  │    • Record-in-domain preflight check before `get`/`write`/`unlink`
  │
  └─ Layer 4: Native Odoo Security (`su=False`)
       • `request.env(user=token.user_id.id, context=allowed_company_ids, su=False)`
       • Enforces native Odoo ACLs, `ir.rule` / `ir.access`, and multi-company rules
```

## Odoo Version Compatibility Matrix

| Version | Status | ACL / Record Rule Layer | External API / Transport | Aggregation Method |
| --- | --- | --- | --- | --- |
| **Odoo 18.0** | Native addon (verified) | `ir.model.access.csv` + `ir.rule` | Native `/mcp` controller | `read_group(..., lazy=False)` |
| **Odoo 19.0** | Bridge + adapter ready | `ir.model.access.csv` + `ir.rule` | Native `/mcp` or `bridges/json2_bridge.py` (`/json/2`) | `formatted_read_group` (fallback `read_group`) |
| **Odoo 20.0** | Bridge + `ir.access` template | Unified `ir.access` (`compat/odoo20/`) | Native `/mcp` or `bridges/json2_bridge.py` (`/json/2`) | `formatted_read_group` |

## Package Structure

- `mcp_core/` — zero-Odoo-dependency core (constants, policy, tokens, ratelimit, hooks, schemas, protocol, JSON-2 client)
- `models/` — Odoo ORM models (`btwidea.mcp.policy`, `btwidea.mcp.model.rule`, `btwidea.mcp.token`, `btwidea.mcp.log`, `res.config.settings`, `compat.py`, `mcp_backend.py`)
- `controllers/` — Streamable HTTP `/mcp` & `/mcp/health`
- `bridges/json2_bridge.py` — standalone stdlib stdio MCP bridge for Odoo 19/20 JSON-2 API
- `compat/odoo20/security/ir.access.csv` — reference unified Odoo 20 access template (not loaded in 18.0)

## Initial Milestone Plan

- **M1 (Done)**: Architecture, `mcp_core/` engine, Odoo 18 addon, JSON-2 bridge, offline & Docker Odoo 18 tests, docs, CI workflow.
- **M2**: Odoo 19/20 branch packaging (`19.0` / `20.0`) with live Odoo 20 `ir.access` validation once target image is available.
- **M3**: Apps Store listing assets (screenshots, icon, demo video) and community launch.
- **M4 (Pro)**: Separate `btwidea_mcp_server_pro` add-on implementing OAuth 2.1, immutable diff audit trail, approval queue, and custom action tools.
