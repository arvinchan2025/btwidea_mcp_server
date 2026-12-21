# BTWIdea MCP Server (`btwidea_mcp_server`)

[![CI](https://github.com/arvinchan2025/btwidea_mcp_server/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/arvinchan2025/btwidea_mcp_server/actions/workflows/ci.yml)
![Odoo 18 | 19 | 20](https://img.shields.io/badge/Odoo-18.0%20%7C%2019.0%20%7C%2020.0-714B67)
![MCP 2026-07-28 + 2025-11-25](https://img.shields.io/badge/MCP-2026--07--28%20%7C%202025--11--25-0F766E)
![License LGPL-3](https://img.shields.io/badge/License-LGPL--3-14B8A6)

**Default-deny, fine-grained Model Context Protocol (MCP) server for Odoo 18, 19, and 20.**

Built by [BTWideas](https://odoo.btwidea.com/) (parent studio: [btwidea.com](https://btwidea.com/)) as an open-source (`LGPL-3`) foundation for connecting AI assistants (Claude Desktop, Claude Code, Cursor, VS Code Copilot, ChatGPT, MCP Inspector, and custom agents) to Odoo without handing them unrestricted ERP credentials.

## Why `btwidea_mcp_server` vs. Typical Odoo MCP Servers

| Capability | Typical Store MCP Modules | `btwidea_mcp_server` (LGPL-3) |
| --- | --- | --- |
| Default posture | Open or global API key access | **Fail-closed**: `/mcp` disabled (`503`), empty policy, zero write ops |
| Execution identity | Often runs as admin / `sudo()` | **Strict `su=False`** under token user ACLs, record rules & intersected companies |
| Token isolation | Reuses global XML-RPC/JSON-RPC keys | **Dedicated `btwmcp_` tokens** (SHA-256 hashed, shown once, expiry, IP/CIDR, rate limit) |
| Domain & field safety | Basic model toggle | **Anti-oracle validation** (blocks sensitive/dotted fields in filters), prefix `'&'` merge, binary fields excluded by default, byte-budget pagination |
| Admin diagnostics | Trial-and-error calls | **Effective Permission Preview** wizard combining policy + live Odoo ACL verdict |
| MCP spec compliance | Legacy SSE or `2025-03` only | **Dual-era Streamable HTTP**: stateless `2026-07-28` + `2025-11-25` / `06-18` / `03-26` |
| Odoo 18 / 19 / 20 path | Single-version XML-RPC coupling | Zero-Odoo `mcp_core/` + **JSON-2 stdio bridge** + Odoo 20 `ir.access` template |

## Quickstart (Odoo 18)

1. Place `btwidea_mcp_server` in your Odoo addons path and install **BTWIdea MCP Server**.
2. Open **MCP Server → Settings**, enable **Enable MCP Server (`/mcp`)**, and configure **Allowed Browser Origins** if needed (blank = CLI/desktop + localhost only).
3. Open **MCP Server → Policies**, create/edit a policy, and add explicit model rules — or click **Add Read-Only Partner Preset**.
4. Open **MCP Server → Access Tokens**, bind a least-privilege Odoo user, policy, and optional company scope, then click **Generate / Rotate Secret** (copy the `btwmcp_...` token shown once).
5. Click **Preview Permissions** on the token to verify effective companies, visible MCP tools, and live `ALLOW`/`DENY` verdicts before connecting your client.

## Client Configuration Examples

### Cursor / Claude / Generic Streamable HTTP

```json
{
  "mcpServers": {
    "odoo": {
      "url": "https://<your-odoo>/mcp",
      "headers": {
        "Authorization": "Bearer <PASTE_YOUR_BTWMCP_TOKEN>",
        "MCP-Protocol-Version": "2025-11-25"
      }
    }
  }
}
```

### VS Code (`.vscode/mcp.json`)

```json
{
  "servers": {
    "odoo": {
      "type": "http",
      "url": "https://<your-odoo>/mcp",
      "headers": {
        "Authorization": "Bearer <PASTE_YOUR_BTWMCP_TOKEN>",
        "MCP-Protocol-Version": "2025-11-25"
      }
    }
  }
}
```

### Claude Desktop (via Odoo 19/20 JSON-2 stdio bridge)

```json
{
  "mcpServers": {
    "odoo-json2": {
      "command": "python",
      "args": ["/path/to/repo/btwidea_mcp_server/bridges/json2_bridge.py"],
      "env": {
        "ODOO_URL": "https://mycompany.odoo.com",
        "ODOO_DB": "mycompany",
        "ODOO_API_KEY": "<your-odoo-api-key>",
        "MCP_POLICY_FILE": "/path/to/repo/examples/policy.readonly.json"
      }
    }
  }
}
```

If `MCP_POLICY_FILE` is omitted, the bridge fails closed with zero models allowlisted. See [docs/ODOO_19_20_COMPAT.md](docs/ODOO_19_20_COMPAT.md).

## One-Command Smoke Test

Verify `/mcp/health`, `tools/list`, non-superuser execution, and default-deny blocking of `ir.config_parameter`:

```bash
python scripts/smoke_test_mcp.py --url http://localhost:8069 --token <PASTE_YOUR_BTWMCP_TOKEN>
```

## Open Source vs. Enterprise / Pro Roadmap

| Capability | Community (`LGPL-3`, this repo) | Pro / Enterprise (planned add-on) |
| --- | --- | --- |
| Default-deny policy (model / op / field / binary / domain / byte budget) | Included | Included |
| Effective permission preview wizard | Included | Included |
| Scoped SHA-256 `btwmcp_` tokens, IP allowlist, rate limit | Included | + Distributed Redis limiter & SSO sync |
| Dual-era Streamable HTTP `/mcp` (`2026-07-28` + `2025-11-25`) | Included | + OAuth 2.1 (PKCE / DCR) |
| 9 standard CRUD / search / aggregate / schema tools | Included | + Custom workflow & server-action tools |
| Operational request log (status, tool, denial reason) | Included | + Immutable diff audit trail & SIEM export |
| Direct policy-gated mutations | Included | + Dry-run & human-in-the-loop approval queue |

## Running Tests & Packaging

```bash
# Offline pure-Python unit tests (mcp_core + JSON-2 bridge)
python -m unittest discover -s btwidea_mcp_server/tests -p "test_*_unit.py" -v

# Odoo 18/19/20 integration tests inside Docker (mount repo root as extra-addons)
odoo -d test_mcp --test-enable --stop-after-init -i btwidea_mcp_server --test-tags=/btwidea_mcp_server

# Build clean Apps Store zip under dist/
python scripts/build_dist.py
```

## Branches (Odoo Apps Store GitHub Sync)

This repository follows the official Odoo Apps Store layout (`btwidea_mcp_server/__manifest__.py` at root level):

- `18.0` (and `main`) — Odoo 18.0 (`18.0.1.0.0`)
- `19.0` — Odoo 19.0 (`19.0.1.0.0`)
- `20.0` — Odoo 20.0 (`20.0.1.0.0`)

## Documentation & Support

- [ARCHITECTURE.md](ARCHITECTURE.md) — module layout, 4-layer security flow, version matrix
- [SECURITY.md](SECURITY.md) — threat model and vulnerability reporting
- [docs/ODOO_19_20_COMPAT.md](docs/ODOO_19_20_COMPAT.md) — Odoo 18 → 19 → 20 migration notes (`ir.access` & JSON-2)
- Support: [odoo.btwidea.com/support](https://odoo.btwidea.com/support/) (fallback form: [tally.so/r/e5AW90](https://tally.so/r/e5AW90))

## License

`LGPL-3` — Copyright (C) 2026 BTWideas.
