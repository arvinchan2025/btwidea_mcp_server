{
    'name': 'BTWIdea MCP Server',
    'version': '18.0.1.0.0',
    'category': 'Technical/Integration',
    'summary': 'Default-deny, fine-grained Model Context Protocol (MCP) server for Odoo 18 (19/20 ready).',
    'description': """
BTWIdea MCP Server (Community)
==============================
Connect AI assistants (Claude, Cursor, VS Code Copilot, ChatGPT, and MCP clients)
to Odoo over a single Streamable HTTP `/mcp` endpoint with a strict default-deny
security model:

- Zero sudo execution: every tool call runs under the authenticated Odoo user's
  ACLs, record rules, and allowed companies.
- Dedicated SHA-256 hashed bearer tokens (`btwmcp_` prefix) with expiry,
  revocation, IP allowlist, and per-token rate limiting.
- Explicit model, operation, field, and enforced-domain policies (unlisted
  models and write operations are denied by default).
- Oracle-resistant domain validation blocking sensitive fields in filters and
  outputs.
- Dual-era MCP compliance: stateless `2026-07-28` core plus negotiated
  compatibility with `2025-11-25`, `2025-06-18`, and `2025-03-26`.
- Future-ready `mcp_core` architecture with Odoo 19/20 JSON-2 bridge and
  `ir.access` migration reference.
    """,
    'author': 'BTWideas',
    'website': 'https://odoo.btwidea.com/',
    'support': 'https://odoo.btwidea.com/support/',
    'license': 'LGPL-3',
    'depends': ['base'],
    'data': [
        'security/mcp_security.xml',
        'security/ir.model.access.csv',
        'data/mcp_defaults.xml',
        'views/mcp_policy_views.xml',
        'views/mcp_token_views.xml',
        'views/mcp_log_views.xml',
        'views/res_config_settings_views.xml',
        'views/mcp_menus.xml',
    ],
    'images': [
        'static/description/banner.png',
        'static/description/screenshots/01_policy_rules.png',
        'static/description/screenshots/02_token_snippets.png',
        'static/description/screenshots/03_permission_preview.png',
        'static/description/screenshots/04_request_logs.png',
    ],
    'installable': True,
    'application': True,
    'auto_install': False,
}
