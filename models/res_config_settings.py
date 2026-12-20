"""Global kill-switch and security settings for BTWIdea MCP Server."""

from __future__ import annotations

from odoo import fields, models


class ResConfigSettings(models.TransientModel):
    _inherit = 'res.config.settings'

    mcp_enabled = fields.Boolean(
        string='Enable MCP Server (/mcp)',
        config_parameter='btwidea_mcp_server.enabled',
        help='Master kill-switch. Disabled by default until explicitly enabled by an administrator.',
    )
    mcp_allowed_origins = fields.Char(
        string='Allowed Browser Origins',
        config_parameter='btwidea_mcp_server.allowed_origins',
        help='Comma-separated origins permitted for Streamable HTTP CORS / DNS-rebinding checks. Leave blank to allow only non-browser clients and localhost.',
    )
    mcp_allow_odoo_apikeys = fields.Boolean(
        string='Allow Native Odoo API Keys',
        config_parameter='btwidea_mcp_server.allow_odoo_apikeys',
        help='Optional: accept standard Odoo res.users.apikeys on /mcp mapped to the Default API Key Policy. Recommended OFF; prefer dedicated btwmcp_ tokens.',
    )
    mcp_default_apikey_policy_id = fields.Many2one(
        'btwidea.mcp.policy',
        string='Default API Key Policy',
        config_parameter='btwidea_mcp_server.default_apikey_policy_id',
        help='Policy applied when native Odoo API keys are permitted.',
    )
    mcp_log_retention_days = fields.Integer(
        string='Operational Log Retention (days)',
        config_parameter='btwidea_mcp_server.log_retention_days',
        default=30,
    )
