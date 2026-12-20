"""Lightweight operational request log for the open-source core.

Note: Immutable compliance trails with before/after field diffs and SIEM export
are reserved for the optional Pro extension hook in `mcp_core/hooks.py`.
"""

from __future__ import annotations

from datetime import timedelta

from odoo import api, fields, models


class BtwideaMcpLog(models.Model):
    _name = 'btwidea.mcp.log'
    _description = 'MCP Operational Request Log'
    _order = 'create_date desc, id desc'

    token_id = fields.Many2one('btwidea.mcp.token', ondelete='set null', readonly=True, index=True)
    user_id = fields.Many2one('res.users', ondelete='set null', readonly=True, index=True)
    policy_id = fields.Many2one('btwidea.mcp.policy', ondelete='set null', readonly=True)
    client_ip = fields.Char(readonly=True)
    protocol_version = fields.Char(readonly=True)
    rpc_method = fields.Char(readonly=True, index=True)
    tool_name = fields.Char(readonly=True, index=True)
    model_name = fields.Char(readonly=True, index=True)
    status = fields.Selection(
        [('ok', 'Allowed'), ('denied', 'Denied'), ('error', 'Error')],
        required=True,
        readonly=True,
        index=True,
    )
    reason_code = fields.Char(readonly=True, index=True)
    message = fields.Char(readonly=True)
    duration_ms = fields.Float(readonly=True, digits=(10, 2))

    @api.model
    def prune_older_than(self, days: int = 30) -> int:
        if days < 1:
            return 0
        cutoff = fields.Datetime.now() - timedelta(days=days)
        old = self.search([('create_date', '<', cutoff)])
        count = len(old)
        old.unlink()
        return count
