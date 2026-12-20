"""Scoped SHA-256 hashed MCP bearer tokens (`btwmcp_` prefix)."""

from __future__ import annotations

import json

from odoo import _, api, fields, models
from odoo.exceptions import AccessError, UserError, ValidationError

from ..mcp_core.constants import DEFAULT_RATE_LIMIT_PER_MIN
from ..mcp_core.policy import PolicyDecisionError
from ..mcp_core.schemas import list_tools_for_policy
from ..mcp_core.tokens import generate_token, hash_token, verify_token_hash


class BtwideaMcpToken(models.Model):
    _name = 'btwidea.mcp.token'
    _description = 'MCP Scoped Access Token'
    _order = 'create_date desc, id desc'

    name = fields.Char(required=True, help='Human-readable label (e.g. "Sales Analyst Claude Desktop").')
    active = fields.Boolean(default=True)
    user_id = fields.Many2one(
        'res.users',
        required=True,
        ondelete='cascade',
        domain=[('share', '=', False)],
        help='Odoo user whose ACLs, record rules, and companies govern all MCP calls.',
    )
    policy_id = fields.Many2one(
        'btwidea.mcp.policy',
        required=True,
        ondelete='restrict',
        help='Default-deny MCP policy enforced for this token.',
    )
    allowed_company_ids = fields.Many2many(
        'res.company',
        string='Allowed Companies',
        help='Optional company restriction intersected with the user companies.',
    )
    token_prefix = fields.Char(readonly=True, copy=False, help='Masked prefix for identification.')
    token_hash = fields.Char(readonly=True, copy=False, index=True, groups='btwidea_mcp_server.group_mcp_admin')

    expires_at = fields.Datetime(help='Optional UTC expiration timestamp.')
    revoked = fields.Boolean(default=False, copy=False)
    revoked_at = fields.Datetime(readonly=True, copy=False)
    last_used_at = fields.Datetime(readonly=True, copy=False)
    last_client_ip = fields.Char(readonly=True, copy=False)

    rate_limit_per_min = fields.Integer(
        default=DEFAULT_RATE_LIMIT_PER_MIN,
        help='Maximum MCP requests allowed per minute for this token.',
    )
    allowed_ips = fields.Text(
        help='Optional newline- or comma-separated IP addresses / CIDR ranges allowed to use this token.',
    )
    config_snippet = fields.Text(compute='_compute_config_snippet', string='Generic / Cursor Config')
    vscode_config_snippet = fields.Text(compute='_compute_config_snippet', string='VS Code Config (.vscode/mcp.json)')
    curl_smoke_snippet = fields.Text(compute='_compute_config_snippet', string='curl Smoke Test')

    @api.constrains('rate_limit_per_min')
    def _check_rate_limit(self):
        for rec in self:
            if rec.rate_limit_per_min < 1 or rec.rate_limit_per_min > 6000:
                raise ValidationError(_('Rate limit must be between 1 and 6000 requests per minute.'))

    @api.constrains('user_id')
    def _check_user_not_public(self):
        for rec in self:
            if rec.user_id and rec.user_id._is_public():
                raise ValidationError(_('Public users cannot be assigned MCP tokens.'))

    def _compute_config_snippet(self):
        base_url = self.env['ir.config_parameter'].sudo().get_str('web.base.url', default='http://localhost:8069') or 'http://localhost:8069'
        endpoint = f"{base_url.rstrip('/')}/mcp"
        generic = json.dumps({
            'mcpServers': {
                'odoo': {
                    'url': endpoint,
                    'headers': {
                        'Authorization': 'Bearer <PASTE_YOUR_BTWMCP_TOKEN>',
                        'MCP-Protocol-Version': '2025-11-25',
                    },
                }
            }
        }, indent=2)
        vscode = json.dumps({
            'servers': {
                'odoo': {
                    'type': 'http',
                    'url': endpoint,
                    'headers': {
                        'Authorization': 'Bearer <PASTE_YOUR_BTWMCP_TOKEN>',
                        'MCP-Protocol-Version': '2025-11-25',
                    },
                }
            }
        }, indent=2)
        curl = (
            f'curl -sS -X POST "{endpoint}" \\\n'
            '  -H "Authorization: Bearer <PASTE_YOUR_BTWMCP_TOKEN>" \\\n'
            '  -H "Content-Type: application/json" \\\n'
            '  -H "MCP-Protocol-Version: 2026-07-28" \\\n'
            '  -d \'{"jsonrpc":"2.0","id":1,"method":"tools/list"}\''
        )
        for rec in self:
            rec.config_snippet = generic
            rec.vscode_config_snippet = vscode
            rec.curl_smoke_snippet = curl

    def action_preview_permissions(self):
        self.ensure_one()
        wizard = self.env['btwidea.mcp.permission.preview.wizard'].create({
            'token_id': self.id,
            'test_operation': 'read',
        })
        return {
            'type': 'ir.actions.act_window',
            'name': _('Effective Permission Preview'),
            'res_model': 'btwidea.mcp.permission.preview.wizard',
            'res_id': wizard.id,
            'view_mode': 'form',
            'target': 'new',
        }

    @api.model_create_multi
    def create(self, vals_list):
        for vals in vals_list:
            # Ensure callers cannot pass plaintext tokens into create() directly.
            if not vals.get('token_hash'):
                _plain, digest, prefix = generate_token()
                vals['token_hash'] = digest
                vals['token_prefix'] = prefix
        return super().create(vals_list)

    def _issue_new_secret(self) -> str:
        self.ensure_one()
        plaintext, digest, prefix = generate_token()
        self.write({
            'token_hash': digest,
            'token_prefix': prefix,
            'revoked': False,
            'revoked_at': False,
        })
        return plaintext

    def action_rotate_token(self):
        self.ensure_one()
        plaintext = self._issue_new_secret()
        wizard = self.env['btwidea.mcp.token.reveal.wizard'].create({
            'token_id': self.id,
            'plaintext_token': plaintext,
        })
        return {
            'type': 'ir.actions.act_window',
            'name': _('Copy Your MCP Token (Shown Once)'),
            'res_model': 'btwidea.mcp.token.reveal.wizard',
            'res_id': wizard.id,
            'view_mode': 'form',
            'target': 'new',
        }

    def action_revoke_token(self):
        self.write({
            'revoked': True,
            'revoked_at': fields.Datetime.now(),
        })
        return True

    def is_currently_valid(self) -> tuple[bool, str | None]:
        self.ensure_one()
        if not self.active:
            return False, 'token_inactive'
        if self.revoked:
            return False, 'token_revoked'
        if self.expires_at and self.expires_at < fields.Datetime.now():
            return False, 'token_expired'
        if not self.user_id.active or self.user_id._is_public():
            return False, 'user_inactive'
        if not self.policy_id.active:
            return False, 'policy_inactive'
        return True, None

    @api.model
    def authenticate_bearer(self, plaintext_token: str):
        """Return matching token record using SHA-256 index + constant-time verify, or empty recordset."""
        if not plaintext_token:
            return self.browse()
        digest = hash_token(plaintext_token)
        # Search with active_test=False so caller can distinguish revoked/inactive cleanly.
        rec = self.with_context(active_test=False).search([('token_hash', '=', digest)], limit=1)
        if not rec or not verify_token_hash(plaintext_token, rec.token_hash or ''):
            return self.browse()
        return rec

    def get_allowed_ip_list(self) -> list[str]:
        self.ensure_one()
        if not self.allowed_ips:
            return []
        raw = self.allowed_ips.replace(',', '\n').splitlines()
        return [item.strip() for item in raw if item.strip()]


class BtwideaMcpTokenRevealWizard(models.TransientModel):
    _name = 'btwidea.mcp.token.reveal.wizard'
    _description = 'One-Time MCP Token Reveal Dialog'

    token_id = fields.Many2one('btwidea.mcp.token', required=True, ondelete='cascade', readonly=True)
    token_name = fields.Char(related='token_id.name', readonly=True)
    plaintext_token = fields.Char(readonly=True, string='MCP Bearer Token')
    warning = fields.Char(
        default='Copy and store this token securely now. Only its SHA-256 hash is kept and it will not be shown again.',
        readonly=True,
    )

    def action_close(self):
        self.ensure_one()
        if not self.plaintext_token:
            raise UserError(_('Token is no longer available.'))
        self.plaintext_token = False
        return {'type': 'ir.actions.act_window_close'}


class BtwideaMcpPermissionPreviewWizard(models.TransientModel):
    _name = 'btwidea.mcp.permission.preview.wizard'
    _description = 'MCP Effective Permission Preview & Diagnostics'

    token_id = fields.Many2one('btwidea.mcp.token', required=True, ondelete='cascade', readonly=True)
    user_id = fields.Many2one(related='token_id.user_id', readonly=True)
    policy_id = fields.Many2one(related='token_id.policy_id', readonly=True)
    test_model_name = fields.Char(string='Check Model', default='res.partner', help='Technical model name to probe.')
    test_operation = fields.Selection(
        [
            ('read', 'Read'),
            ('search', 'Search'),
            ('aggregate', 'Aggregate'),
            ('create', 'Create'),
            ('write', 'Write'),
            ('unlink', 'Delete'),
        ],
        default='read',
        required=True,
    )
    test_field_name = fields.Char(string='Check Field (optional)', help='Optional field name or dotted path to probe.')

    effective_companies = fields.Char(compute='_compute_summary', readonly=True)
    token_status = fields.Char(compute='_compute_summary', readonly=True)
    visible_tools = fields.Text(compute='_compute_summary', readonly=True)
    allowed_models_summary = fields.Text(compute='_compute_summary', readonly=True)
    probe_verdict = fields.Char(compute='_compute_probe', readonly=True)
    probe_detail = fields.Text(compute='_compute_probe', readonly=True)

    @api.depends('token_id')
    def _compute_summary(self):
        for wiz in self:
            tok = wiz.token_id
            if not tok:
                wiz.effective_companies = ''
                wiz.token_status = ''
                wiz.visible_tools = ''
                wiz.allowed_models_summary = ''
                continue
            valid, reason = tok.is_currently_valid()
            wiz.token_status = 'VALID' if valid else f'BLOCKED ({reason})'
            user_cids = set(tok.user_id.company_ids.ids)
            if tok.allowed_company_ids:
                eff_ids = [c.id for c in tok.allowed_company_ids if c.id in user_cids]
            else:
                eff_ids = list(user_cids) or [tok.user_id.company_id.id]
            eff_companies = self.env['res.company'].browse(eff_ids)
            wiz.effective_companies = ', '.join(eff_companies.mapped('name')) or '(NONE - blocked)'

            policy = tok.policy_id.to_core_policy()
            tools = list_tools_for_policy(policy)
            wiz.visible_tools = '\n'.join(f'- {t["name"]}' for t in tools)
            models_info = policy.allowed_models()
            if not models_info:
                wiz.allowed_models_summary = '(none — default-deny blocks all models)'
            else:
                lines = []
                for m in models_info:
                    ops = ', '.join(m['operations'])
                    dom = ' + extra_domain' if m['has_domain_filter'] else ''
                    lines.append(f'- {m["model"]}: [{ops}] (max {m["max_limit"]} rows{dom})')
                wiz.allowed_models_summary = '\n'.join(lines)

    @api.depends('token_id', 'test_model_name', 'test_operation', 'test_field_name')
    def _compute_probe(self):
        acl_op_map = {
            'read': 'read',
            'search': 'read',
            'aggregate': 'read',
            'create': 'create',
            'write': 'write',
            'unlink': 'unlink',
        }
        for wiz in self:
            tok = wiz.token_id
            model_name = (wiz.test_model_name or '').strip()
            op = wiz.test_operation or 'read'
            field_name = (wiz.test_field_name or '').strip()
            if not tok or not model_name:
                wiz.probe_verdict = 'ENTER A MODEL NAME'
                wiz.probe_detail = ''
                continue

            valid, reason = tok.is_currently_valid()
            if not valid:
                wiz.probe_verdict = f'DENY ({reason})'
                wiz.probe_detail = f'Token cannot authenticate: {reason}.'
                continue

            policy = tok.policy_id.to_core_policy()
            try:
                rule = policy.get_rule(model_name, op)
            except PolicyDecisionError as exc:
                wiz.probe_verdict = f'DENY ({exc.reason_code})'
                wiz.probe_detail = exc.message
                continue

            if field_name:
                if op in ('create', 'write'):
                    if not rule.is_field_writable(field_name):
                        wiz.probe_verdict = 'DENY (field_write_denied)'
                        wiz.probe_detail = f'Field "{field_name}" on "{model_name}" is not writable under this policy.'
                        continue
                else:
                    if not rule.is_field_readable(field_name):
                        wiz.probe_verdict = 'DENY (field_denied)'
                        wiz.probe_detail = f'Field "{field_name}" on "{model_name}" is blocked by hard-deny or policy field rules.'
                        continue

            # Check live Odoo ACLs strictly as token.user_id (su=False)
            user_env = self.env(user=tok.user_id.id, su=False)
            if model_name not in user_env:
                wiz.probe_verdict = 'DENY (model_not_found)'
                wiz.probe_detail = f'Model "{model_name}" does not exist in this database.'
                continue

            acl_op = acl_op_map[op]
            try:
                model_obj = user_env[model_name]
                if hasattr(model_obj, 'check_access'):
                    model_obj.check_access(acl_op)
                else:
                    model_obj.check_access_rights(acl_op)
            except AccessError as exc:
                wiz.probe_verdict = 'DENY (odoo_acl_denied)'
                wiz.probe_detail = f'Policy allows it, but native Odoo ACL for user "{tok.user_id.login}" denies "{acl_op}": {exc}'
                continue

            field_note = f' (field "{field_name}" permitted)' if field_name else ''
            wiz.probe_verdict = 'ALLOW'
            wiz.probe_detail = (
                f'Both policy "{policy.name}" and native Odoo ACLs for "{tok.user_id.login}" '
                f'permit "{op}" on "{model_name}"{field_note}. '
                f'Enforced domain active: {"yes" if rule.extra_domain else "no"}.'
            )

    def action_recheck(self):
        self.ensure_one()
        return {
            'type': 'ir.actions.act_window',
            'name': _('Effective Permission Preview'),
            'res_model': self._name,
            'res_id': self.id,
            'view_mode': 'form',
            'target': 'new',
        }
