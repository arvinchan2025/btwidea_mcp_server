"""Default-deny MCP access policy and per-model rule configuration."""

from __future__ import annotations

import ast
import json
import re
from typing import Any

from odoo import _, api, fields, models
from odoo.exceptions import ValidationError

from ..mcp_core.constants import (
    DEFAULT_MAX_LIMIT,
    DEFAULT_MAX_RESPONSE_BYTES,
    HARD_MAX_LIMIT,
    HARD_MAX_RESPONSE_BYTES,
)
from ..mcp_core.policy import ModelRule, Policy, is_model_hard_denied, validate_domain

_SPLIT_FIELDS_RE = re.compile(r'[\s,;]+')


def _parse_field_csv(raw: str | None) -> frozenset[str]:
    if not raw:
        return frozenset()
    return frozenset(item.strip() for item in _SPLIT_FIELDS_RE.split(raw) if item.strip())


def _parse_domain_literal(raw: str | None) -> tuple[Any, ...]:
    if not raw or not raw.strip():
        return ()
    text = raw.strip()
    try:
        parsed = json.loads(text)
    except ValueError:
        try:
            parsed = ast.literal_eval(text)
        except (ValueError, SyntaxError) as exc:
            raise ValidationError(
                _('Extra domain must be a valid JSON or Python literal list (e.g. [["active", "=", true]]). Error: %s')
                % exc
            ) from exc
    if not isinstance(parsed, (list, tuple)):
        raise ValidationError(_('Extra domain must be a list of filter clauses.'))
    return tuple(parsed)


class BtwideaMcpPolicy(models.Model):
    _name = 'btwidea.mcp.policy'
    _description = 'MCP Access Policy (Default-Deny)'
    _order = 'name'

    name = fields.Char(required=True)
    active = fields.Boolean(default=True)
    description = fields.Text()
    rule_ids = fields.One2many('btwidea.mcp.model.rule', 'policy_id', string='Model Rules', copy=True)
    rule_count = fields.Integer(compute='_compute_counts')
    token_ids = fields.One2many('btwidea.mcp.token', 'policy_id', string='Tokens')
    token_count = fields.Integer(compute='_compute_counts')

    @api.depends('rule_ids', 'token_ids')
    def _compute_counts(self):
        for rec in self:
            rec.rule_count = len(rec.rule_ids)
            rec.token_count = len(rec.token_ids)

    def to_core_policy(self) -> Policy:
        self.ensure_one()
        rules: dict[str, ModelRule] = {}
        for line in self.rule_ids.filtered('active'):
            model_name = line.model_id.model
            if not model_name or is_model_hard_denied(model_name):
                continue
            extra_domain = _parse_domain_literal(line.extra_domain)
            rules[model_name] = ModelRule(
                model=model_name,
                allow_read=line.allow_read,
                allow_search=line.allow_search,
                allow_aggregate=line.allow_aggregate,
                allow_create=line.allow_create,
                allow_write=line.allow_write,
                allow_unlink=line.allow_unlink,
                max_limit=line.max_limit,
                max_response_bytes=line.max_response_bytes,
                allowed_fields=_parse_field_csv(line.allowed_fields),
                denied_fields=_parse_field_csv(line.denied_fields),
                writable_fields=_parse_field_csv(line.writable_fields),
                extra_domain=extra_domain,
            )
        return Policy(name=self.name, active=self.active, rules=rules)

    def action_add_safe_partner_preset(self):
        """Convenience preset adding strictly read-only res.partner access (never writes)."""
        self.ensure_one()
        partner_model = self.env['ir.model']._get('res.partner')
        if not partner_model:
            return False
        existing = self.rule_ids.filtered(lambda r: r.model_id.id == partner_model.id)
        if not existing:
            self.env['btwidea.mcp.model.rule'].create({
                'policy_id': self.id,
                'model_id': partner_model.id,
                'allow_read': True,
                'allow_search': True,
                'allow_aggregate': True,
                'allow_create': False,
                'allow_write': False,
                'allow_unlink': False,
                'max_limit': 50,
                'allowed_fields': 'id,name,display_name,is_company,company_type,email,phone,city,country_id,active',
                'extra_domain': '[["active", "=", true]]',
            })
        return True


class BtwideaMcpModelRule(models.Model):
    _name = 'btwidea.mcp.model.rule'
    _description = 'MCP Model Access Rule'
    _order = 'model_name'

    policy_id = fields.Many2one('btwidea.mcp.policy', required=True, ondelete='cascade', index=True)
    active = fields.Boolean(default=True)
    model_id = fields.Many2one(
        'ir.model',
        required=True,
        ondelete='cascade',
        domain=[('transient', '=', False)],
    )
    model_name = fields.Char(string='Technical Name', related='model_id.model', store=True, readonly=True)

    # Default-deny: every operation defaults to False except read/search left explicit in presets.
    allow_read = fields.Boolean(string='Read', default=True)
    allow_search = fields.Boolean(string='Search', default=True)
    allow_aggregate = fields.Boolean(string='Aggregate', default=False)
    allow_create = fields.Boolean(string='Create', default=False)
    allow_write = fields.Boolean(string='Write', default=False)
    allow_unlink = fields.Boolean(string='Delete', default=False)

    max_limit = fields.Integer(default=DEFAULT_MAX_LIMIT, help='Maximum rows returned per call (capped at 500).')
    max_response_bytes = fields.Integer(
        string='Max Response Bytes',
        default=DEFAULT_MAX_RESPONSE_BYTES,
        help='Maximum JSON payload size returned by search_read before paginating (1024 to 524288 bytes).',
    )
    allowed_fields = fields.Text(
        help='Optional comma-separated allowlist of readable field names. Leave empty to allow all non-blocked fields.',
    )
    denied_fields = fields.Text(
        help='Optional comma-separated denylist of field names blocked from reads, writes, and domain filters.',
    )
    writable_fields = fields.Text(
        help='Optional comma-separated allowlist of writable field names (overrides allowed_fields for create/write).',
    )
    extra_domain = fields.Text(
        help='Optional JSON/Python literal domain ALWAYS ANDed onto every read/search/update/delete, e.g. [["active", "=", true]].',
    )

    _policy_model_unique = models.Constraint(
        'unique(policy_id, model_id)',
        'A rule for this model already exists in this policy.',
    )

    @api.constrains('model_id')
    def _check_not_hard_denied(self):
        for rec in self:
            if rec.model_id and is_model_hard_denied(rec.model_id.model):
                raise ValidationError(
                    _('Model "%s" is permanently blocked by MCP security policy and cannot be exposed.')
                    % rec.model_id.model
                )

    @api.constrains('max_limit', 'max_response_bytes')
    def _check_max_limit(self):
        for rec in self:
            if rec.max_limit < 1 or rec.max_limit > HARD_MAX_LIMIT:
                raise ValidationError(_('max_limit must be between 1 and %d.') % HARD_MAX_LIMIT)
            if rec.max_response_bytes < 1024 or rec.max_response_bytes > HARD_MAX_RESPONSE_BYTES:
                raise ValidationError(_('max_response_bytes must be between 1024 and %d.') % HARD_MAX_RESPONSE_BYTES)

    @api.constrains('extra_domain', 'allowed_fields', 'denied_fields')
    def _check_extra_domain(self):
        for rec in self:
            if not rec.extra_domain or not rec.extra_domain.strip():
                continue
            parsed = _parse_domain_literal(rec.extra_domain)
            tmp_rule = ModelRule(
                model=rec.model_id.model or 'unknown',
                allow_read=True,
                allow_search=True,
                allowed_fields=_parse_field_csv(rec.allowed_fields),
                denied_fields=_parse_field_csv(rec.denied_fields),
            )
            try:
                validate_domain(list(parsed), tmp_rule)
            except Exception as exc:
                raise ValidationError(_('Invalid extra_domain: %s') % exc) from exc
