"""Offline pure-Python unit tests for `mcp_core` (zero Odoo dependency)."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from mcp_core.constants import (
    LATEST_PROTOCOL_VERSION,
    MCP_ACCESS_DENIED,
    MCP_UNSUPPORTED_PROTOCOL_VERSION,
    PROTOCOL_VERSION_META_KEY,
    SUPPORTED_PROTOCOL_VERSIONS,
)
from mcp_core.hooks import AuditEvent
from mcp_core.policy import (
    ModelRule,
    Policy,
    PolicyDecisionError,
    is_field_hard_denied,
    is_ip_allowed,
    is_model_hard_denied,
    is_origin_allowed,
    merge_domains,
    sanitize_record,
    validate_domain,
)
from mcp_core.protocol import MCPDispatcher, format_sse_message
from mcp_core.ratelimit import SlidingWindowRateLimiter
from mcp_core.tokens import (
    TOKEN_PREFIX,
    extract_bearer_token,
    generate_token,
    hash_token,
    verify_token_hash,
)


class _FakeBackend:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []
        self.records: dict[str, list[dict]] = {
            'res.partner': [
                {'id': 1, 'name': 'Acme Corp', 'active': True, 'email': 'sales@acme.test', 'password': 'SECRET'},
                {'id': 2, 'name': 'Old Corp', 'active': False, 'email': 'old@acme.test', 'password': 'SECRET2'},
            ],
        }

    def get_whoami(self) -> dict:
        self.calls.append(('whoami', ''))
        return {'uid': 7, 'name': 'Analyst', 'odoo_version': '18.0'}

    def get_model_fields(self, model: str) -> dict:
        self.calls.append(('fields_get', model))
        return {
            'id': {'type': 'integer', 'string': 'ID', 'required': False, 'readonly': True},
            'name': {'type': 'char', 'string': 'Name', 'required': True, 'readonly': False},
            'email': {'type': 'char', 'string': 'Email', 'required': False, 'readonly': False},
            'active': {'type': 'boolean', 'string': 'Active', 'required': False, 'readonly': False},
            'password': {'type': 'char', 'string': 'Password', 'required': False, 'readonly': False},
            'api_key': {'type': 'char', 'string': 'API Key', 'required': False, 'readonly': False},
            'avatar_1920': {'type': 'binary', 'string': 'Image', 'required': False, 'readonly': False},
        }

    def search_read(self, model, domain, fields, limit, offset, order):
        self.calls.append(('search_read', model))
        rows = list(self.records.get(model, []))
        # Simple filter for tests
        if ['active', '=', True] in domain or (domain and '&' in domain and ['active', '=', True] in domain):
            rows = [r for r in rows if r.get('active') is True]
        for clause in domain:
            if isinstance(clause, list) and len(clause) == 3 and clause[0] == 'id' and clause[1] == '=':
                rows = [r for r in rows if r['id'] == clause[2]]
        return [{k: r.get(k) for k in fields if k in r} for r in rows[offset:offset + limit]]

    def read_group(self, model, domain, fields, groupby, limit, orderby):
        self.calls.append(('read_group', model))
        return [{'active': True, '__count': 1}]

    def search_ids(self, model, domain, limit):
        self.calls.append(('search_ids', model))
        rows = list(self.records.get(model, []))
        if any(c == ['active', '=', True] for c in domain if isinstance(c, list)):
            rows = [r for r in rows if r.get('active') is True]
        for clause in domain:
            if isinstance(clause, list) and clause[0] == 'id' and clause[1] == 'in':
                rows = [r for r in rows if r['id'] in clause[2]]
        return [r['id'] for r in rows[:limit]]

    def create(self, model, values):
        self.calls.append(('create', model))
        new_id = len(self.records.get(model, [])) + 1
        self.records.setdefault(model, []).append({'id': new_id, **values})
        return new_id

    def write(self, model, ids, values):
        self.calls.append(('write', model))
        for rec in self.records.get(model, []):
            if rec['id'] in ids:
                rec.update(values)
        return True

    def unlink(self, model, ids):
        self.calls.append(('unlink', model))
        self.records[model] = [r for r in self.records.get(model, []) if r['id'] not in ids]
        return True


class _RecordingAudit:
    def __init__(self) -> None:
        self.events: list[AuditEvent] = []

    def record(self, event: AuditEvent) -> None:
        self.events.append(event)


class TestMcpCoreUnit(unittest.TestCase):

    def _readonly_policy(self) -> Policy:
        return Policy(
            name='sales-ro',
            rules={
                'res.partner': ModelRule(
                    model='res.partner',
                    allow_read=True,
                    allow_search=True,
                    allow_aggregate=True,
                    max_limit=20,
                    allowed_fields=frozenset({'id', 'name', 'email', 'active'}),
                    extra_domain=(['active', '=', True],),
                ),
            },
        )

    def _readwrite_policy(self) -> Policy:
        return Policy(
            name='sales-rw',
            rules={
                'res.partner': ModelRule(
                    model='res.partner',
                    allow_read=True,
                    allow_search=True,
                    allow_create=True,
                    allow_write=True,
                    allow_unlink=True,
                    max_limit=20,
                    allowed_fields=frozenset({'id', 'name', 'email', 'active'}),
                    writable_fields=frozenset({'name', 'email'}),
                    extra_domain=(['active', '=', True],),
                ),
            },
        )

    def test_hard_denied_models_and_fields(self):
        for model in ('res.users.apikeys', 'ir.config_parameter', 'btwidea.mcp.token', 'ir.actions.server', 'ir.access', 'ir.actions.report'):
            self.assertTrue(is_model_hard_denied(model), model)
        self.assertFalse(is_model_hard_denied('res.partner'))

        for fld in ('password', 'totp_secret', 'partner_id.user_id.password', 'custom_api_key', 'webhook_secret', 'reset_token'):
            self.assertTrue(is_field_hard_denied(fld), fld)
        self.assertFalse(is_field_hard_denied('email'))
        self.assertFalse(is_field_hard_denied('country_id.name'))

    def test_default_deny_unlisted_model_and_hard_denied(self):
        policy = self._readonly_policy()
        with self.assertRaises(PolicyDecisionError) as ctx:
            policy.get_rule('sale.order', 'read')
        self.assertEqual(ctx.exception.reason_code, 'model_not_allowed')

        with self.assertRaises(PolicyDecisionError) as ctx2:
            policy.get_rule('ir.config_parameter', 'read')
        self.assertEqual(ctx2.exception.reason_code, 'model_hard_denied')

        # Even if someone injects a hard-denied model into Policy directly, it stays blocked.
        evil = Policy(name='evil', rules={'ir.config_parameter': ModelRule(model='ir.config_parameter', allow_read=True)})
        with self.assertRaises(PolicyDecisionError):
            evil.get_rule('ir.config_parameter', 'read')

    def test_domain_oracle_and_or_injection_defense(self):
        rule = self._readonly_policy().rules['res.partner']

        # Oracle filter against hard-denied field blocked
        with self.assertRaises(PolicyDecisionError) as ctx:
            validate_domain([['password', '=like', 'a%']], rule)
        self.assertEqual(ctx.exception.reason_code, 'domain_field_denied')

        # Dotted traversal into sensitive field blocked
        with self.assertRaises(PolicyDecisionError):
            validate_domain([['user_id.totp_secret', '!=', False]], rule)

        # Field outside allowlist blocked
        with self.assertRaises(PolicyDecisionError):
            validate_domain([['vat', '=', '123']], rule)

        # Unsupported operator blocked
        with self.assertRaises(PolicyDecisionError):
            validate_domain([['name', 'sql_exec', 'x']], rule)

        # OR-injection cannot bypass extra_domain because merge_domains wraps both sides with '&'
        user_dom = validate_domain(['|', ['name', 'ilike', 'a'], ['name', 'ilike', 'b']], rule)
        merged = merge_domains(rule.extra_domain, user_dom)
        self.assertEqual(merged[0], '&')
        self.assertEqual(merged[1], ['active', '=', True])
        self.assertEqual(merged[2], '|')

        # Malformed arity rejected
        with self.assertRaises(PolicyDecisionError):
            validate_domain(['|', ['name', '=', 'a']], rule)

    def test_sanitize_record_defense_in_depth(self):
        rule = self._readonly_policy().rules['res.partner']
        dirty = {'id': 1, 'name': 'Acme', 'password': 'leak', 'vat': 'hidden'}
        self.assertEqual(sanitize_record(dirty, rule), {'id': 1, 'name': 'Acme'})

    def test_tokens_and_constant_time_verify(self):
        plain, digest, prefix = generate_token()
        self.assertTrue(plain.startswith(TOKEN_PREFIX))
        self.assertEqual(hash_token(plain), digest)
        self.assertTrue(verify_token_hash(plain, digest))
        self.assertFalse(verify_token_hash(plain + 'x', digest))
        self.assertIn('...', prefix)
        self.assertEqual(extract_bearer_token(f'Bearer {plain}'), plain)
        self.assertIsNone(extract_bearer_token(f'Basic {plain}'))
        self.assertIsNone(extract_bearer_token('Bearer'))

    def test_origin_and_ip_validation(self):
        # Empty origin (CLI/desktop MCP clients) allowed
        self.assertTrue(is_origin_allowed(None, []))
        # Loopback allowed when allowlist empty
        self.assertTrue(is_origin_allowed('http://127.0.0.1:3000', []))
        self.assertTrue(is_origin_allowed('http://localhost:8080', []))
        # Arbitrary external browser origin denied (DNS rebinding defense)
        self.assertFalse(is_origin_allowed('https://evil.example', []))
        # Explicit allowlist enforced
        self.assertTrue(is_origin_allowed('https://app.btwidea.com', ['https://app.btwidea.com']))
        self.assertFalse(is_origin_allowed('https://evil.example', ['https://app.btwidea.com']))

        self.assertTrue(is_ip_allowed('10.0.1.5', ['10.0.0.0/8']))
        self.assertFalse(is_ip_allowed('192.168.1.5', ['10.0.0.0/8']))
        self.assertTrue(is_ip_allowed('203.0.113.10', []))

    def test_rate_limiter(self):
        limiter = SlidingWindowRateLimiter(window_seconds=60.0)
        self.assertEqual(limiter.allow('tok:1', 2, now=100.0)[0], True)
        self.assertEqual(limiter.allow('tok:1', 2, now=110.0)[0], True)
        allowed, retry = limiter.allow('tok:1', 2, now=120.0)
        self.assertFalse(allowed)
        self.assertGreaterEqual(retry, 1)
        # After window expires, allowed again
        self.assertEqual(limiter.allow('tok:1', 2, now=161.0)[0], True)

    def test_least_privilege_tools_and_dual_era_protocol(self):
        backend = _FakeBackend()
        audit = _RecordingAudit()
        dispatcher = MCPDispatcher(backend=backend, policy=self._readonly_policy(), audit_hook=audit)

        # Handshake era 2025-11-25
        init_resp, ver = dispatcher.dispatch({
            'jsonrpc': '2.0',
            'id': 1,
            'method': 'initialize',
            'params': {'protocolVersion': '2025-11-25', 'capabilities': {}, 'clientInfo': {'name': 't', 'version': '1'}},
        })
        self.assertEqual(ver, '2025-11-25')
        self.assertEqual(init_resp['result']['protocolVersion'], '2025-11-25')

        # Notification returns None
        notif_resp, _ = dispatcher.dispatch({'jsonrpc': '2.0', 'method': 'notifications/initialized'})
        self.assertIsNone(notif_resp)

        # Modern stateless 2026-07-28 via _meta without prior initialize
        list_resp, ver2 = dispatcher.dispatch({
            'jsonrpc': '2.0',
            'id': 2,
            'method': 'tools/list',
            'params': {'_meta': {PROTOCOL_VERSION_META_KEY: LATEST_PROTOCOL_VERSION}},
        })
        self.assertEqual(ver2, LATEST_PROTOCOL_VERSION)
        self.assertTrue(list_resp['result']['_meta']['stateless'])
        tool_names = [t['name'] for t in list_resp['result']['tools']]
        self.assertIn('odoo_search_read', tool_names)
        self.assertNotIn('odoo_create_record', tool_names)
        self.assertNotIn('odoo_update_record', tool_names)
        self.assertNotIn('odoo_delete_record', tool_names)

        # Conflicting header vs _meta rejected
        bad_ver, _ = dispatcher.dispatch(
            {'jsonrpc': '2.0', 'id': 3, 'method': 'ping', 'params': {'_meta': {PROTOCOL_VERSION_META_KEY: '2025-11-25'}}},
            header_version=LATEST_PROTOCOL_VERSION,
        )
        self.assertEqual(bad_ver['error']['code'], MCP_UNSUPPORTED_PROTOCOL_VERSION)

        # Unsupported version rejected
        bad_ver2, _ = dispatcher.dispatch({'jsonrpc': '2.0', 'id': 4, 'method': 'ping'}, header_version='1999-01-01')
        self.assertEqual(bad_ver2['error']['code'], MCP_UNSUPPORTED_PROTOCOL_VERSION)

    def test_search_describe_write_domain_checks(self):
        backend = _FakeBackend()
        ro_disp = MCPDispatcher(backend=backend, policy=self._readonly_policy())

        # Describe hides blocked password/api_key fields
        desc, _ = ro_disp.dispatch({
            'jsonrpc': '2.0',
            'id': 1,
            'method': 'tools/call',
            'params': {'name': 'odoo_describe_model', 'arguments': {'model': 'res.partner'}},
        })
        self.assertFalse(desc['result']['isError'])
        fields_meta = json.loads(desc['result']['content'][0]['text'])['fields']
        self.assertIn('name', fields_meta)
        self.assertNotIn('password', fields_meta)
        self.assertNotIn('api_key', fields_meta)

        # Search enforces extra_domain (active=True)
        sr, _ = ro_disp.dispatch({
            'jsonrpc': '2.0',
            'id': 2,
            'method': 'tools/call',
            'params': {'name': 'odoo_search_read', 'arguments': {'model': 'res.partner', 'fields': ['id', 'name'], 'limit': 999}},
        })
        data = json.loads(sr['result']['content'][0]['text'])
        self.assertEqual(data['limit'], 20)
        self.assertEqual(len(data['records']), 1)
        self.assertEqual(data['records'][0]['name'], 'Acme Corp')

        # Explicitly asking for forbidden field fails closed AND records denial reason_code
        audit_rec = _RecordingAudit()
        ro_disp_audit = MCPDispatcher(backend=backend, policy=self._readonly_policy(), audit_hook=audit_rec)
        bad_fld, _ = ro_disp_audit.dispatch({
            'jsonrpc': '2.0',
            'id': 3,
            'method': 'tools/call',
            'params': {'name': 'odoo_search_read', 'arguments': {'model': 'res.partner', 'fields': ['password']}},
        })
        self.assertTrue(bad_fld['result']['isError'])
        self.assertEqual(audit_rec.events[-1].status, 'denied')
        self.assertEqual(audit_rec.events[-1].reason_code, 'field_denied')

        # Read-write policy checks extra_domain BEFORE updating/deleting
        rw_disp = MCPDispatcher(backend=backend, policy=self._readwrite_policy())
        denied_upd, _ = rw_disp.dispatch({
            'jsonrpc': '2.0',
            'id': 4,
            'method': 'tools/call',
            'params': {'name': 'odoo_update_record', 'arguments': {'model': 'res.partner', 'ids': [2], 'values': {'name': 'Hacked'}}},
        })
        self.assertTrue(denied_upd['result']['isError'])
        self.assertEqual(backend.records['res.partner'][1]['name'], 'Old Corp')

        # Writing non-writable field ('active') denied
        denied_col, _ = rw_disp.dispatch({
            'jsonrpc': '2.0',
            'id': 5,
            'method': 'tools/call',
            'params': {'name': 'odoo_update_record', 'arguments': {'model': 'res.partner', 'ids': [1], 'values': {'active': False}}},
        })
        self.assertTrue(denied_col['result']['isError'])

        # Allowed write succeeds
        ok_upd, _ = rw_disp.dispatch({
            'jsonrpc': '2.0',
            'id': 6,
            'method': 'tools/call',
            'params': {'name': 'odoo_update_record', 'arguments': {'model': 'res.partner', 'ids': [1], 'values': {'name': 'Acme Updated'}}},
        })
        self.assertFalse(ok_upd['result']['isError'])
        self.assertEqual(backend.records['res.partner'][0]['name'], 'Acme Updated')

        # Resources work
        res_list, _ = rw_disp.dispatch({'jsonrpc': '2.0', 'id': 7, 'method': 'resources/list'})
        self.assertEqual(len(res_list['result']['resources']), 2)
        res_read, _ = rw_disp.dispatch({'jsonrpc': '2.0', 'id': 8, 'method': 'resources/read', 'params': {'uri': 'odoo://models'}})
        self.assertIn('res.partner', res_read['result']['contents'][0]['text'])

        # SSE framing helper
        sse = format_sse_message({'jsonrpc': '2.0', 'id': 1, 'result': {}})
        self.assertTrue(sse.startswith('event: message\ndata: '))
        self.assertTrue(sse.endswith('\n\n'))

    def test_supported_versions_constant(self):
        self.assertIn('2026-07-28', SUPPORTED_PROTOCOL_VERSIONS)
        self.assertIn('2025-11-25', SUPPORTED_PROTOCOL_VERSIONS)
        self.assertEqual(MCP_ACCESS_DENIED, -32010)

    def test_binary_fields_excluded_by_default(self):
        backend = _FakeBackend()
        # No allowed_fields specified: all normal fields readable, EXCEPT binary fields must be excluded.
        policy = Policy(
            name='open-except-binary',
            rules={
                'res.partner': ModelRule(
                    model='res.partner',
                    allow_read=True,
                    allow_search=True,
                ),
            },
        )
        disp = MCPDispatcher(backend=backend, policy=policy)
        desc, _ = disp.dispatch({
            'jsonrpc': '2.0',
            'id': 1,
            'method': 'tools/call',
            'params': {'name': 'odoo_describe_model', 'arguments': {'model': 'res.partner'}},
        })
        body = json.loads(desc['result']['content'][0]['text'])
        self.assertNotIn('avatar_1920', body['fields'])
        self.assertEqual(body['omitted_binary_fields'], 1)

        # Explicit request for binary field denied unless allowlisted
        bad_bin, _ = disp.dispatch({
            'jsonrpc': '2.0',
            'id': 2,
            'method': 'tools/call',
            'params': {'name': 'odoo_search_read', 'arguments': {'model': 'res.partner', 'fields': ['id', 'avatar_1920']}},
        })
        self.assertTrue(bad_bin['result']['isError'])
        self.assertIn('binary_field_denied', bad_bin['result']['content'][0]['text'])

    def test_response_byte_budget_pagination(self):
        backend = _FakeBackend()
        backend.records['res.partner'] = [
            {'id': i, 'name': f'Partner {i} ' + ('X' * 300), 'active': True, 'email': f'p{i}@example.test'}
            for i in range(1, 10)
        ]
        policy = Policy(
            name='tiny-budget',
            rules={
                'res.partner': ModelRule(
                    model='res.partner',
                    allow_read=True,
                    allow_search=True,
                    max_limit=50,
                    max_response_bytes=1024,
                    allowed_fields=frozenset({'id', 'name', 'email', 'active'}),
                ),
            },
        )
        disp = MCPDispatcher(backend=backend, policy=policy)
        resp, _ = disp.dispatch({
            'jsonrpc': '2.0',
            'id': 1,
            'method': 'tools/call',
            'params': {'name': 'odoo_search_read', 'arguments': {'model': 'res.partner', 'fields': ['id', 'name', 'email'], 'limit': 10}},
        })
        data = json.loads(resp['result']['content'][0]['text'])
        self.assertTrue(data['truncated'])
        self.assertLess(data['count'], 9)
        self.assertEqual(data['next_offset'], data['count'])
        self.assertEqual(data['omitted_count'], 9 - data['count'])
        self.assertLessEqual(data['response_bytes'], 1024)


if __name__ == '__main__':
    unittest.main()
