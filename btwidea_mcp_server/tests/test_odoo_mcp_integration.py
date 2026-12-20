"""Live Odoo 18 HttpCase integration tests for BTWIdea MCP Server."""

from __future__ import annotations

import json

from odoo.exceptions import ValidationError
from odoo.tests.common import HttpCase, tagged

from ..controllers.mcp_controller import _RATE_LIMITER


@tagged('post_install', '-at_install')
class TestOdooMcpIntegration(HttpCase):

    def setUp(self):
        super().setUp()
        _RATE_LIMITER.reset()
        self.icp = self.env['ir.config_parameter'].sudo()
        self.icp.set_param('btwidea_mcp_server.enabled', 'True')
        self.icp.set_param('btwidea_mcp_server.allowed_origins', 'https://trusted.example')
        self.icp.set_param('btwidea_mcp_server.allow_odoo_apikeys', 'False')

        # Create a restricted internal user (NOT admin / NOT superuser)
        self.analyst = self.env['res.users'].create({
            'name': 'MCP Analyst',
            'login': 'mcp_analyst_test',
            'email': 'mcp_analyst@example.test',
            'groups_id': [(6, 0, [self.env.ref('base.group_user').id])],
        })

        # Create policy with read/search/aggregate on res.partner only (default-deny everything else)
        self.partner_model = self.env['ir.model']._get('res.partner')
        self.policy = self.env['btwidea.mcp.policy'].create({
            'name': 'Test Partner Read-Only',
            'active': True,
        })
        self.policy.action_add_safe_partner_preset()

        self.token_rec = self.env['btwidea.mcp.token'].create({
            'name': 'Analyst Test Token',
            'user_id': self.analyst.id,
            'policy_id': self.policy.id,
            'rate_limit_per_min': 30,
        })
        self.plain_token = self.token_rec._issue_new_secret()

        self.active_partner = self.env['res.partner'].create({
            'name': 'BTWIdea Visible Partner',
            'email': 'visible@btwidea.test',
            'is_company': True,
            'active': True,
        })
        self.archived_partner = self.env['res.partner'].create({
            'name': 'BTWIdea Archived Partner',
            'active': False,
        })

    def _post_mcp(self, payload, token=None, headers=None):
        hdrs = {'Content-Type': 'application/json', 'Accept': 'application/json'}
        if token is not None:
            hdrs['Authorization'] = f'Bearer {token}'
        if headers:
            hdrs.update(headers)
        return self.url_open('/mcp', data=json.dumps(payload).encode('utf-8'), headers=hdrs)

    def test_01_kill_switch_and_transport_guards(self):
        # Kill-switch OFF returns 503
        self.icp.set_param('btwidea_mcp_server.enabled', 'False')
        self.assertEqual(self.url_open('/mcp/health').status_code, 503)
        resp = self._post_mcp({'jsonrpc': '2.0', 'id': 1, 'method': 'ping'}, token=self.plain_token)
        self.assertEqual(resp.status_code, 503)

        # Enable server
        self.icp.set_param('btwidea_mcp_server.enabled', 'True')
        self.assertEqual(self.url_open('/mcp/health').status_code, 200)

        # DNS rebinding: untrusted browser Origin -> 403
        bad_origin = self._post_mcp(
            {'jsonrpc': '2.0', 'id': 1, 'method': 'ping'},
            token=self.plain_token,
            headers={'Origin': 'https://attacker.example'},
        )
        self.assertEqual(bad_origin.status_code, 403)

        # Trusted Origin preflight OPTIONS -> 204
        opt = self.opener.options(
            f'{self.base_url()}/mcp',
            headers={'Origin': 'https://trusted.example'},
            timeout=10,
        )
        self.assertEqual(opt.status_code, 204)
        self.assertEqual(opt.headers.get('Access-Control-Allow-Origin'), 'https://trusted.example')

        # GET / DELETE -> 405
        self.assertEqual(self.url_open('/mcp').status_code, 405)
        self.assertEqual(self.opener.delete(f'{self.base_url()}/mcp', timeout=10).status_code, 405)

        # Missing / wrong token -> 401
        self.assertEqual(self._post_mcp({'jsonrpc': '2.0', 'id': 1, 'method': 'ping'}).status_code, 401)
        self.assertEqual(self._post_mcp({'jsonrpc': '2.0', 'id': 1, 'method': 'ping'}, token='not-a-valid-key').status_code, 401)

    def test_02_hard_denied_model_constraint(self):
        cfg_model = self.env['ir.model']._get('ir.config_parameter')
        with self.assertRaises(ValidationError):
            self.env['btwidea.mcp.model.rule'].create({
                'policy_id': self.policy.id,
                'model_id': cfg_model.id,
                'allow_read': True,
            })

    def test_03_end_to_end_mcp_and_default_deny(self):
        # Stateless 2026-07-28 call without prior initialize
        list_resp = self._post_mcp(
            {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list'},
            token=self.plain_token,
            headers={'MCP-Protocol-Version': '2026-07-28'},
        )
        self.assertEqual(list_resp.status_code, 200)
        self.assertEqual(list_resp.headers.get('MCP-Protocol-Version'), '2026-07-28')
        tools = [t['name'] for t in list_resp.json()['result']['tools']]
        self.assertIn('odoo_search_read', tools)
        self.assertNotIn('odoo_create_record', tools)
        self.assertNotIn('odoo_delete_record', tools)

        # whoami confirms non-superuser execution
        who_resp = self._post_mcp(
            {'jsonrpc': '2.0', 'id': 2, 'method': 'tools/call', 'params': {'name': 'odoo_whoami', 'arguments': {}}},
            token=self.plain_token,
        )
        who = json.loads(who_resp.json()['result']['content'][0]['text'])
        self.assertEqual(who['uid'], self.analyst.id)
        self.assertFalse(who['is_superuser'])

        # search_read returns active partner, excludes archived partner (extra_domain)
        sr_resp = self._post_mcp(
            {
                'jsonrpc': '2.0',
                'id': 3,
                'method': 'tools/call',
                'params': {
                    'name': 'odoo_search_read',
                    'arguments': {
                        'model': 'res.partner',
                        'domain': [['name', 'ilike', 'BTWIdea']],
                        'fields': ['id', 'name', 'email'],
                    },
                },
            },
            token=self.plain_token,
        )
        sr_data = json.loads(sr_resp.json()['result']['content'][0]['text'])
        names = [r['name'] for r in sr_data['records']]
        self.assertIn('BTWIdea Visible Partner', names)
        self.assertNotIn('BTWIdea Archived Partner', names)

        # Unlisted model denied
        denied_model = self._post_mcp(
            {
                'jsonrpc': '2.0',
                'id': 4,
                'method': 'tools/call',
                'params': {'name': 'odoo_search_read', 'arguments': {'model': 'res.users'}},
            },
            token=self.plain_token,
        )
        self.assertTrue(denied_model.json()['result']['isError'])

        # Oracle domain filter on blocked field denied
        denied_domain = self._post_mcp(
            {
                'jsonrpc': '2.0',
                'id': 5,
                'method': 'tools/call',
                'params': {'name': 'odoo_search_read', 'arguments': {'model': 'res.partner', 'domain': [['vat', '!=', False]]}},
            },
            token=self.plain_token,
        )
        self.assertTrue(denied_domain.json()['result']['isError'])

        # SSE response negotiation
        sse_resp = self._post_mcp(
            {'jsonrpc': '2.0', 'id': 6, 'method': 'ping'},
            token=self.plain_token,
            headers={'Accept': 'text/event-stream'},
        )
        self.assertEqual(sse_resp.status_code, 200)
        self.assertIn('text/event-stream', sse_resp.headers.get('Content-Type', ''))
        self.assertIn('event: message', sse_resp.text)

        # Batch array rejected
        batch_resp = self._post_mcp([{'jsonrpc': '2.0', 'id': 1, 'method': 'ping'}], token=self.plain_token)
        self.assertEqual(batch_resp.status_code, 400)

        # Unsupported version rejected
        bad_ver = self._post_mcp(
            {'jsonrpc': '2.0', 'id': 7, 'method': 'ping'},
            token=self.plain_token,
            headers={'MCP-Protocol-Version': '1999-01-01'},
        )
        self.assertEqual(bad_ver.status_code, 400)

        # Notification returns 202 empty body
        notif = self._post_mcp({'jsonrpc': '2.0', 'method': 'notifications/initialized'}, token=self.plain_token)
        self.assertEqual(notif.status_code, 202)

        # Revocation takes immediate effect
        self.token_rec.action_revoke_token()
        revoked_resp = self._post_mcp({'jsonrpc': '2.0', 'id': 8, 'method': 'ping'}, token=self.plain_token)
        self.assertEqual(revoked_resp.status_code, 401)

        # Operational logs recorded allowed and denied events
        logs = self.env['btwidea.mcp.log'].search([('token_id', '=', self.token_rec.id)])
        self.assertTrue(any(l.status == 'ok' for l in logs))
        self.assertTrue(any(l.status == 'denied' for l in logs))

    def test_04_permission_preview_multicompany_and_serialization(self):
        # Multi-company scoping: user belongs to both companies, token restricted to Company A only
        comp_a = self.env.company
        comp_b = self.env['res.company'].create({'name': 'BTWIdea Secondary Co'})
        self.analyst.write({'company_ids': [(6, 0, [comp_a.id, comp_b.id])], 'company_id': comp_a.id})
        self.token_rec.write({'allowed_company_ids': [(6, 0, [comp_a.id])]})

        # Multi-client snippets populated
        self.assertIn('/mcp', self.token_rec.config_snippet)
        self.assertIn('servers', self.token_rec.vscode_config_snippet)
        self.assertIn('curl -sS', self.token_rec.curl_smoke_snippet)

        # Effective Permission Preview wizard verdicts
        wiz = self.env['btwidea.mcp.permission.preview.wizard'].create({
            'token_id': self.token_rec.id,
            'test_model_name': 'res.partner',
            'test_operation': 'read',
            'test_field_name': 'email',
        })
        self.assertEqual(wiz.probe_verdict, 'ALLOW')
        self.assertEqual(wiz.effective_companies, comp_a.name)
        self.assertNotIn(comp_b.name, wiz.effective_companies)

        wiz.write({'test_field_name': 'password'})
        self.assertIn('DENY', wiz.probe_verdict)
        wiz.write({'test_model_name': 'ir.config_parameter', 'test_field_name': False})
        self.assertEqual(wiz.probe_verdict, 'DENY (model_hard_denied)')
        wiz.write({'test_model_name': 'res.partner', 'test_operation': 'unlink'})
        self.assertEqual(wiz.probe_verdict, 'DENY (operation_denied)')

        # Live whoami returns only Company A (no Company B leakage)
        who_resp = self._post_mcp(
            {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call', 'params': {'name': 'odoo_whoami', 'arguments': {}}},
            token=self.plain_token,
        )
        who = json.loads(who_resp.json()['result']['content'][0]['text'])
        comp_names = [c['name'] for c in who['allowed_companies']]
        self.assertEqual(comp_names, [comp_a.name])

        # Date/datetime fields serialize as ISO-8601 UTC string ending in 'Z'
        self.policy.rule_ids.write({
            'allowed_fields': 'id,name,active,create_date',
        })
        sr_resp = self._post_mcp(
            {
                'jsonrpc': '2.0',
                'id': 2,
                'method': 'tools/call',
                'params': {
                    'name': 'odoo_search_read',
                    'arguments': {'model': 'res.partner', 'domain': [['id', '=', self.active_partner.id]], 'fields': ['id', 'create_date']},
                },
            },
            token=self.plain_token,
        )
        rec = json.loads(sr_resp.json()['result']['content'][0]['text'])['records'][0]
        self.assertTrue(rec['create_date'].endswith('Z'), rec['create_date'])
        self.assertIn('T', rec['create_date'])
