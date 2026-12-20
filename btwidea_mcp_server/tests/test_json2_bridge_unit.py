"""Offline unit tests for the Odoo 19/20 JSON-2 API client and stdio bridge."""

from __future__ import annotations

import json
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from mcp_core.json2_client import OdooJSON2Backend
from mcp_core.policy import Policy
from mcp_core.protocol import MCPDispatcher


class _MockJSON2Handler(BaseHTTPRequestHandler):
    received: list[dict] = []

    def do_POST(self):
        length = int(self.headers.get('Content-Length') or 0)
        body = json.loads(self.rfile.read(length).decode('utf-8')) if length else {}
        self.__class__.received.append({
            'path': self.path,
            'auth': self.headers.get('Authorization'),
            'db': self.headers.get('X-Odoo-Database'),
            'body': body,
        })
        if self.headers.get('Authorization') != 'bearer test-key-123':
            self.send_response(401)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({'message': 'Invalid API key'}).encode('utf-8'))
            return

        if self.path == '/json/2/res.partner/fields_get':
            resp = {
                'id': {'type': 'integer', 'string': 'ID'},
                'name': {'type': 'char', 'string': 'Name'},
                'password': {'type': 'char', 'string': 'Password'},
            }
        elif self.path == '/json/2/res.partner/search_read':
            resp = [{'id': 1, 'name': 'Northstar Cloud'}]
        elif self.path == '/json/2/res.partner/formatted_read_group':
            resp = [{'is_company': True, '__count': 1}]
        else:
            self.send_response(404)
            self.end_headers()
            return

        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(json.dumps(resp).encode('utf-8'))

    def log_message(self, fmt, *args):
        return


class TestJSON2BridgeUnit(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(('127.0.0.1', 0), _MockJSON2Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        _MockJSON2Handler.received.clear()

    def test_json2_search_read_and_policy_enforcement(self):
        backend = OdooJSON2Backend(
            base_url=f'http://127.0.0.1:{self.port}',
            api_key='test-key-123',
            database='odoo20_demo',
        )
        policy = Policy.from_dict({
            'name': 'json2-ro',
            'active': True,
            'models': {
                'res.partner': {
                    'operations': ['read', 'search', 'aggregate'],
                    'allowed_fields': ['id', 'name', 'is_company'],
                    'max_limit': 10,
                },
                'ir.config_parameter': {
                    'operations': ['read', 'search'],
                },
            },
        })
        # Hard-denied model stripped even from JSON policy file
        self.assertNotIn('ir.config_parameter', policy.rules)

        dispatcher = MCPDispatcher(backend=backend, policy=policy)

        # Denied model triggers ZERO outbound HTTP requests
        denied, _ = dispatcher.dispatch({
            'jsonrpc': '2.0',
            'id': 1,
            'method': 'tools/call',
            'params': {'name': 'odoo_search_read', 'arguments': {'model': 'sale.order'}},
        })
        self.assertTrue(denied['result']['isError'])
        self.assertEqual(len(_MockJSON2Handler.received), 0)

        # Allowed search_read hits /json/2/res.partner/search_read with bearer header
        ok, _ = dispatcher.dispatch({
            'jsonrpc': '2.0',
            'id': 2,
            'method': 'tools/call',
            'params': {'name': 'odoo_search_read', 'arguments': {'model': 'res.partner', 'fields': ['id', 'name']}},
        })
        self.assertFalse(ok['result']['isError'])
        payload = json.loads(ok['result']['content'][0]['text'])
        self.assertEqual(payload['records'][0]['name'], 'Northstar Cloud')
        paths = [r['path'] for r in _MockJSON2Handler.received]
        self.assertIn('/json/2/res.partner/search_read', paths)
        self.assertEqual(_MockJSON2Handler.received[0]['auth'], 'bearer test-key-123')
        self.assertEqual(_MockJSON2Handler.received[0]['db'], 'odoo20_demo')

        # Grouping by disallowed field is rejected BEFORE any HTTP call
        before = len(_MockJSON2Handler.received)
        denied_grp, _ = dispatcher.dispatch({
            'jsonrpc': '2.0',
            'id': 4,
            'method': 'tools/call',
            'params': {
                'name': 'odoo_read_group',
                'arguments': {'model': 'res.partner', 'fields': ['id:count'], 'groupby': ['vat']},
            },
        })
        self.assertTrue(denied_grp['result']['isError'])
        self.assertEqual(len(_MockJSON2Handler.received), before)

        # Aggregate calls formatted_read_group
        agg, _ = dispatcher.dispatch({
            'jsonrpc': '2.0',
            'id': 3,
            'method': 'tools/call',
            'params': {
                'name': 'odoo_read_group',
                'arguments': {'model': 'res.partner', 'fields': ['id:count'], 'groupby': ['is_company']},
            },
        })
        self.assertFalse(agg['result']['isError'])
        self.assertTrue(any(r['path'] == '/json/2/res.partner/formatted_read_group' for r in _MockJSON2Handler.received))


if __name__ == '__main__':
    unittest.main()
