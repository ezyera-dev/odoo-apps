import xmlrpc.client
from unittest.mock import patch

from odoo.tests import HttpCase, tagged

from odoo.addons.ezyera_rpc_monitor.controllers import main


@tagged('post_install', '-at_install')
class TestRpcUsage(HttpCase):

    def setUp(self):
        super().setUp()
        self.env['rpc.usage'].search([]).unlink()

    def test_upsert_counts(self):
        Usage = self.env['rpc.usage']
        for _ in range(3):
            Usage._record_call('/xmlrpc/2', 'object', 'execute_kw', 'res.partner',
                               'search_read', self.env.uid, '1.2.3.4', 'python-xmlrpc')
        line = Usage.search([('model', '=', 'res.partner')])
        self.assertEqual(len(line), 1)
        self.assertEqual(line.call_count, 3)
        self.assertEqual(line.state, 'active')

    def test_parse(self):
        self.assertEqual(
            main._parse('object', 'execute_kw', ['db', '2', 'pw', 'sale.order', 'read', [[1]]], None),
            ('db', 'sale.order', 'read', 2))
        self.assertEqual(main._parse('common', 'authenticate', ['db', 'u', 'pw', {}], 2), ('db', '', '', 2))
        self.assertEqual(main._parse('common', 'version', [], {}), (None, '', '', None))

    def test_real_xmlrpc_call_is_recorded(self):
        # the test transaction is not visible to a new cursor, so capture the call
        calls = []
        with patch.object(main, 'record_legacy_call', lambda *a: calls.append(a)):
            url = f"{self.base_url()}/xmlrpc/2/object"
            body = xmlrpc.client.dumps(
                (self.env.cr.dbname, self.env.ref('base.user_admin').id, 'admin',
                 'res.partner', 'search_count', [[]]), 'execute_kw')
            res = self.url_open(url, data=body, headers={'Content-Type': 'text/xml'})
        self.assertEqual(res.status_code, 200)
        self.assertEqual(len(calls), 1)
        endpoint, service, method, params, _result = calls[0]
        self.assertEqual((endpoint, service, method), ('/xmlrpc/2', 'object', 'execute_kw'))
        self.assertEqual(params[3:5], ('res.partner', 'search_count'))

    def test_failed_login_not_recorded(self):
        calls = []
        orig = main.record_legacy_call
        with patch.object(main, 'record_legacy_call', lambda *a: calls.append(a) or orig(*a)):
            body = xmlrpc.client.dumps((self.env.cr.dbname, 'admin', 'wrong', {}), 'authenticate')
            self.url_open(f"{self.base_url()}/xmlrpc/2/common", data=body,
                          headers={'Content-Type': 'text/xml'})
        self.assertEqual(calls[0][4], False)
        self.assertFalse(self.env['rpc.usage'].search([('rpc_method', '=', 'authenticate')]))
