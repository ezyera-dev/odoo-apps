import logging

from odoo import api, fields, models

_logger = logging.getLogger(__name__)

# common-service methods that are not tied to a model
COMMON_METHODS = ('authenticate', 'login', 'version', 'about')


class RpcUsage(models.Model):
    """One line per legacy endpoint + user + model + method.

    Counters are updated with an UPSERT, so the table stays small however
    many calls an integration makes.
    """
    _name = 'rpc.usage'
    _description = 'Legacy RPC usage (XML-RPC / JSON-RPC)'
    _order = 'last_seen desc'
    _rec_name = 'call_name'

    endpoint = fields.Selection([
        ('/xmlrpc', '/xmlrpc'),
        ('/xmlrpc/2', '/xmlrpc/2'),
        ('/jsonrpc', '/jsonrpc'),
    ], required=True, readonly=True)
    service = fields.Char(required=True, readonly=True, help="object or common")
    rpc_method = fields.Char('RPC method', required=True, readonly=True,
                             help="execute_kw, execute, authenticate, ...")
    model = fields.Char(readonly=True, default='')
    method = fields.Char(readonly=True, default='')
    user_id = fields.Many2one('res.users', readonly=True, ondelete='cascade', index=True)
    call_count = fields.Integer('Calls', readonly=True, default=0)
    first_seen = fields.Datetime(readonly=True)
    last_seen = fields.Datetime(readonly=True)
    last_ip = fields.Char('Last IP address', readonly=True)
    last_user_agent = fields.Char(readonly=True)
    call_name = fields.Char('Call', compute='_compute_call_name')
    state = fields.Selection([
        ('active', 'Still in use'),
        ('quiet', 'Not seen for 30 days'),
    ], compute='_compute_state')

    _usage_key = models.UniqueIndex(
        '(endpoint, service, rpc_method, model, method, COALESCE(user_id, 0))'
    )

    @api.depends('service', 'rpc_method', 'model', 'method')
    def _compute_call_name(self):
        for rec in self:
            if rec.model:
                rec.call_name = f"{rec.model}.{rec.method}"
            else:
                rec.call_name = f"{rec.service}.{rec.rpc_method}"

    @api.depends('last_seen')
    def _compute_state(self):
        limit = fields.Datetime.subtract(fields.Datetime.now(), days=30)
        for rec in self:
            rec.state = 'quiet' if rec.last_seen and rec.last_seen < limit else 'active'

    @api.model
    def _record_call(self, endpoint, service, rpc_method, model, method, uid, ip, user_agent):
        """Add one call to the counters (insert or update in one statement)."""
        self.env.cr.execute("""
            INSERT INTO rpc_usage (endpoint, service, rpc_method, model, method, user_id,
                                   call_count, first_seen, last_seen, last_ip, last_user_agent,
                                   create_uid, write_uid, create_date, write_date)
            VALUES (%(endpoint)s, %(service)s, %(rpc_method)s, %(model)s, %(method)s, %(uid)s,
                    1, date_trunc('second', now() at time zone 'UTC'), date_trunc('second', now() at time zone 'UTC'), %(ip)s, %(ua)s,
                    1, 1, date_trunc('second', now() at time zone 'UTC'), date_trunc('second', now() at time zone 'UTC'))
            ON CONFLICT (endpoint, service, rpc_method, model, method, COALESCE(user_id, 0))
            DO UPDATE SET call_count = rpc_usage.call_count + 1,
                          last_seen = EXCLUDED.last_seen,
                          last_ip = EXCLUDED.last_ip,
                          last_user_agent = EXCLUDED.last_user_agent,
                          write_date = EXCLUDED.write_date
        """, {
            'endpoint': endpoint, 'service': service, 'rpc_method': rpc_method,
            'model': model or '', 'method': method or '',
            'uid': uid or None, 'ip': (ip or '')[:64], 'ua': (user_agent or '')[:255],
        })
