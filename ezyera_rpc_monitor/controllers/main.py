"""Count calls to the legacy /xmlrpc and /jsonrpc endpoints.

Only calls that succeed are recorded, so random or failed requests cannot
fill the table. Passwords and API keys are never stored.
"""
import logging
import xmlrpc.client

from odoo.http import request, route
from odoo.modules.registry import Registry
from odoo.addons.rpc.controllers import RPC

_logger = logging.getLogger(__name__)


def _parse(service, method, params, result):
    """Return (db, model, model_method, uid) for a legacy RPC call."""
    params = list(params or [])
    if service == 'object' and method in ('execute', 'execute_kw') and len(params) >= 5:
        db, uid, _passwd, model, model_method = params[:5]
        try:
            uid = int(uid)
        except (TypeError, ValueError):
            uid = None
        return db, model, model_method, uid
    if service == 'common' and method in ('authenticate', 'login') and params:
        uid = result if isinstance(result, int) and not isinstance(result, bool) else None
        return params[0], '', '', uid
    return None, '', '', None


def record_legacy_call(endpoint, service, method, params, result):
    try:
        db, model, model_method, uid = _parse(service, method, params, result)
        if not db or not isinstance(db, str):
            return
        if service == 'common' and not uid:
            return  # failed login: nothing to report
        registry = Registry(db)
        if 'rpc.usage' not in registry:
            return  # module not installed in this database
        httpreq = request.httprequest if request else None
        ip = httpreq.remote_addr if httpreq else ''
        user_agent = httpreq.headers.get('User-Agent', '') if httpreq else ''
        with registry.cursor() as cr:
            from odoo import api
            env = api.Environment(cr, 1, {})
            env['rpc.usage']._record_call(
                endpoint, service, method, str(model or ''), str(model_method or ''),
                uid, ip, user_agent,
            )
    except Exception:  # never break the integration because of the monitor
        _logger.debug("rpc usage monitor: could not record call", exc_info=True)


class RPCMonitored(RPC):

    def _xmlrpc(self, service):
        response = super()._xmlrpc(service)
        try:
            params, method = xmlrpc.client.loads(request.httprequest.get_data(), use_datetime=True)
            result = None
            if service == 'common' and method in ('authenticate', 'login'):
                result = xmlrpc.client.loads(response.encode() if isinstance(response, str) else response)[0][0]
            path = request.httprequest.path
            endpoint = '/xmlrpc/2' if path.startswith('/xmlrpc/2/') else '/xmlrpc'
            record_legacy_call(endpoint, service, method, params, result)
        except Exception:
            _logger.debug("rpc usage monitor: could not parse xmlrpc call", exc_info=True)
        return response

    @route()
    def jsonrpc(self, service, method, args):
        result = super().jsonrpc(service, method, args)
        record_legacy_call('/jsonrpc', service, method, args, result)
        return result
