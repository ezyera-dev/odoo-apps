{
    'name': 'XML-RPC Usage Monitor | Odoo 22 Readiness | Odoo 19 | JSON-2 Migration | API Calls Log',
    'summary': 'Find every user, model and method still calling /xmlrpc or /jsonrpc before Odoo 22 removes them',
    'version': '19.0.1.0.0',
    'category': 'Administration',
    'author': 'EzyEra',
    'website': 'https://github.com/ezyera-dev',
    'license': 'LGPL-3',
    'depends': ['base', 'rpc'],
    'data': [
        'security/ir.model.access.csv',
        'views/rpc_usage_views.xml',
    ],
    'images': ['static/description/banner.png'],
    'installable': True,
    'application': False,
}
