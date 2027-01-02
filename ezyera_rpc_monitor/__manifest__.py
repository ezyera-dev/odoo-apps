{
    'name': 'XML-RPC Usage Monitor | Odoo 22 Readiness | JSON-2 Migration | API Calls Log',
    'summary': 'Find every user, model and method still calling /xmlrpc or /jsonrpc before Odoo 22 removes them',
    'version': '20.0.1.0.2',
    'category': 'Administration',
    'author': 'EzyEra',
    'website': 'https://github.com/ezyera-dev',
    'license': 'LGPL-3',
    'depends': ['base', 'rpc'],
    'data': [
        'security/ir.access.csv',
        'views/rpc_usage_views.xml',
    ],
    'images': ['static/description/banner.png'],
    'installable': True,
    'application': False,
}
