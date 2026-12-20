{
    'name': 'Security Audit | Access Rights Checker | Who Can See What | User Permissions | Odoo 20',
    'summary': 'Security audit for Odoo 20: check access rights, record rules and user permissions, find risky ir.access lines, admins and API keys, and see who can see what',
    'version': '20.0.1.0.0',
    'category': 'Administration',
    'author': 'EzyEra',
    'website': 'https://github.com/ezyera-dev',
    'license': 'LGPL-3',
    'depends': ['base'],
    'data': [
        'security/ir.access.csv',
        'views/security_risk_finding_views.xml',
        'wizard/security_access_check_views.xml',
        'views/menus.xml',
    ],
    'images': ['static/description/banner.png'],
    'installable': True,
    'application': False,
}
