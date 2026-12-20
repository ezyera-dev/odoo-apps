{
    'name': 'Security Risk Auditor',
    'summary': 'See who can access what in Odoo 20 and find risky access rules, admins and API keys',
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
