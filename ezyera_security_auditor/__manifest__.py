{
    'name': 'Security Audit | Access Rights Checker | Who Can See What | User Permissions | Record Rules | Odoo 18',
    'summary': 'See what each user can really access in Odoo 18 and find risky access rights, record rules, admins and API keys',
    'version': '18.0.1.0.0',
    'category': 'Administration',
    'author': 'EzyEra',
    'website': 'https://github.com/ezyera-dev',
    'license': 'LGPL-3',
    'depends': ['base'],
    'data': [
        'security/ir.model.access.csv',
        'views/security_risk_finding_views.xml',
        'wizard/security_access_check_views.xml',
        'views/menus.xml',
    ],
    'images': ['static/description/banner.png'],
    'installable': True,
    'application': False,
}
