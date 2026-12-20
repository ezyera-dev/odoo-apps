from odoo.tests import TransactionCase, tagged


@tagged('post_install', '-at_install')
class TestSecurityAuditor(TransactionCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.Finding = cls.env['security.risk.finding']
        cls.partner_model = cls.env['ir.model']._get('res.partner')
        cls.portal_group = cls.env.ref('base.group_portal')
        cls.internal_user = cls.env['res.users'].create({
            'name': 'Audit Internal', 'login': 'audit_internal',
            'group_ids': [(6, 0, [cls.env.ref('base.group_user').id])],
        })
        cls.portal_user = cls.env['res.users'].create({
            'name': 'Audit Portal', 'login': 'audit_portal',
            'group_ids': [(6, 0, [cls.portal_group.id])],
        })

    def _scan(self):
        self.Finding.action_run_scan()
        return self.Finding.search([])

    def test_portal_write_without_domain_is_high(self):
        access = self.env['ir.access'].create({
            'name': 'Leaky portal partner write', 'model_id': self.partner_model.id,
            'group_id': self.portal_group.id, 'operation': 'ru',
        })
        findings = self._scan().filtered(lambda f: f.access_id == access)
        high = findings.filtered(lambda f: f.severity == 'high')
        self.assertEqual(high.category, 'share_access')

    def test_accepted_finding_survives_rescan(self):
        access = self.env['ir.access'].create({
            'name': 'Portal partner write', 'model_id': self.partner_model.id,
            'group_id': self.portal_group.id, 'operation': 'u',
        })
        finding = self._scan().filtered(lambda f: f.access_id == access and f.severity == 'high')
        finding.action_accept()
        again = self._scan().filtered(lambda f: f.access_id == access and f.severity == 'high')
        self.assertEqual(again.state, 'accepted')

    def test_or_override_detected(self):
        model = self.env['ir.model']._get('res.partner.category')
        group_a = self.env['res.groups'].create({'name': 'Audit A'})
        group_b = self.env['res.groups'].create({'name': 'Audit B'})
        self.env['ir.access'].create({
            'name': 'A restricted', 'model_id': model.id, 'group_id': group_a.id,
            'operation': 'r', 'domain': "[('create_uid', '=', user.id)]",
        })
        open_line = self.env['ir.access'].create({
            'name': 'B open', 'model_id': model.id, 'group_id': group_b.id, 'operation': 'r',
        })
        findings = self._scan().filtered(lambda f: f.access_id == open_line)
        self.assertIn('or_override', findings.mapped('category'))

    def test_admin_listed(self):
        admins = self._scan().filtered(lambda f: f.category == 'admin' and f.user_id)
        self.assertIn(self.env.ref('base.user_admin'), admins.mapped('user_id'))

    def test_who_can_see_what(self):
        check = self.env['security.access.check'].create({
            'user_id': self.internal_user.id, 'model_id': self.partner_model.id,
        })
        check.action_check()
        read = check.line_ids.filtered(lambda l: l.operation == 'Read')
        self.assertTrue(read.allowed)
        self.assertGreater(read.record_count, 0)
        self.assertTrue(check.access_ids)

        portal_check = self.env['security.access.check'].create({
            'user_id': self.portal_user.id,
            'model_id': self.env['ir.model']._get('ir.access').id,
        })
        portal_check.action_check()
        self.assertFalse(any(portal_check.line_ids.mapped('allowed')))
