from odoo.tests import TransactionCase, tagged


@tagged('post_install', '-at_install')
class TestSecurityAuditor(TransactionCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.Finding = cls.env['security.risk.finding']
        cls.partner_model = cls.env['ir.model']._get('res.partner')
        cls.tag_model = cls.env['ir.model']._get('res.partner.category')
        cls.portal_group = cls.env.ref('base.group_portal')
        groups_field = 'group_ids' if 'group_ids' in cls.env['res.users']._fields else 'groups_id'
        cls.internal_user = cls.env['res.users'].create({
            'name': 'Audit Internal', 'login': 'audit_internal',
            groups_field: [(6, 0, [cls.env.ref('base.group_user').id])],
        })
        cls.portal_user = cls.env['res.users'].create({
            'name': 'Audit Portal', 'login': 'audit_portal',
            groups_field: [(6, 0, [cls.portal_group.id])],
        })

    def _scan(self):
        self.Finding.action_run_scan()
        return self.Finding.search([])

    def _access(self, name, model, group, r=1, w=0, c=0, u=0):
        return self.env['ir.model.access'].create({
            'name': name, 'model_id': model.id, 'group_id': group.id if group else False,
            'perm_read': r, 'perm_write': w, 'perm_create': c, 'perm_unlink': u,
        })

    def test_portal_write_without_rule_is_high(self):
        access = self._access('Leaky portal tag write', self.tag_model, self.portal_group, w=1)
        high = self._scan().filtered(lambda f: f.model_access_id == access and f.severity == 'high')
        self.assertEqual(high.category, 'share_access')

    def test_company_only_rule_does_not_hide_portal_leak(self):
        access = self._access('Portal tag write', self.tag_model, self.portal_group, w=1)
        self.env['ir.rule'].create({
            'name': 'Tag company', 'model_id': self.tag_model.id,
            'domain_force': "[('create_uid.company_id', 'in', company_ids)]",
        })
        high = self._scan().filtered(lambda f: f.model_access_id == access and f.severity == 'high')
        self.assertTrue(high, "a company-only global rule must not count as protecting portal data")

    def test_portal_write_with_group_rule_is_not_high(self):
        access = self._access('Portal tag write limited', self.tag_model, self.portal_group, w=1)
        self.env['ir.rule'].create({
            'name': 'Portal own tags', 'model_id': self.tag_model.id,
            'groups': [(6, 0, [self.portal_group.id])],
            'domain_force': "[('create_uid', '=', user.id)]",
        })
        high = self._scan().filtered(lambda f: f.model_access_id == access and f.severity == 'high')
        self.assertFalse(high)

    def test_accepted_finding_survives_rescan(self):
        access = self._access('Portal tag write', self.tag_model, self.portal_group, w=1)
        finding = self._scan().filtered(lambda f: f.model_access_id == access and f.severity == 'high')
        finding.action_accept()
        again = self._scan().filtered(lambda f: f.model_access_id == access and f.severity == 'high')
        self.assertEqual(again.state, 'accepted')

    def test_group_rule_that_opens_everything(self):
        group_a = self.env['res.groups'].create({'name': 'Audit A'})
        group_b = self.env['res.groups'].create({'name': 'Audit B'})
        self.env['ir.rule'].create({
            'name': 'A own', 'model_id': self.tag_model.id, 'groups': [(6, 0, [group_a.id])],
            'domain_force': "[('create_uid', '=', user.id)]",
        })
        open_rule = self.env['ir.rule'].create({
            'name': 'B all', 'model_id': self.tag_model.id, 'groups': [(6, 0, [group_b.id])],
            'domain_force': "[(1, '=', 1)]",
        })
        findings = self._scan().filtered(lambda f: f.rule_id == open_rule)
        self.assertIn('or_override', findings.mapped('category'))

    def test_custom_global_rule_is_low(self):
        rule = self.env['ir.rule'].create({
            'name': 'Only active tags', 'model_id': self.tag_model.id,
            'domain_force': "[('active', '=', True)]",
        })
        finding = self._scan().filtered(lambda f: f.rule_id == rule)
        self.assertEqual(finding.category, 'restriction')
        self.assertEqual(finding.severity, 'low')

    def test_archived_standard_global_rule_is_high(self):
        rule = self.env.ref('base.res_partner_rule')
        rule.active = False
        finding = self._scan().filtered(lambda f: f.rule_id == rule)
        self.assertEqual(finding.severity, 'high')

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
        self.assertTrue(check.model_access_ids)
        self.assertTrue(check.rule_ids)   # res.partner has global rules

        portal_check = self.env['security.access.check'].create({
            'user_id': self.portal_user.id,
            'model_id': self.env['ir.model']._get('ir.model.access').id,
        })
        portal_check.action_check()
        self.assertFalse(any(portal_check.line_ids.mapped('allowed')))

    def test_who_can_see_what_applies_group_rule(self):
        group = self.env['res.groups'].create({'name': 'Audit own tags'})
        self.internal_user.write({'group_ids' if 'group_ids' in self.internal_user._fields else 'groups_id':
                                  [(4, group.id)]})
        self.env['ir.rule'].create({
            'name': 'Own tags only', 'model_id': self.tag_model.id, 'groups': [(6, 0, [group.id])],
            'domain_force': "[('create_uid', '=', user.id)]",
        })
        self.env['res.partner.category'].create({'name': 'Admin tag'})
        check = self.env['security.access.check'].create({
            'user_id': self.internal_user.id, 'model_id': self.tag_model.id,
        })
        check.action_check()
        read = check.line_ids.filtered(lambda l: l.operation == 'Read')
        self.assertTrue(read.allowed)
        self.assertEqual(read.record_count, 0, "the user created no tags, so the rule hides them all")
        self.assertIn('create_uid', read.domain)
