from datetime import timedelta

from odoo import api, fields, models

SEVERITY = [('high', 'High'), ('medium', 'Medium'), ('low', 'Low')]
CATEGORY = [
    ('share_access', 'Portal/public access'),
    ('broad_access', 'Broad internal access'),
    ('or_override', 'Unrestricted permission next to restricted ones'),
    ('archived_rule', 'Archived standard access'),
    ('restriction', 'Custom restriction'),
    ('admin', 'Administrator'),
    ('api_key', 'API key'),
    ('inactive_user', 'Inactive user'),
]
OPERATION_NAMES = {'c': 'create', 'r': 'read', 'u': 'write', 'd': 'delete'}
INACTIVE_DAYS = 90


def _ops_text(operation):
    return ', '.join(OPERATION_NAMES[o] for o in operation)


class SecurityRiskFinding(models.Model):
    _name = 'security.risk.finding'
    _description = 'Security Risk Finding'
    _order = 'severity_rank, category, id'

    name = fields.Char(required=True)
    key = fields.Char(index=True, readonly=True, help="Identifies the same finding across scans")
    severity = fields.Selection(SEVERITY, required=True)
    severity_rank = fields.Integer(compute='_compute_severity_rank', store=True)
    category = fields.Selection(CATEGORY, required=True)
    state = fields.Selection(
        [('open', 'Open'), ('accepted', 'Accepted risk')],
        default='open', required=True,
        help="Accepted findings are kept by the next scans and hidden from the default view.",
    )
    user_id = fields.Many2one('res.users', string='User', ondelete='cascade')
    group_id = fields.Many2one('res.groups', string='Group', ondelete='cascade')
    model_id = fields.Many2one('ir.model', string='Model', ondelete='cascade')
    access_id = fields.Many2one('ir.access', string='Access line', ondelete='cascade',
                                context={'active_test': False})
    detail = fields.Text()
    recommendation = fields.Text()
    scan_date = fields.Datetime(readonly=True)

    @api.depends('severity')
    def _compute_severity_rank(self):
        rank = {'high': 1, 'medium': 2, 'low': 3}
        for finding in self:
            finding.severity_rank = rank.get(finding.severity, 9)

    def action_accept(self):
        self.write({'state': 'accepted'})

    def action_reopen(self):
        self.write({'state': 'open'})

    def action_open_access(self):
        self.ensure_one()
        return {
            'type': 'ir.actions.act_window',
            'res_model': 'ir.access',
            'res_id': self.access_id.id,
            'view_mode': 'form',
            'target': 'current',
        }

    # ------------------------------------------------------------------ scan
    @api.model
    def action_run_scan(self):
        """Recompute all findings. Accepted findings keep their state."""
        accepted_keys = set(self.search([('state', '=', 'accepted')]).mapped('key'))
        self.search([]).unlink()
        now = fields.Datetime.now()
        vals_list = []
        for vals in self._collect_findings():
            vals['scan_date'] = now
            if vals['key'] in accepted_keys:
                vals['state'] = 'accepted'
            vals_list.append(vals)
        self.create(vals_list)
        return {
            'type': 'ir.actions.act_window',
            'name': self.env._('Security Risk Findings'),
            'res_model': self._name,
            'view_mode': 'list,form',
            'context': {'search_default_open': 1, 'search_default_group_severity': 1},
            'target': 'main',
        }

    def _collect_findings(self):
        findings = []
        findings += self._check_access_lines()
        findings += self._check_admins()
        findings += self._check_api_keys()
        findings += self._check_inactive_users()
        return findings

    def _access_lines(self, active=True):
        return self.env['ir.access'].sudo().with_context(active_test=False).search(
            [('active', '=', active)])

    def _external_groups(self):
        """Portal and public groups, plus any group that implies them."""
        base = self.env.ref('base.group_portal') | self.env.ref('base.group_public')
        Groups = self.env['res.groups'].sudo()
        return base | Groups.search([('all_implied_ids', 'in', base.ids)])

    def _check_access_lines(self):
        res = []
        external = self._external_groups()
        Access = self.env['ir.access'].sudo()
        lines = self._access_lines()
        group_user = self.env.ref('base.group_user')
        by_model = {}
        for line in lines.filtered(lambda a: a.group_id):
            by_model.setdefault(line.model_id.id, Access)
            by_model[line.model_id.id] |= line

        for line in lines:
            model = line.model_id
            if model.transient or model.abstract:
                continue  # wizards and abstract models hold no stored business data
            unrestricted = not (line.domain or '').strip() or line.domain.strip() in ('[]', '()')
            if line.group_id and line.group_id in external and unrestricted:
                writes = set(line.operation) & set('cud')
                if writes:
                    res.append(self._vals(
                        'share_access', 'high', f'share-write:{line.id}',
                        f"{line.group_id.display_name} can {_ops_text(''.join(sorted(writes, key='crud'.index)))} ALL {model.model} records",
                        access=line, group=line.group_id, model=model,
                        detail="A portal or public group has a permission without a domain that "
                               "lets it change records. Portal and public users are outside your company.",
                        recommendation="Add a domain that limits the line to the user's own records, "
                                       "for example [('partner_id', 'child_of', [user.commercial_partner_id.id])], "
                                       "or remove the write/create/delete operations."))
                elif not line.is_standard:
                    res.append(self._vals(
                        'share_access', 'medium', f'share-read:{line.id}',
                        f"{line.group_id.display_name} can read ALL {model.model} records (custom line)",
                        access=line, group=line.group_id, model=model,
                        detail="A custom permission gives portal or public users read access to every record of this model.",
                        recommendation="Check that every record of this model is meant to be visible to external users; "
                                       "otherwise add a domain."))

            if (line.group_id == group_user and unrestricted and 'd' in line.operation
                    and not line.is_standard):
                res.append(self._vals(
                    'broad_access', 'medium', f'broad-delete:{line.id}',
                    f"Every internal user can delete ALL {model.model} records (custom line)",
                    access=line, group=line.group_id, model=model,
                    detail="A custom permission for Internal User has delete without a domain.",
                    recommendation="Give delete to a manager group only, or add a domain."))

            if line.group_id and unrestricted and not line.is_standard:
                restricted = by_model.get(model.id, Access).filtered(
                    lambda a: a != line and (a.domain or '').strip() not in ('', '[]', '()')
                    and set(a.operation) & set(line.operation))
                if restricted:
                    res.append(self._vals(
                        'or_override', 'medium', f'or-override:{line.id}',
                        f"{line.group_id.display_name} has unrestricted '{line.operation}' on {model.model} "
                        f"while {len(restricted)} other permission(s) use a domain",
                        access=line, group=line.group_id, model=model,
                        detail="In Odoo 20, permissions add up with OR. Users who are in this group and in a "
                               "restricted group see ALL records: " + ', '.join(restricted.mapped('name')),
                        recommendation="Confirm this group should bypass the other domains (usually only managers). "
                                       "If not, add a domain to this line."))

            if not line.group_id and not line.is_standard:
                res.append(self._vals(
                    'restriction', 'low', f'restriction:{line.id}',
                    f"Custom restriction on {model.model} applies to every user, including administrators",
                    access=line, model=model,
                    detail=f"Domain: {line.domain or '(empty)'}",
                    recommendation="Test this as an administrator too; only sudo() bypasses restrictions."))

        active_std_restrictions = lines.filtered(lambda a: not a.group_id and a.is_standard)
        for line in self._access_lines(active=False).filtered('is_standard'):
            if line.group_id:
                continue
            if active_std_restrictions.filtered(lambda a: a.model_id == line.model_id):
                continue  # a module replaced it with its own restriction (e.g. eCommerce pricelists)
            res.append(self._vals(
                'archived_rule', 'high', f'archived-restriction:{line.id}',
                f"Standard restriction '{line.name}' on {line.model_id.model} is archived",
                access=line, model=line.model_id,
                detail="Archiving a restriction widens access for every user (for example multi-company "
                       "isolation stops applying). Customizing a standard line archives it on purpose; "
                       "check that an active copy replaces it.",
                recommendation="Unarchive it, or make sure an active customized copy enforces the same limit."))
        return res

    def _internal_users(self):
        return self.env['res.users'].sudo().search([('share', '=', False)]).filtered(
            lambda u: u.id != self.env.ref('base.user_root').id)

    def _check_admins(self):
        res = []
        admins = self._internal_users().filtered(lambda u: u._is_system())
        limit = fields.Datetime.now() - timedelta(days=INACTIVE_DAYS)
        for user in admins:
            if not user.login_date or user.login_date < limit:
                res.append(self._vals(
                    'admin', 'high', f'admin-inactive:{user.id}',
                    f"Administrator {user.name} has not logged in for {INACTIVE_DAYS}+ days",
                    user=user,
                    detail=f"Last login: {user.login_date or 'never'}. Unused admin accounts are a common way in.",
                    recommendation="Archive the user or remove the Administrator role."))
            else:
                res.append(self._vals(
                    'admin', 'low', f'admin:{user.id}', f"{user.name} is an Administrator", user=user,
                    detail="Administrators can change every setting, user and access rule.",
                    recommendation="Keep the number of administrators as small as possible."))
        if len(admins) > 3:
            res.append(self._vals(
                'admin', 'medium', 'admin-count',
                f"{len(admins)} users have the Administrator role",
                detail=', '.join(admins.mapped('name')),
                recommendation="Most companies need 1 to 3 administrators. Give others a manager role instead."))
        return res

    def _check_api_keys(self):
        res = []
        keys = self.env['res.users.apikeys'].sudo().search([])
        for key in keys:
            user = key.user_id
            if not user._is_system():
                continue
            no_expiry = not key.expiration_date
            res.append(self._vals(
                'api_key', 'medium' if no_expiry else 'low', f'apikey:{key.id}',
                f"Administrator {user.name} has API key '{key.name}'"
                + (" with no expiry" if no_expiry else ""),
                user=user,
                detail="An API key on an admin account gives full access to anyone who holds it.",
                recommendation="Use a dedicated non-admin user for integrations and set an expiry date."))
        return res

    def _check_inactive_users(self):
        res = []
        limit = fields.Datetime.now() - timedelta(days=INACTIVE_DAYS)
        for user in self._internal_users().filtered(lambda u: not u._is_system()):
            if user.login_date and user.login_date < limit:
                res.append(self._vals(
                    'inactive_user', 'low', f'inactive:{user.id}',
                    f"{user.name} has not logged in for {INACTIVE_DAYS}+ days",
                    user=user, detail=f"Last login: {user.login_date}.",
                    recommendation="Archive users who left or no longer need access."))
        return res

    def _vals(self, category, severity, key, name, access=None, group=None, model=None, user=None,
              detail=None, recommendation=None):
        return {
            'category': category,
            'severity': severity,
            'key': key,
            'name': name,
            'access_id': access.id if access else False,
            'group_id': group.id if group else False,
            'model_id': model.id if model else False,
            'user_id': user.id if user else False,
            'detail': detail,
            'recommendation': recommendation,
        }
