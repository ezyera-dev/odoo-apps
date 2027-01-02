import re
from datetime import timedelta

from odoo import api, fields, models

from .compat import implied_field, is_custom, is_true_domain, tr

SEVERITY = [('high', 'High'), ('medium', 'Medium'), ('low', 'Low')]
CATEGORY = [
    ('share_access', 'Portal/public access'),
    ('broad_access', 'Broad internal access'),
    ('or_override', 'Rule that opens all records'),
    ('archived_rule', 'Archived standard rule'),
    ('restriction', 'Custom global rule'),
    ('admin', 'Administrator'),
    ('api_key', 'API key'),
    ('inactive_user', 'Inactive user'),
]
PERMS = [('perm_read', 'read'), ('perm_write', 'write'), ('perm_create', 'create'), ('perm_unlink', 'delete')]
INACTIVE_DAYS = 90
# Technical models on which Odoo itself gives portal users write/create rights.
# They hold no business data; only the standard lines are skipped, custom ones are still reported.
STANDARD_PORTAL_TECHNICAL = {
    'bus.presence', 'res.partner.autocomplete.sync', 'utm.campaign', 'utm.medium', 'utm.source',
}


def _perm_text(record, only=None):
    names = [label for field, label in PERMS if record[field] and (only is None or field in only)]
    return ', '.join(names)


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
    model_access_id = fields.Many2one('ir.model.access', string='Access right', ondelete='cascade',
                                      context={'active_test': False})
    rule_id = fields.Many2one('ir.rule', string='Record rule', ondelete='cascade',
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
        record = self.rule_id or self.model_access_id
        return {
            'type': 'ir.actions.act_window',
            'res_model': record._name,
            'res_id': record.id,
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
            'name': tr(self.env, 'Security Risk Findings'),
            'res_model': self._name,
            'view_mode': 'list,form',
            'context': {'search_default_open': 1, 'search_default_group_severity': 1},
            'target': 'main',
        }

    def _collect_findings(self):
        findings = []
        findings += self._check_access_rights()
        findings += self._check_rules()
        findings += self._check_admins()
        findings += self._check_api_keys()
        findings += self._check_inactive_users()
        return findings

    def _external_groups(self):
        """Portal and public groups, plus any group that implies them."""
        base = self.env.ref('base.group_portal') | self.env.ref('base.group_public')
        Groups = self.env['res.groups'].sudo()
        field = implied_field(self.env)   # not searchable on 17/18, so filter in Python
        return base | Groups.search([]).filtered(lambda g: g[field] & base)

    @staticmethod
    def _stored(model):
        return not model.transient and model.model in model.env and model.env[model.model]._auto

    def _limiting_rules(self, model, groups, perm):
        """Active rules on `model` with a real domain that apply to members of `groups` for `perm`."""
        rules = self.env['ir.rule'].sudo().search([('model_id', '=', model.id), (perm, '=', True)])
        return rules.filtered(
            lambda r: (r.groups & groups if r.groups else not self._company_only(r))
            and not is_true_domain(r.domain_force))

    @staticmethod
    def _company_only(rule):
        """A global multi-company rule limits by company, not by user: it does not protect portal data."""
        fields_used = re.findall(r"""\(\s*['"]([\w.]+)['"]""", rule.domain_force or '')
        return bool(fields_used) and all('company' in f for f in fields_used)

    def _checked_in_code(self, model_name):
        """Models that enforce their own access in Python (mail.message, ir.attachment, ...)."""
        cls = type(self.env[model_name])
        for name in ('_check_access', 'check_access_rule', '_get_access_domain'):
            base = getattr(models.BaseModel, name, None)
            own = getattr(cls, name, None)
            if base is not None and own is not None and own is not base:
                return True
        return False

    def _check_access_rights(self):
        """Access rights (ir.model.access) that are too wide for who holds them."""
        res = []
        external = self._external_groups()
        group_user = self.env.ref('base.group_user')
        accesses = self.env['ir.model.access'].sudo().search([('group_id', '!=', False)])
        for access in accesses:
            model = access.model_id
            if not self._stored(model):
                continue  # wizards and abstract models hold no stored business data
            group = access.group_id
            if not is_custom(access) and (model.model in STANDARD_PORTAL_TECHNICAL
                                          or self._checked_in_code(model.model)):
                continue  # standard access on a model that checks access in its own code
            if group in external:
                writes = [f for f in ('perm_write', 'perm_create', 'perm_unlink') if access[f]]
                unlimited = [f for f in writes if not self._limiting_rules(model, group, f)]
                if unlimited:
                    res.append(self._vals(
                        'share_access', 'high', f'share-write:{access.id}',
                        f"{group.display_name} can {_perm_text(access, unlimited)} ALL {model.model} records",
                        model_access=access, group=group, model=model,
                        detail="A portal or public group has an access right that lets it change records, "
                               "and no record rule limits which records. Portal and public users are "
                               "outside your company.",
                        recommendation="Add a record rule for this group, for example "
                                       "[('partner_id', 'child_of', [user.commercial_partner_id.id])], "
                                       "or remove the write/create/delete rights."))
                elif access.perm_read and is_custom(access) and not self._limiting_rules(model, group, 'perm_read'):
                    res.append(self._vals(
                        'share_access', 'medium', f'share-read:{access.id}',
                        f"{group.display_name} can read ALL {model.model} records (custom access right)",
                        model_access=access, group=group, model=model,
                        detail="A custom access right gives portal or public users read access, and no "
                               "record rule limits which records.",
                        recommendation="Check that every record of this model is meant to be visible to "
                                       "external users; otherwise add a record rule."))
            if (group == group_user and access.perm_unlink and is_custom(access)
                    and not self._limiting_rules(model, group, 'perm_unlink')):
                res.append(self._vals(
                    'broad_access', 'medium', f'broad-delete:{access.id}',
                    f"Every internal user can delete ALL {model.model} records (custom access right)",
                    model_access=access, group=group, model=model,
                    detail="A custom access right for Internal User allows delete, and no record rule limits it.",
                    recommendation="Give delete to a manager group only, or add a record rule."))
        return res

    def _check_rules(self):
        """Record rules: group rules that open everything, custom and archived global rules."""
        res = []
        Rule = self.env['ir.rule'].sudo().with_context(active_test=False)
        active_rules = Rule.search([('active', '=', True)])
        group_rules = active_rules.filtered('groups')
        for rule in active_rules:
            model = rule.model_id
            if not self._stored(model):
                continue
            if rule.groups and is_true_domain(rule.domain_force) and is_custom(rule):
                others = group_rules.filtered(
                    lambda r: r != rule and r.model_id == model and not is_true_domain(r.domain_force))
                if others:
                    res.append(self._vals(
                        'or_override', 'medium', f'or-override:{rule.id}',
                        f"'{rule.name}' opens ALL {model.model} records to "
                        f"{', '.join(rule.groups.mapped('display_name'))}",
                        rule=rule, group=rule.groups[:1], model=model,
                        detail="Group rules add up with OR. Members of these groups bypass the other "
                               "group rules on this model: " + ', '.join(others.mapped('name')),
                        recommendation="Confirm these groups should see every record (usually only managers). "
                                       "If not, give the rule a real domain."))
            if not rule.groups and is_custom(rule):
                res.append(self._vals(
                    'restriction', 'low', f'restriction:{rule.id}',
                    f"Custom global rule on {model.model} applies to every user, including administrators",
                    rule=rule, model=model,
                    detail=f"Domain: {rule.domain_force or '(empty)'}",
                    recommendation="Test this as an administrator too; only sudo() bypasses global rules."))

        active_global = active_rules.filtered(lambda r: not r.groups and not is_custom(r))
        for rule in Rule.search([('active', '=', False)]):
            if rule.groups or is_custom(rule):
                continue
            if active_global.filtered(lambda r: r.model_id == rule.model_id):
                continue  # a module replaced it with its own rule (e.g. eCommerce pricelists)
            res.append(self._vals(
                'archived_rule', 'high', f'archived-rule:{rule.id}',
                f"Standard global rule '{rule.name}' on {rule.model_id.model} is archived",
                rule=rule, model=rule.model_id,
                detail="This model has no active standard global rule left, so the limit this rule set "
                       "(for example multi-company isolation) no longer applies to anyone.",
                recommendation="Unarchive it, or make sure an active copy enforces the same limit."))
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
                    recommendation="Archive the user or remove the Administration: Settings right."))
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
        Keys = self.env['res.users.apikeys'].sudo()
        has_expiry = 'expiration_date' in Keys._fields   # 18+
        for key in Keys.search([]):
            user = key.user_id
            if not user._is_system():
                continue
            no_expiry = has_expiry and not key.expiration_date
            res.append(self._vals(
                'api_key', 'medium' if (no_expiry or not has_expiry) else 'low', f'apikey:{key.id}',
                f"Administrator {user.name} has API key '{key.name}'"
                + (" with no expiry" if no_expiry else ""),
                user=user,
                detail="An API key on an admin account gives full access to anyone who holds it.",
                recommendation="Use a dedicated non-admin user for integrations"
                               + (" and set an expiry date." if has_expiry else ".")))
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

    def _vals(self, category, severity, key, name, model_access=None, rule=None, group=None, model=None,
              user=None, detail=None, recommendation=None):
        return {
            'category': category,
            'severity': severity,
            'key': key,
            'name': name,
            'model_access_id': model_access.id if model_access else False,
            'rule_id': rule.id if rule else False,
            'group_id': group.id if group else False,
            'model_id': model.id if model else False,
            'user_id': user.id if user else False,
            'detail': detail,
            'recommendation': recommendation,
        }
