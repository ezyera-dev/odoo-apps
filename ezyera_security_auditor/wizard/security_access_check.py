from odoo import fields, models
from odoo.exceptions import UserError

from ..models.compat import tr, user_groups

OPERATIONS = [('read', 'Read'), ('write', 'Write'), ('create', 'Create'), ('unlink', 'Delete')]
PERM_FIELD = {'read': 'perm_read', 'write': 'perm_write', 'create': 'perm_create', 'unlink': 'perm_unlink'}


class SecurityAccessCheck(models.TransientModel):
    _name = 'security.access.check'
    _description = 'Who Can See What'
    _rec_name = 'user_id'

    user_id = fields.Many2one('res.users', string='User', required=True)
    model_id = fields.Many2one('ir.model', string='Model', required=True, ondelete='cascade',
                               domain=[('transient', '=', False)])
    line_ids = fields.One2many('security.access.check.line', 'check_id', string='Result')
    model_access_ids = fields.Many2many('ir.model.access', string='Access rights that apply',
                                        help="Access rights of the user's groups on this model")
    rule_ids = fields.Many2many('ir.rule', string='Record rules that apply',
                                help="Global rules and the rules of the user's groups on this model")
    checked = fields.Boolean()

    def action_check(self):
        self.ensure_one()
        model_name = self.model_id.model
        if model_name not in self.env:
            raise UserError(tr(self.env, "Model %s is not loaded.", model_name))
        Model = self.env[model_name]
        if Model._abstract or not Model._auto:
            raise UserError(tr(self.env, "%s has no database table to check.", model_name))

        user = self.user_id
        env_user = self.env(user=user.id, su=False, context=dict(
            self.env.context, allowed_company_ids=user.company_ids.ids, active_test=False))
        Access = env_user['ir.model.access']
        Rule = env_user['ir.rule']
        groups = user_groups(user)
        total = Model.sudo().with_context(active_test=False).search_count([])

        lines = [fields.Command.clear()]
        for operation, label in OPERATIONS:
            allowed = bool(Access.check(model_name, operation, raise_exception=False))
            domain = Rule._compute_domain(model_name, operation) if allowed else None
            if domain is not None and hasattr(domain, 'is_true'):   # 19: Domain object
                unrestricted = allowed and domain.is_true()
            else:                                                   # 17, 18: list
                domain = domain or []
                unrestricted = allowed and not domain
            count = Model.sudo().with_context(active_test=False).search_count(domain) if allowed else 0
            granting = self.env['ir.model.access'].sudo().search([
                ('model_id', '=', self.model_id.id), (PERM_FIELD[operation], '=', True),
                '|', ('group_id', 'in', groups.ids), ('group_id', '=', False)])
            lines.append(fields.Command.create({
                'operation': label,
                'allowed': allowed,
                'record_count': count,
                'total_count': total,
                'domain': 'All records' if unrestricted else ('No access' if not allowed else str(domain)),
                'group_names': ', '.join(dict.fromkeys(granting.mapped(lambda a: a.group_id.display_name or 'Everyone')))[:250],
            }))

        accesses = self.env['ir.model.access'].sudo().search([
            ('model_id', '=', self.model_id.id),
            '|', ('group_id', 'in', groups.ids), ('group_id', '=', False)])
        rules = self.env['ir.rule'].sudo().search([('model_id', '=', self.model_id.id)]).filtered(
            lambda r: not r.groups or r.groups & groups)
        self.write({
            'line_ids': lines,
            'model_access_ids': [fields.Command.set(accesses.ids)],
            'rule_ids': [fields.Command.set(rules.ids)],
            'checked': True,
        })
        return {
            'type': 'ir.actions.act_window',
            'name': tr(self.env, 'Who Can See What'),
            'res_model': self._name,
            'res_id': self.id,
            'view_mode': 'form',
            'target': 'new',
        }


class SecurityAccessCheckLine(models.TransientModel):
    _name = 'security.access.check.line'
    _description = 'Who Can See What: operation'

    check_id = fields.Many2one('security.access.check', required=True, ondelete='cascade')
    operation = fields.Char()
    allowed = fields.Boolean()
    record_count = fields.Integer(string='Records')
    total_count = fields.Integer(string='Of total')
    domain = fields.Char(string='Effective domain')
    group_names = fields.Char(string='Access rights from')
