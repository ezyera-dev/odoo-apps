from odoo import api, fields, models
from odoo.exceptions import UserError

OPERATIONS = [('read', 'Read'), ('write', 'Write'), ('create', 'Create'), ('unlink', 'Delete')]


class SecurityAccessCheck(models.TransientModel):
    _name = 'security.access.check'
    _description = 'Who Can See What'

    user_id = fields.Many2one('res.users', string='User', required=True)
    model_id = fields.Many2one('ir.model', string='Model', required=True, ondelete='cascade',
                               domain=[('transient', '=', False), ('abstract', '=', False)])
    line_ids = fields.One2many('security.access.check.line', 'check_id', string='Result')
    access_ids = fields.Many2many('ir.access', string='Access lines that apply',
                                  help="Active permissions of the user's groups and all restrictions on this model")
    checked = fields.Boolean()

    def action_check(self):
        self.ensure_one()
        model_name = self.model_id.model
        if model_name not in self.env:
            raise UserError(self.env._("Model %s is not loaded.", model_name))
        Model = self.env[model_name]
        if Model._abstract or not Model._auto:
            raise UserError(self.env._("%s has no database table to check.", model_name))

        user = self.user_id
        as_user = Model.with_user(user).with_context(
            allowed_company_ids=user.company_ids.ids, active_test=False)
        total = Model.sudo().with_context(active_test=False).search_count([])
        IrAccess = self.env['ir.access'].sudo()

        lines = [fields.Command.clear()]
        for operation, label in OPERATIONS:
            domain = as_user._access_domain(operation)
            allowed = not domain.is_false()
            if allowed:
                count = Model.sudo().with_context(active_test=False).search_count(domain)
            else:
                count = 0
            groups = IrAccess._get_groups_with_access(model_name, operation)
            lines.append(fields.Command.create({
                'operation': label,
                'allowed': allowed,
                'record_count': count,
                'total_count': total,
                'domain': 'All records' if domain.is_true() else ('No access' if not allowed else str(domain)),
                'group_names': ', '.join(groups.mapped('display_name')[:15])
                               + (' ...' if len(groups) > 15 else ''),
            }))

        group_ids = list(user._get_group_ids())
        accesses = IrAccess.search([
            ('model_id', '=', self.model_id.id),
            '|', ('group_id', 'in', group_ids), ('group_id', '=', False),
        ])
        self.write({'line_ids': lines, 'access_ids': [fields.Command.set(accesses.ids)], 'checked': True})
        return {
            'type': 'ir.actions.act_window',
            'name': self.env._('Who Can See What'),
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
    group_names = fields.Char(string='Groups that grant it')
