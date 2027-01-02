"""Small helpers so one code base runs on Odoo 17, 18 and 19."""
from odoo import _ as _odoo_translate


def tr(env, text, *args, **kwargs):
    """env._ exists from 18 on; fall back to odoo._ on 17."""
    translate = getattr(env, '_', None)
    if translate:
        return translate(text, *args, **kwargs)
    msg = _odoo_translate(text)
    return msg % (kwargs or args) if (args or kwargs) else msg


def user_groups(user):
    """All groups of a user, implied ones included."""
    if 'all_group_ids' in user._fields:   # 19
        return user.all_group_ids
    return user.groups_id                 # 17, 18 (groups_id already holds implied groups)


def implied_field(env):
    groups = env['res.groups']
    return 'all_implied_ids' if 'all_implied_ids' in groups._fields else 'trans_implied_ids'


def is_custom(record):
    """True for records created in the interface (no XML id, or an exported one)."""
    xmlid = record.get_external_id().get(record.id)
    return not xmlid or xmlid.split('.', 1)[0] in ('__export__', '__custom__')


TRUE_DOMAINS = {'', '[]', '()', "[(1,'=',1)]", '[(1, "=", 1)]', "[(1, '=', 1)]", '[(1,"=",1)]'}


def is_true_domain(domain):
    return (domain or '').replace(' ', '') in {d.replace(' ', '') for d in TRUE_DOMAINS}
