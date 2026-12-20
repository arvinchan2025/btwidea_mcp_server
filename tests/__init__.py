try:
    from . import test_odoo_mcp_integration
except ModuleNotFoundError as exc:
    if exc.name != 'odoo' and not (exc.name or '').startswith('odoo.'):
        raise
