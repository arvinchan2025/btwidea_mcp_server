"""MCP tool JSON schemas and least-privilege tool catalog builder."""

from __future__ import annotations

from typing import Any

from .policy import Policy

TOOL_DEFINITIONS: tuple[dict[str, Any], ...] = (
    {
        'name': 'odoo_whoami',
        'required_operation': None,
        'description': 'Return the authenticated Odoo user, allowed companies, server version, and active MCP policy summary.',
        'inputSchema': {
            'type': 'object',
            'properties': {},
            'additionalProperties': False,
        },
        'annotations': {'readOnlyHint': True, 'destructiveHint': False, 'idempotentHint': True},
    },
    {
        'name': 'odoo_list_models',
        'required_operation': None,
        'description': 'List Odoo models explicitly allowlisted under the caller policy along with permitted operations.',
        'inputSchema': {
            'type': 'object',
            'properties': {},
            'additionalProperties': False,
        },
        'annotations': {'readOnlyHint': True, 'destructiveHint': False, 'idempotentHint': True},
    },
    {
        'name': 'odoo_describe_model',
        'required_operation': 'read',
        'description': 'Inspect readable field metadata for an allowlisted Odoo model. Blocked sensitive fields are omitted.',
        'inputSchema': {
            'type': 'object',
            'properties': {
                'model': {'type': 'string', 'description': 'Technical Odoo model name (e.g. res.partner).'},
            },
            'required': ['model'],
            'additionalProperties': False,
        },
        'annotations': {'readOnlyHint': True, 'destructiveHint': False, 'idempotentHint': True},
    },
    {
        'name': 'odoo_search_read',
        'required_operation': 'search',
        'description': 'Search and read records from an allowlisted model using safe domains, field filtering, and enforced row caps.',
        'inputSchema': {
            'type': 'object',
            'properties': {
                'model': {'type': 'string', 'description': 'Technical Odoo model name.'},
                'domain': {
                    'type': 'array',
                    'description': 'Optional Odoo prefix-notation domain list, e.g. [["is_company", "=", true]].',
                    'default': [],
                },
                'fields': {
                    'type': 'array',
                    'items': {'type': 'string'},
                    'description': 'Optional list of field names to return. Forbidden fields are rejected.',
                },
                'limit': {'type': 'integer', 'minimum': 1, 'maximum': 500, 'default': 50},
                'offset': {'type': 'integer', 'minimum': 0, 'default': 0},
                'order': {'type': 'string', 'description': 'Optional safe sort expression, e.g. "name asc".'},
            },
            'required': ['model'],
            'additionalProperties': False,
        },
        'annotations': {'readOnlyHint': True, 'destructiveHint': False, 'idempotentHint': True},
    },
    {
        'name': 'odoo_get_record',
        'required_operation': 'read',
        'description': 'Fetch a single record by ID from an allowlisted model, enforcing policy domain and field rules.',
        'inputSchema': {
            'type': 'object',
            'properties': {
                'model': {'type': 'string', 'description': 'Technical Odoo model name.'},
                'id': {'type': 'integer', 'minimum': 1, 'description': 'Record ID.'},
                'fields': {
                    'type': 'array',
                    'items': {'type': 'string'},
                    'description': 'Optional list of field names to return.',
                },
            },
            'required': ['model', 'id'],
            'additionalProperties': False,
        },
        'annotations': {'readOnlyHint': True, 'destructiveHint': False, 'idempotentHint': True},
    },
    {
        'name': 'odoo_read_group',
        'required_operation': 'aggregate',
        'description': 'Aggregate records on an allowlisted model (count, sum, etc.) respecting policy domain and field rules.',
        'inputSchema': {
            'type': 'object',
            'properties': {
                'model': {'type': 'string', 'description': 'Technical Odoo model name.'},
                'domain': {'type': 'array', 'default': []},
                'fields': {
                    'type': 'array',
                    'items': {'type': 'string'},
                    'description': 'Fields to aggregate (e.g. ["amount_total:sum"]).',
                },
                'groupby': {
                    'type': 'array',
                    'items': {'type': 'string'},
                    'description': 'Fields to group by (e.g. ["state", "create_date:month"]).',
                },
                'limit': {'type': 'integer', 'minimum': 1, 'maximum': 500, 'default': 50},
                'orderby': {'type': 'string'},
            },
            'required': ['model', 'fields', 'groupby'],
            'additionalProperties': False,
        },
        'annotations': {'readOnlyHint': True, 'destructiveHint': False, 'idempotentHint': True},
    },
    {
        'name': 'odoo_create_record',
        'required_operation': 'create',
        'description': 'Create a record in an allowlisted model when create permission is explicitly granted by policy.',
        'inputSchema': {
            'type': 'object',
            'properties': {
                'model': {'type': 'string', 'description': 'Technical Odoo model name.'},
                'values': {'type': 'object', 'description': 'Field values to set.'},
            },
            'required': ['model', 'values'],
            'additionalProperties': False,
        },
        'annotations': {'readOnlyHint': False, 'destructiveHint': False, 'idempotentHint': False},
    },
    {
        'name': 'odoo_update_record',
        'required_operation': 'write',
        'description': 'Update records by ID in an allowlisted model when write permission is explicitly granted. Verifies policy domain before writing.',
        'inputSchema': {
            'type': 'object',
            'properties': {
                'model': {'type': 'string', 'description': 'Technical Odoo model name.'},
                'ids': {
                    'type': 'array',
                    'items': {'type': 'integer', 'minimum': 1},
                    'minItems': 1,
                    'description': 'Record IDs to update.',
                },
                'values': {'type': 'object', 'description': 'Field values to update.'},
            },
            'required': ['model', 'ids', 'values'],
            'additionalProperties': False,
        },
        'annotations': {'readOnlyHint': False, 'destructiveHint': False, 'idempotentHint': True},
    },
    {
        'name': 'odoo_delete_record',
        'required_operation': 'unlink',
        'description': 'Delete records by ID in an allowlisted model when unlink permission is explicitly granted. Verifies policy domain before deleting.',
        'inputSchema': {
            'type': 'object',
            'properties': {
                'model': {'type': 'string', 'description': 'Technical Odoo model name.'},
                'ids': {
                    'type': 'array',
                    'items': {'type': 'integer', 'minimum': 1},
                    'minItems': 1,
                    'description': 'Record IDs to delete.',
                },
            },
            'required': ['model', 'ids'],
            'additionalProperties': False,
        },
        'annotations': {'readOnlyHint': False, 'destructiveHint': True, 'idempotentHint': True},
    },
)


def list_tools_for_policy(policy: Policy) -> list[dict[str, Any]]:
    """Least-privilege discovery: hide tools requiring operations absent from the caller policy."""
    visible: list[dict[str, Any]] = []
    for tool in TOOL_DEFINITIONS:
        req_op = tool['required_operation']
        if req_op is not None and not policy.has_any_operation(req_op):
            continue
        visible.append({
            'name': tool['name'],
            'description': tool['description'],
            'inputSchema': tool['inputSchema'],
            'annotations': tool['annotations'],
        })
    return visible
