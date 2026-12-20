"""Dual-era MCP JSON-RPC 2.0 protocol dispatcher.

Supports:
- Modern stateless MCP (`2026-07-28`): independent requests declaring version via
  `MCP-Protocol-Version` header or `_meta["io.modelcontextprotocol/protocolVersion"]`.
- Handshake-era MCP (`2025-11-25`, `2025-06-18`, `2025-03-26`): `initialize`,
  `notifications/initialized`, `ping`, `tools/list`, `tools/call`,
  `resources/list`, `resources/read`.
"""

from __future__ import annotations

import json
import re
import time
from typing import Any, Protocol

from .constants import (
    DEFAULT_PROTOCOL_VERSION,
    JSONRPC_INTERNAL_ERROR,
    JSONRPC_INVALID_PARAMS,
    JSONRPC_INVALID_REQUEST,
    JSONRPC_METHOD_NOT_FOUND,
    LATEST_PROTOCOL_VERSION,
    MCP_ACCESS_DENIED,
    MCP_RESOURCE_NOT_FOUND,
    MCP_UNSUPPORTED_PROTOCOL_VERSION,
    PROTOCOL_VERSION_META_KEY,
    SERVER_NAME,
    SERVER_VERSION,
    STATELESS_PROTOCOL_VERSIONS,
    SUPPORTED_PROTOCOL_VERSIONS,
)
from .hooks import AllowPolicyWriteHook, AuditEvent, AuditHook, NoOpAuditHook, WriteApprovalHook
from .policy import ModelRule, Policy, PolicyDecisionError, merge_domains, sanitize_record, validate_domain
from .schemas import list_tools_for_policy

_ORDER_CLAUSE_RE = re.compile(r'^[a-zA-Z_][a-zA-Z0-9_]*(\s+(asc|desc))?$', re.IGNORECASE)
_AGG_FIELD_RE = re.compile(r'^([a-zA-Z_][a-zA-Z0-9_]*)(?::(sum|avg|min|max|count|count_distinct|array_agg))?$', re.IGNORECASE)
_GROUPBY_RE = re.compile(r'^([a-zA-Z_][a-zA-Z0-9_]*)(?::(year|quarter|month|week|day|hour))?$', re.IGNORECASE)


class MCPBackendProtocol(Protocol):
    """Adapter interface implemented by both Odoo ORM backend and JSON-2 bridge."""

    def get_whoami(self) -> dict[str, Any]:
        ...

    def get_model_fields(self, model: str) -> dict[str, dict[str, Any]]:
        ...

    def search_read(
        self,
        model: str,
        domain: list[Any],
        fields: list[str],
        limit: int,
        offset: int,
        order: str | None,
    ) -> list[dict[str, Any]]:
        ...

    def read_group(
        self,
        model: str,
        domain: list[Any],
        fields: list[str],
        groupby: list[str],
        limit: int,
        orderby: str | None,
    ) -> list[dict[str, Any]]:
        ...

    def search_ids(self, model: str, domain: list[Any], limit: int) -> list[int]:
        ...

    def create(self, model: str, values: dict[str, Any]) -> int:
        ...

    def write(self, model: str, ids: list[int], values: dict[str, Any]) -> bool:
        ...

    def unlink(self, model: str, ids: list[int]) -> bool:
        ...


def jsonrpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    return {'jsonrpc': '2.0', 'id': req_id, 'result': result}


def jsonrpc_error(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {'code': code, 'message': message}
    if data is not None:
        err['data'] = data
    return {'jsonrpc': '2.0', 'id': req_id, 'error': err}


def format_sse_message(payload: dict[str, Any], event: str = 'message') -> str:
    body = json.dumps(payload, ensure_ascii=False, default=str)
    return f'event: {event}\ndata: {body}\n\n'


def _tool_ok(data: Any) -> dict[str, Any]:
    text = json.dumps(data, ensure_ascii=False, default=str)
    return {
        'content': [{'type': 'text', 'text': text}],
        'structuredContent': data if isinstance(data, dict) else {'result': data},
        'isError': False,
    }


def _tool_err(message: str, code: str = 'error') -> dict[str, Any]:
    return {
        'content': [{'type': 'text', 'text': json.dumps({'error': message, 'code': code}, ensure_ascii=False)}],
        'isError': True,
    }


def _validate_order(order: str | None, rule: ModelRule) -> str | None:
    if not order:
        return None
    if not isinstance(order, str):
        raise PolicyDecisionError('order must be a string.', 'invalid_order')
    parts = [p.strip() for p in order.split(',') if p.strip()]
    for part in parts:
        if not _ORDER_CLAUSE_RE.match(part):
            raise PolicyDecisionError(f'Invalid order clause: "{part}".', 'invalid_order')
        field_name = part.split()[0]
        if not rule.is_field_readable(field_name):
            raise PolicyDecisionError(f'Ordering by field "{field_name}" is forbidden by policy.', 'field_denied')
    return ', '.join(parts)


def _validate_ids(ids: Any) -> list[int]:
    if not isinstance(ids, list) or not ids:
        raise PolicyDecisionError('ids must be a non-empty list of positive integers.', 'invalid_ids')
    clean: list[int] = []
    for item in ids:
        if isinstance(item, bool) or not isinstance(item, int) or item <= 0:
            raise PolicyDecisionError('Each id must be a positive integer.', 'invalid_ids')
        if item not in clean:
            clean.append(item)
    return clean


class MCPDispatcher:
    """Stateless-capable MCP protocol dispatcher enforcing a strict default-deny Policy."""

    def __init__(
        self,
        backend: MCPBackendProtocol,
        policy: Policy,
        audit_hook: AuditHook | None = None,
        write_hook: WriteApprovalHook | None = None,
    ) -> None:
        self.backend = backend
        self.policy = policy
        self.audit = audit_hook or NoOpAuditHook()
        self.write_hook = write_hook or AllowPolicyWriteHook()

    def negotiate_version(self, header_version: str | None, params: dict[str, Any] | None = None) -> tuple[str | None, str | None]:
        """Validate requested MCP protocol version from header or _meta.

        Returns (resolved_version, error_message).
        """
        meta_version = None
        if isinstance(params, dict):
            meta = params.get('_meta')
            if isinstance(meta, dict):
                raw_meta = meta.get(PROTOCOL_VERSION_META_KEY)
                if raw_meta is not None:
                    meta_version = str(raw_meta).strip()

        requested = (header_version or '').strip() or meta_version
        if header_version and meta_version and header_version.strip() != meta_version:
            return None, f'Conflicting MCP protocol versions: header="{header_version}" vs _meta="{meta_version}".'
        if not requested:
            return DEFAULT_PROTOCOL_VERSION, None
        if requested not in SUPPORTED_PROTOCOL_VERSIONS:
            return None, f'Unsupported MCP-Protocol-Version "{requested}". Supported: {", ".join(SUPPORTED_PROTOCOL_VERSIONS)}.'
        return requested, None

    def dispatch(self, message: Any, header_version: str | None = None) -> tuple[dict[str, Any] | None, str]:
        """Handle a single JSON-RPC 2.0 message.

        Returns (response_dict_or_None_for_notification, resolved_protocol_version).
        """
        if not isinstance(message, dict) or message.get('jsonrpc') != '2.0':
            return jsonrpc_error(None, JSONRPC_INVALID_REQUEST, 'Invalid JSON-RPC 2.0 request.'), DEFAULT_PROTOCOL_VERSION

        method = message.get('method')
        if not isinstance(method, str) or not method:
            return jsonrpc_error(message.get('id'), JSONRPC_INVALID_REQUEST, 'Request method must be a non-empty string.'), DEFAULT_PROTOCOL_VERSION

        has_id = 'id' in message
        req_id = message.get('id')
        params = message.get('params')
        if params is None:
            params = {}
        if not isinstance(params, dict):
            return jsonrpc_error(req_id, JSONRPC_INVALID_PARAMS, 'params must be an object.'), DEFAULT_PROTOCOL_VERSION

        # Notifications carry no id and expect no response body.
        if not has_id or method.startswith('notifications/'):
            return None, (header_version or DEFAULT_PROTOCOL_VERSION).strip()

        # Validate per-request version for non-initialize calls (stateless 2026-07-28 compliant).
        if method != 'initialize':
            resolved_version, version_err = self.negotiate_version(header_version, params)
            if version_err:
                return jsonrpc_error(
                    req_id,
                    MCP_UNSUPPORTED_PROTOCOL_VERSION,
                    version_err,
                    {'supportedVersions': list(SUPPORTED_PROTOCOL_VERSIONS)},
                ), LATEST_PROTOCOL_VERSION
        else:
            client_version = str(params.get('protocolVersion') or header_version or DEFAULT_PROTOCOL_VERSION).strip()
            if client_version in SUPPORTED_PROTOCOL_VERSIONS:
                resolved_version = client_version
            else:
                # Per MCP initialize negotiation: reply with closest supported version.
                resolved_version = DEFAULT_PROTOCOL_VERSION

        start = time.monotonic()
        tool_name = params.get('name') if method == 'tools/call' else None
        model_name = (params.get('arguments') or {}).get('model') if isinstance(params.get('arguments'), dict) else None
        try:
            result = self._route_method(method, params, resolved_version)
            is_err = isinstance(result, dict) and result.get('isError')
            reason_code = None
            err_msg = None
            if is_err:
                try:
                    err_payload = json.loads(result['content'][0]['text'])
                    reason_code = err_payload.get('code')
                    err_msg = err_payload.get('error')
                except Exception:
                    reason_code = 'tool_denied'
            self.audit.record(AuditEvent(
                method=method,
                tool_name=str(tool_name) if tool_name else None,
                model_name=str(model_name) if model_name else None,
                status='denied' if is_err else 'ok',
                reason_code=reason_code,
                message=err_msg,
                duration_ms=(time.monotonic() - start) * 1000.0,
                protocol_version=resolved_version,
            ))
            return jsonrpc_result(req_id, result), resolved_version
        except PolicyDecisionError as exc:
            self.audit.record(AuditEvent(
                method=method,
                tool_name=str(tool_name) if tool_name else None,
                model_name=str(model_name) if model_name else None,
                status='denied',
                reason_code=exc.reason_code,
                message=exc.message,
                duration_ms=(time.monotonic() - start) * 1000.0,
                protocol_version=resolved_version,
            ))
            return jsonrpc_error(req_id, MCP_ACCESS_DENIED, exc.message, {'reason': exc.reason_code}), resolved_version
        except _MethodNotFound as exc:
            return jsonrpc_error(req_id, JSONRPC_METHOD_NOT_FOUND, str(exc)), resolved_version
        except _InvalidParams as exc:
            return jsonrpc_error(req_id, JSONRPC_INVALID_PARAMS, str(exc)), resolved_version
        except _ResourceNotFound as exc:
            return jsonrpc_error(req_id, MCP_RESOURCE_NOT_FOUND, str(exc)), resolved_version
        except Exception as exc:  # pragma: no cover - defensive boundary
            self.audit.record(AuditEvent(
                method=method,
                tool_name=str(tool_name) if tool_name else None,
                model_name=str(model_name) if model_name else None,
                status='error',
                reason_code=type(exc).__name__,
                message=str(exc)[:300],
                duration_ms=(time.monotonic() - start) * 1000.0,
                protocol_version=resolved_version,
            ))
            return jsonrpc_error(req_id, JSONRPC_INTERNAL_ERROR, 'Internal server error.'), resolved_version

    def _route_method(self, method: str, params: dict[str, Any], resolved_version: str) -> dict[str, Any]:
        if method == 'initialize':
            return {
                'protocolVersion': resolved_version,
                'capabilities': {
                    'tools': {'listChanged': False},
                    'resources': {'subscribe': False, 'listChanged': False},
                },
                'serverInfo': {
                    'name': SERVER_NAME,
                    'version': SERVER_VERSION,
                },
                'instructions': (
                    'BTWIdea Odoo MCP Server runs in strict default-deny mode under the '
                    'authenticated user permissions. Call odoo_list_models to discover '
                    'permitted models and operations.'
                ),
            }
        if method == 'ping':
            return {}
        if method == 'tools/list':
            return {
                'tools': list_tools_for_policy(self.policy),
                '_meta': {
                    PROTOCOL_VERSION_META_KEY: resolved_version,
                    'stateless': resolved_version in STATELESS_PROTOCOL_VERSIONS,
                },
            }
        if method == 'tools/call':
            name = params.get('name')
            arguments = params.get('arguments') or {}
            if not isinstance(name, str) or not name:
                raise _InvalidParams('Tool name must be a non-empty string.')
            if not isinstance(arguments, dict):
                raise _InvalidParams('Tool arguments must be an object.')
            return self._call_tool(name, arguments)
        if method == 'resources/list':
            return {
                'resources': [
                    {
                        'uri': 'odoo://server/info',
                        'name': 'Server Info',
                        'description': 'MCP server version, protocol compatibility, and active policy summary.',
                        'mimeType': 'application/json',
                    },
                    {
                        'uri': 'odoo://models',
                        'name': 'Allowed Models',
                        'description': 'Models and operations permitted by the caller policy.',
                        'mimeType': 'application/json',
                    },
                ],
            }
        if method == 'resources/read':
            uri = params.get('uri')
            if uri == 'odoo://server/info':
                info = self.backend.get_whoami()
                payload = {
                    'server': SERVER_NAME,
                    'version': SERVER_VERSION,
                    'supportedProtocolVersions': list(SUPPORTED_PROTOCOL_VERSIONS),
                    'policy': self.policy.name,
                    'odooVersion': info.get('odoo_version'),
                }
            elif uri == 'odoo://models':
                payload = {'policy': self.policy.name, 'models': self.policy.allowed_models()}
            else:
                raise _ResourceNotFound(f'Resource not found: {uri}')
            return {
                'contents': [{
                    'uri': uri,
                    'mimeType': 'application/json',
                    'text': json.dumps(payload, ensure_ascii=False, default=str),
                }],
            }
        raise _MethodNotFound(f'Unsupported MCP method: {method}')

    def _call_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        handler = getattr(self, f'_tool_{name}', None)
        if handler is None:
            raise _MethodNotFound(f'Unknown tool: {name}')
        try:
            return handler(args)
        except PolicyDecisionError as exc:
            return _tool_err(exc.message, exc.reason_code)

    # ------------------------------------------------------------------
    # Tool implementations (all policy checks happen BEFORE backend I/O)
    # ------------------------------------------------------------------

    def _tool_odoo_whoami(self, args: dict[str, Any]) -> dict[str, Any]:
        info = dict(self.backend.get_whoami())
        info['policy'] = {
            'name': self.policy.name,
            'active': self.policy.active,
            'allowed_model_count': len(self.policy.allowed_models()),
        }
        info['mcp_server'] = {'name': SERVER_NAME, 'version': SERVER_VERSION}
        return _tool_ok(info)

    def _tool_odoo_list_models(self, args: dict[str, Any]) -> dict[str, Any]:
        return _tool_ok({
            'policy': self.policy.name,
            'models': self.policy.allowed_models(),
        })

    def _tool_odoo_describe_model(self, args: dict[str, Any]) -> dict[str, Any]:
        model = str(args.get('model') or '').strip()
        rule = self.policy.get_rule(model, 'read')
        raw_fields = self.backend.get_model_fields(model)
        safe_fields = {}
        omitted_binary = 0
        for fname, meta in raw_fields.items():
            if not rule.is_field_readable(fname):
                continue
            if meta.get('type') == 'binary' and not rule.is_binary_field_allowed(fname):
                omitted_binary += 1
                continue
            safe_fields[fname] = {
                'type': meta.get('type'),
                'string': meta.get('string'),
                'required': bool(meta.get('required')),
                'readonly': bool(meta.get('readonly')),
                'relation': meta.get('relation'),
                'selection': meta.get('selection'),
                'writable_by_policy': rule.is_field_writable(fname) and rule.allow_write,
            }
        return _tool_ok({
            'model': model,
            'operations': rule.allowed_operations(),
            'max_limit': rule.effective_max_limit(),
            'max_response_bytes': rule.effective_max_response_bytes(),
            'field_count': len(safe_fields),
            'omitted_binary_fields': omitted_binary,
            'fields': safe_fields,
        })

    def _tool_odoo_search_read(self, args: dict[str, Any]) -> dict[str, Any]:
        model = str(args.get('model') or '').strip()
        rule = self.policy.get_rule(model, 'search')
        if not rule.allows_operation('read'):
            raise PolicyDecisionError(
                f'Operation "read" is also required for search_read on "{model}".',
                'operation_denied',
            )
        user_domain = validate_domain(args.get('domain') or [], rule)
        merged_domain = merge_domains(rule.extra_domain, user_domain)
        field_meta = self.backend.get_model_fields(model)
        available = list(field_meta.keys())
        requested = args.get('fields')
        safe_fields = self.policy.filter_readable_fields(rule, requested, available, field_meta=field_meta)
        raw_limit = args.get('limit', 50)
        limit = max(1, min(int(raw_limit), rule.effective_max_limit()))
        offset = max(0, int(args.get('offset') or 0))
        order = _validate_order(args.get('order'), rule)

        records = self.backend.search_read(model, merged_domain, safe_fields, limit, offset, order)
        sanitized = [sanitize_record(r, rule) for r in records]
        max_bytes = rule.effective_max_response_bytes()
        bounded: list[dict[str, Any]] = []
        used_bytes = 2  # JSON array brackets
        truncated = False
        for rec in sanitized:
            encoded_len = len(json.dumps(rec, ensure_ascii=False, default=str).encode('utf-8')) + (1 if bounded else 0)
            if bounded and used_bytes + encoded_len > max_bytes:
                truncated = True
                break
            bounded.append(rec)
            used_bytes += encoded_len

        payload: dict[str, Any] = {
            'model': model,
            'count': len(bounded),
            'limit': limit,
            'offset': offset,
            'response_bytes': used_bytes,
            'truncated': truncated,
            'records': bounded,
        }
        if truncated:
            payload['next_offset'] = offset + len(bounded)
            payload['omitted_count'] = len(sanitized) - len(bounded)
        return _tool_ok(payload)

    def _tool_odoo_get_record(self, args: dict[str, Any]) -> dict[str, Any]:
        model = str(args.get('model') or '').strip()
        rule = self.policy.get_rule(model, 'read')
        rec_id = args.get('id')
        if isinstance(rec_id, bool) or not isinstance(rec_id, int) or rec_id <= 0:
            raise PolicyDecisionError('id must be a positive integer.', 'invalid_ids')
        field_meta = self.backend.get_model_fields(model)
        available = list(field_meta.keys())
        safe_fields = self.policy.filter_readable_fields(rule, args.get('fields'), available, field_meta=field_meta)
        merged_domain = merge_domains(rule.extra_domain, [['id', '=', rec_id]])
        records = self.backend.search_read(model, merged_domain, safe_fields, 1, 0, None)
        if not records:
            raise PolicyDecisionError(
                f'Record {model}({rec_id}) not found or denied by policy/record rules.',
                'record_not_accessible',
            )
        return _tool_ok({'model': model, 'record': sanitize_record(records[0], rule)})

    def _tool_odoo_read_group(self, args: dict[str, Any]) -> dict[str, Any]:
        model = str(args.get('model') or '').strip()
        rule = self.policy.get_rule(model, 'aggregate')
        user_domain = validate_domain(args.get('domain') or [], rule)
        merged_domain = merge_domains(rule.extra_domain, user_domain)

        raw_fields = args.get('fields')
        raw_groupby = args.get('groupby')
        if not isinstance(raw_fields, list) or not raw_fields:
            raise PolicyDecisionError('fields must be a non-empty list.', 'invalid_fields')
        if not isinstance(raw_groupby, list) or not raw_groupby:
            raise PolicyDecisionError('groupby must be a non-empty list.', 'invalid_groupby')

        safe_fields: list[str] = []
        for expr in raw_fields:
            if not isinstance(expr, str) or not (m := _AGG_FIELD_RE.match(expr.strip())):
                raise PolicyDecisionError(f'Invalid aggregate field expression: "{expr}".', 'invalid_fields')
            base_field = m.group(1)
            if not rule.is_field_readable(base_field):
                raise PolicyDecisionError(f'Aggregating field "{base_field}" is forbidden by policy.', 'field_denied')
            safe_fields.append(expr.strip())

        safe_groupby: list[str] = []
        for expr in raw_groupby:
            if not isinstance(expr, str) or not (m := _GROUPBY_RE.match(expr.strip())):
                raise PolicyDecisionError(f'Invalid groupby expression: "{expr}".', 'invalid_groupby')
            base_field = m.group(1)
            if not rule.is_field_readable(base_field):
                raise PolicyDecisionError(f'Grouping by field "{base_field}" is forbidden by policy.', 'field_denied')
            safe_groupby.append(expr.strip())

        limit = max(1, min(int(args.get('limit') or 50), rule.effective_max_limit()))
        orderby = _validate_order(args.get('orderby'), rule)
        groups = self.backend.read_group(model, merged_domain, safe_fields, safe_groupby, limit, orderby)
        return _tool_ok({'model': model, 'count': len(groups), 'groups': groups})

    def _tool_odoo_create_record(self, args: dict[str, Any]) -> dict[str, Any]:
        model = str(args.get('model') or '').strip()
        rule = self.policy.get_rule(model, 'create')
        values = self.policy.validate_write_values(rule, args.get('values'))
        approved, reason = self.write_hook.check_write(model, 'create', values, None)
        if not approved:
            raise PolicyDecisionError(reason or 'Write blocked by approval policy.', 'approval_required')
        new_id = self.backend.create(model, values)
        return _tool_ok({'model': model, 'id': new_id, 'created': True})

    def _tool_odoo_update_record(self, args: dict[str, Any]) -> dict[str, Any]:
        model = str(args.get('model') or '').strip()
        rule = self.policy.get_rule(model, 'write')
        ids = _validate_ids(args.get('ids'))
        values = self.policy.validate_write_values(rule, args.get('values'))
        self._assert_ids_in_policy_domain(model, rule, ids)
        approved, reason = self.write_hook.check_write(model, 'write', values, ids)
        if not approved:
            raise PolicyDecisionError(reason or 'Write blocked by approval policy.', 'approval_required')
        ok = self.backend.write(model, ids, values)
        return _tool_ok({'model': model, 'ids': ids, 'updated': bool(ok)})

    def _tool_odoo_delete_record(self, args: dict[str, Any]) -> dict[str, Any]:
        model = str(args.get('model') or '').strip()
        rule = self.policy.get_rule(model, 'unlink')
        ids = _validate_ids(args.get('ids'))
        self._assert_ids_in_policy_domain(model, rule, ids)
        approved, reason = self.write_hook.check_write(model, 'unlink', None, ids)
        if not approved:
            raise PolicyDecisionError(reason or 'Delete blocked by approval policy.', 'approval_required')
        ok = self.backend.unlink(model, ids)
        return _tool_ok({'model': model, 'ids': ids, 'deleted': bool(ok)})

    def _assert_ids_in_policy_domain(self, model: str, rule: ModelRule, ids: list[int]) -> None:
        merged = merge_domains(rule.extra_domain, [['id', 'in', ids]])
        accessible = set(self.backend.search_ids(model, merged, len(ids)))
        denied = [i for i in ids if i not in accessible]
        if denied:
            raise PolicyDecisionError(
                f'Records {denied} on "{model}" are missing or outside the allowed policy domain.',
                'record_not_accessible',
            )


class _MethodNotFound(Exception):
    pass


class _InvalidParams(Exception):
    pass


class _ResourceNotFound(Exception):
    pass
