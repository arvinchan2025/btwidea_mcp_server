"""Streamable HTTP `/mcp` controller for BTWIdea MCP Server.

Enforces fail-closed checks on every request:
1. Global kill-switch (`btwidea_mcp_server.enabled`, default OFF)
2. DNS rebinding protection (`Origin` validation -> 403)
3. Scoped bearer authentication (`btwmcp_` SHA-256 tokens; optional Odoo API keys)
4. Token validity (active, not revoked, not expired, active non-public user, active policy)
5. Client IP allowlist & per-token sliding-window rate limiting
6. Strict `su=False` user-context execution respecting Odoo ACLs, record rules & companies
7. Dual-era MCP protocol handling (`2026-07-28` stateless + `2025-11-25`/`06-18`/`03-26`)
"""

from __future__ import annotations

import json
import logging
from typing import Any

from werkzeug.wrappers import Response

from odoo import fields, http
from odoo.http import request

from ..mcp_core.constants import (
    DEFAULT_RATE_LIMIT_PER_MIN,
    JSONRPC_INVALID_REQUEST,
    JSONRPC_PARSE_ERROR,
    MCP_UNSUPPORTED_PROTOCOL_VERSION,
)
from ..mcp_core.hooks import AuditEvent
from ..mcp_core.policy import is_ip_allowed, is_origin_allowed
from ..mcp_core.protocol import MCPDispatcher, format_sse_message, jsonrpc_error
from ..mcp_core.ratelimit import SlidingWindowRateLimiter
from ..mcp_core.tokens import TOKEN_PREFIX, extract_bearer_token
from ..models.mcp_backend import OdooMCPBackend

_logger = logging.getLogger(__name__)

_RATE_LIMITER = SlidingWindowRateLimiter(window_seconds=60.0)


def _bool_param(icp: Any, key: str, default: bool = False) -> bool:
    raw = icp.get_param(key)
    if raw is None or raw is False:
        return default
    return str(raw).strip().lower() in ('1', 'true', 'yes', 'on')


def _origin_list(icp: Any) -> list[str]:
    raw = icp.get_param('btwidea_mcp_server.allowed_origins') or ''
    return [item.strip() for item in str(raw).split(',') if item.strip()]


def _json_response(payload: dict[str, Any], status: int = 200, headers: dict[str, str] | None = None) -> Response:
    hdrs = {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
    }
    if headers:
        hdrs.update(headers)
    return Response(json.dumps(payload, ensure_ascii=False, default=str), status=status, headers=hdrs)


def _cors_headers(origin: str | None) -> dict[str, str]:
    if not origin:
        return {}
    return {
        'Access-Control-Allow-Origin': origin,
        'Access-Control-Allow-Methods': 'POST, OPTIONS',
        'Access-Control-Allow-Headers': 'Authorization, Content-Type, Accept, MCP-Protocol-Version, Mcp-Session-Id',
        'Access-Control-Expose-Headers': 'MCP-Protocol-Version',
        'Vary': 'Origin',
    }


def _client_ip() -> str:
    # Prefer direct remote_addr to prevent X-Forwarded-For spoofing unless behind trusted proxy.
    return str(request.httprequest.remote_addr or '')


class _OdooOperationalAuditHook:
    """Writes lightweight operational entries to `btwidea.mcp.log` (no payload diffs)."""

    def __init__(self, su_env: Any, token_id: int | None, user_id: int | None, policy_id: int | None, client_ip: str) -> None:
        self._su_env = su_env
        self._token_id = token_id
        self._user_id = user_id
        self._policy_id = policy_id
        self._client_ip = client_ip

    def record(self, event: AuditEvent) -> None:
        try:
            with self._su_env.cr.savepoint():
                self._su_env['btwidea.mcp.log'].create({
                    'token_id': self._token_id,
                    'user_id': self._user_id,
                    'policy_id': self._policy_id,
                    'client_ip': self._client_ip,
                    'protocol_version': event.protocol_version or '',
                    'rpc_method': event.method or '',
                    'tool_name': event.tool_name or '',
                    'model_name': event.model_name or '',
                    'status': event.status,
                    'reason_code': event.reason_code or '',
                    'message': (event.message or '')[:255],
                    'duration_ms': round(event.duration_ms, 2),
                })
        except Exception:
            _logger.exception('Failed to write MCP operational audit log entry.')


class BtwideaMcpController(http.Controller):

    @http.route('/mcp/health', type='http', auth='none', methods=['GET'], csrf=False, save_session=False, readonly=True)
    def mcp_health(self, **kwargs):
        icp = request.env['ir.config_parameter'].sudo()
        enabled = _bool_param(icp, 'btwidea_mcp_server.enabled', default=False)
        status = 200 if enabled else 503
        return _json_response({'status': 'ok' if enabled else 'disabled'}, status=status)

    @http.route('/mcp', type='http', auth='none', methods=['POST', 'OPTIONS', 'GET', 'DELETE'], csrf=False, save_session=False, readonly=False)
    def mcp_endpoint(self, **kwargs):
        su_env = request.env(su=True)
        icp = su_env['ir.config_parameter']
        origin = request.httprequest.headers.get('Origin')
        allowed_origins = _origin_list(icp)

        # 1. DNS rebinding protection (must run before auth and preflight)
        if not is_origin_allowed(origin, allowed_origins):
            return _json_response({'error': 'Forbidden origin.'}, status=403)

        cors = _cors_headers(origin)

        if request.httprequest.method == 'OPTIONS':
            return Response('', status=204, headers=cors)

        if request.httprequest.method in ('GET', 'DELETE'):
            return _json_response(
                {'error': 'Method not allowed on stateless Streamable HTTP endpoint.'},
                status=405,
                headers={'Allow': 'POST, OPTIONS', **cors},
            )

        # 2. Global kill-switch (default OFF / fail-closed)
        if not _bool_param(icp, 'btwidea_mcp_server.enabled', default=False):
            return _json_response({'error': 'MCP Server is disabled.'}, status=503, headers=cors)

        client_ip = _client_ip()
        auth_header = request.httprequest.headers.get('Authorization')
        bearer = extract_bearer_token(auth_header)
        if not bearer:
            return _json_response(
                {'error': 'Missing or invalid Authorization Bearer header.'},
                status=401,
                headers={'WWW-Authenticate': 'Bearer', **cors},
            )

        # 3. Authenticate bearer token (dedicated btwmcp_ tokens preferred)
        token_rec = None
        policy_rec = None
        user_rec = None
        rate_key = None
        rate_limit = DEFAULT_RATE_LIMIT_PER_MIN
        allowed_company_ids: list[int] | None = None

        if bearer.startswith(TOKEN_PREFIX):
            token_rec = su_env['btwidea.mcp.token'].authenticate_bearer(bearer)
            if not token_rec:
                _OdooOperationalAuditHook(su_env, None, None, None, client_ip).record(AuditEvent(
                    method='http/auth',
                    status='denied',
                    reason_code='invalid_token',
                    message='Unknown MCP bearer token.',
                ))
                return _json_response(
                    {'error': 'Invalid MCP token.'},
                    status=401,
                    headers={'WWW-Authenticate': 'Bearer', **cors},
                )
            valid, reason = token_rec.is_currently_valid()
            if not valid:
                _OdooOperationalAuditHook(su_env, token_rec.id, token_rec.user_id.id, token_rec.policy_id.id, client_ip).record(AuditEvent(
                    method='http/auth',
                    status='denied',
                    reason_code=reason,
                    message=f'Token rejected: {reason}.',
                ))
                status_code = 401 if reason in ('token_expired', 'token_revoked', 'token_inactive') else 403
                return _json_response({'error': f'Token rejected ({reason}).'}, status=status_code, headers=cors)

            if not is_ip_allowed(client_ip, token_rec.get_allowed_ip_list()):
                _OdooOperationalAuditHook(su_env, token_rec.id, token_rec.user_id.id, token_rec.policy_id.id, client_ip).record(AuditEvent(
                    method='http/auth',
                    status='denied',
                    reason_code='ip_not_allowed',
                    message=f'IP {client_ip} is not in token allowlist.',
                ))
                return _json_response({'error': 'Client IP is not permitted for this token.'}, status=403, headers=cors)

            user_rec = token_rec.user_id
            policy_rec = token_rec.policy_id
            rate_key = f'tok:{token_rec.id}'
            rate_limit = token_rec.rate_limit_per_min
            user_company_ids = set(user_rec.company_ids.ids)
            if token_rec.allowed_company_ids:
                allowed_company_ids = [cid for cid in token_rec.allowed_company_ids.ids if cid in user_company_ids]
                if not allowed_company_ids:
                    return _json_response({'error': 'Token has no valid allowed companies for its user.'}, status=403, headers=cors)
            else:
                allowed_company_ids = list(user_company_ids) or [user_rec.company_id.id]
        else:
            # Optional native Odoo API key fallback — OFF by default!
            if not _bool_param(icp, 'btwidea_mcp_server.allow_odoo_apikeys', default=False):
                return _json_response(
                    {'error': 'Only scoped btwmcp_ tokens are accepted.'},
                    status=401,
                    headers={'WWW-Authenticate': 'Bearer', **cors},
                )
            default_policy_id = int(icp.get_param('btwidea_mcp_server.default_apikey_policy_id') or 0)
            policy_rec = su_env['btwidea.mcp.policy'].browse(default_policy_id).exists()
            if not policy_rec or not policy_rec.active:
                return _json_response(
                    {'error': 'No active default policy configured for native API keys.'},
                    status=403,
                    headers=cors,
                )
            uid = su_env['res.users.apikeys']._check_credentials(scope='rpc', key=bearer)
            if not uid:
                return _json_response(
                    {'error': 'Invalid API key.'},
                    status=401,
                    headers={'WWW-Authenticate': 'Bearer', **cors},
                )
            user_rec = su_env['res.users'].browse(uid)
            if not user_rec.active or user_rec._is_public():
                return _json_response({'error': 'User inactive or forbidden.'}, status=403, headers=cors)
            rate_key = f'uid:{uid}'
            allowed_company_ids = list(user_rec.company_ids.ids) or [user_rec.company_id.id]

        # 4. Per-token sliding-window rate limit
        allowed, retry_after = _RATE_LIMITER.allow(rate_key, rate_limit)
        if not allowed:
            _OdooOperationalAuditHook(
                su_env,
                token_rec.id if token_rec else None,
                user_rec.id,
                policy_rec.id,
                client_ip,
            ).record(AuditEvent(
                method='http/ratelimit',
                status='denied',
                reason_code='rate_limited',
                message=f'Exceeded {rate_limit} req/min.',
            ))
            return _json_response(
                {'error': 'Rate limit exceeded.'},
                status=429,
                headers={'Retry-After': str(retry_after), **cors},
            )

        # Update token usage metadata cleanly
        if token_rec:
            token_rec.write({
                'last_used_at': fields.Datetime.now(),
                'last_client_ip': client_ip,
            })

        # 5. Parse JSON-RPC 2.0 body
        raw_body = request.httprequest.get_data(as_text=True) or ''
        try:
            payload = json.loads(raw_body)
        except ValueError:
            return _json_response(
                jsonrpc_error(None, JSONRPC_PARSE_ERROR, 'Invalid JSON body.'),
                status=400,
                headers=cors,
            )

        # Batch requests are rejected per modern MCP spec.
        if isinstance(payload, list):
            return _json_response(
                jsonrpc_error(None, JSONRPC_INVALID_REQUEST, 'JSON-RPC batch arrays are not supported.'),
                status=400,
                headers=cors,
            )

        # 6. Build strictly NON-PRIVILEGED user_env (su=False)
        user_ctx = dict(request.env(user=user_rec.id).context)
        if allowed_company_ids:
            user_ctx['allowed_company_ids'] = allowed_company_ids
        user_env = request.env(user=user_rec.id, context=user_ctx, su=False)

        policy = policy_rec.to_core_policy()
        backend = OdooMCPBackend(user_env=user_env)
        audit_hook = _OdooOperationalAuditHook(
            su_env,
            token_rec.id if token_rec else None,
            user_rec.id,
            policy_rec.id,
            client_ip,
        )
        dispatcher = MCPDispatcher(backend=backend, policy=policy, audit_hook=audit_hook)

        header_version = request.httprequest.headers.get('MCP-Protocol-Version')
        response_obj, resolved_version = dispatcher.dispatch(payload, header_version=header_version)

        resp_headers = {'MCP-Protocol-Version': resolved_version, **cors}

        # Notifications return 202 Accepted with empty body per Streamable HTTP spec.
        if response_obj is None:
            return Response('', status=202, headers=resp_headers)

        http_status = 200
        err_obj = response_obj.get('error')
        if isinstance(err_obj, dict) and err_obj.get('code') == MCP_UNSUPPORTED_PROTOCOL_VERSION:
            http_status = 400

        accept_header = (request.httprequest.headers.get('Accept') or '').lower()
        wants_sse = 'text/event-stream' in accept_header and 'application/json' not in accept_header
        if wants_sse:
            sse_headers = {
                'Content-Type': 'text/event-stream; charset=utf-8',
                'Cache-Control': 'no-cache, no-store',
                'X-Content-Type-Options': 'nosniff',
                **resp_headers,
            }
            return Response(format_sse_message(response_obj), status=http_status, headers=sse_headers)

        return _json_response(response_obj, status=http_status, headers=resp_headers)
