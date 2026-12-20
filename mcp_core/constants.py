"""Protocol constants, JSON-RPC 2.0 codes, and hard-coded security denylists."""

from __future__ import annotations

SERVER_NAME = 'btwidea-mcp-server'
SERVER_VERSION = '1.0.0'

# Supported MCP specification revisions (newest first).
# 2026-07-28: modern stateless core (per-request protocol version header/_meta).
# 2025-11-25 / 2025-06-18 / 2025-03-26: handshake-era compatibility for existing clients.
LATEST_PROTOCOL_VERSION = '2026-07-28'
DEFAULT_PROTOCOL_VERSION = '2025-11-25'
STATELESS_PROTOCOL_VERSIONS = frozenset({'2026-07-28'})
HANDSHAKE_PROTOCOL_VERSIONS = frozenset({
    '2025-11-25',
    '2025-06-18',
    '2025-03-26',
})
SUPPORTED_PROTOCOL_VERSIONS = (
    '2026-07-28',
    '2025-11-25',
    '2025-06-18',
    '2025-03-26',
)

PROTOCOL_VERSION_META_KEY = 'io.modelcontextprotocol/protocolVersion'

# Standard JSON-RPC 2.0 & MCP error codes
JSONRPC_PARSE_ERROR = -32700
JSONRPC_INVALID_REQUEST = -32600
JSONRPC_METHOD_NOT_FOUND = -32601
JSONRPC_INVALID_PARAMS = -32602
JSONRPC_INTERNAL_ERROR = -32603

MCP_RESOURCE_NOT_FOUND = -32002
MCP_ACCESS_DENIED = -32010
MCP_RATE_LIMITED = -32011
MCP_UNSUPPORTED_PROTOCOL_VERSION = -32020

# Safe domain operators allowed from external MCP callers
ALLOWED_DOMAIN_OPERATORS = frozenset({
    '=',
    '!=',
    '>',
    '>=',
    '<',
    '<=',
    'like',
    'not like',
    'ilike',
    'not ilike',
    '=like',
    '=ilike',
    'in',
    'not in',
    'child_of',
    'parent_of',
})

# Models that can NEVER be exposed through MCP, even if an admin tries to add a rule.
# Prevents credential exfiltration, self-escalation, and arbitrary code execution.
HARD_DENIED_MODELS = frozenset({
    # MCP server control plane
    'btwidea.mcp.policy',
    'btwidea.mcp.model.rule',
    'btwidea.mcp.token',
    'btwidea.mcp.log',
    # Credentials & auth
    'res.users.apikeys',
    'res.users.apikeys.description',
    'res.users.identitycheck',
    'auth_oauth.provider',
    'auth_passkey.key',
    'auth_totp.device',
    'auth_totp.wizard',
    # System configuration & code execution
    'ir.config_parameter',
    'ir.cron',
    'ir.cron.trigger',
    'ir.actions.server',
    'ir.actions.actions',
    'ir.module.module',
    'ir.module.module.dependency',
    'ir.model.access',
    'ir.access',
    'ir.rule',
    'ir.ui.view',
    'ir.asset',
    'ir.exports',
    'ir.logging',
    'base.automation',
    # Outgoing/incoming mail credentials
    'ir.mail_server',
    'fetchmail.server',
    'mail.mail',
    # Payment provider secrets
    'payment.provider',
    'payment.token',
})

# Exact field names blocked across ALL models (output, write, and domain filters).
HARD_DENIED_FIELDS = frozenset({
    'password',
    'password_crypt',
    'new_password',
    'totp_secret',
    'api_key',
    'apikey',
    'api_key_ids',
    'access_token',
    'refresh_token',
    'signup_token',
    'reset_password_token',
    'oauth_access_token',
    'oauth_uid',
    'token_hash',
    'private_key',
    'secret_key',
    'client_secret',
    'webhook_secret',
    'smtp_pass',
    'db_password',
})

# Substring patterns for fields that should be blocked by default unless no collision.
HARD_DENIED_FIELD_SUFFIXES = (
    '_password',
    '_passwd',
    '_secret',
    '_token',
    '_api_key',
    '_apikey',
    '_private_key',
)

# Operations recognized by the policy engine
VALID_OPERATIONS = frozenset({
    'read',
    'search',
    'aggregate',
    'create',
    'write',
    'unlink',
})

HARD_MAX_LIMIT = 500
DEFAULT_MAX_LIMIT = 100
DEFAULT_MAX_RESPONSE_BYTES = 131072  # 128 KiB default payload budget per search_read call
HARD_MAX_RESPONSE_BYTES = 524288     # 512 KiB hard ceiling
DEFAULT_RATE_LIMIT_PER_MIN = 60
MAX_DOMAIN_DEPTH = 6
MAX_DOMAIN_CLAUSES = 50
