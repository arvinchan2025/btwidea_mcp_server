"""Pure-Python, Odoo-independent core for BTWIdea MCP Server.

Reusable across Odoo 18, 19, 20 native modules and the standalone JSON-2 bridge.
"""

from .constants import (
    DEFAULT_PROTOCOL_VERSION,
    HARD_DENIED_MODELS,
    LATEST_PROTOCOL_VERSION,
    SUPPORTED_PROTOCOL_VERSIONS,
)
from .policy import (
    ModelRule,
    Policy,
    PolicyDecisionError,
    is_field_hard_denied,
    is_ip_allowed,
    is_model_hard_denied,
    is_origin_allowed,
    merge_domains,
    sanitize_record,
    validate_domain,
)
from .protocol import MCPDispatcher, MCPBackendProtocol, format_sse_message
from .ratelimit import SlidingWindowRateLimiter
from .tokens import (
    TOKEN_PREFIX,
    generate_token,
    hash_token,
    mask_token,
    verify_token_hash,
)

__all__ = [
    'DEFAULT_PROTOCOL_VERSION',
    'HARD_DENIED_MODELS',
    'LATEST_PROTOCOL_VERSION',
    'SUPPORTED_PROTOCOL_VERSIONS',
    'ModelRule',
    'Policy',
    'PolicyDecisionError',
    'is_field_hard_denied',
    'is_ip_allowed',
    'is_model_hard_denied',
    'is_origin_allowed',
    'merge_domains',
    'sanitize_record',
    'validate_domain',
    'MCPDispatcher',
    'MCPBackendProtocol',
    'format_sse_message',
    'SlidingWindowRateLimiter',
    'TOKEN_PREFIX',
    'generate_token',
    'hash_token',
    'mask_token',
    'verify_token_hash',
]
