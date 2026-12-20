"""Default-deny security policy engine, domain sanitizer, and origin/IP validators."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Sequence
from urllib.parse import urlparse

from .constants import (
    ALLOWED_DOMAIN_OPERATORS,
    DEFAULT_MAX_LIMIT,
    DEFAULT_MAX_RESPONSE_BYTES,
    HARD_DENIED_FIELD_SUFFIXES,
    HARD_DENIED_FIELDS,
    HARD_DENIED_MODELS,
    HARD_MAX_LIMIT,
    HARD_MAX_RESPONSE_BYTES,
    MAX_DOMAIN_CLAUSES,
    MAX_DOMAIN_DEPTH,
    VALID_OPERATIONS,
)

_FIELD_SEGMENT_RE = re.compile(r'^[a-zA-Z_][a-zA-Z0-9_]*$')


class PolicyDecisionError(Exception):
    """Raised whenever a request violates the default-deny security policy."""

    def __init__(self, message: str, reason_code: str = 'policy_denied') -> None:
        super().__init__(message)
        self.message = message
        self.reason_code = reason_code


def is_model_hard_denied(model_name: str) -> bool:
    if not model_name or not isinstance(model_name, str):
        return True
    normalized = model_name.strip().lower()
    if normalized in HARD_DENIED_MODELS:
        return True
    if normalized.startswith('ir.actions.'):
        return True
    return False


def is_field_hard_denied(field_name: str) -> bool:
    """Block sensitive fields across outputs, writes, and dotted domain filters."""
    if not field_name or not isinstance(field_name, str):
        return True
    parts = field_name.strip().split('.')
    for part in parts:
        if not _FIELD_SEGMENT_RE.match(part):
            return True
        low = part.lower()
        if low in HARD_DENIED_FIELDS:
            return True
        if any(low.endswith(suffix) for suffix in HARD_DENIED_FIELD_SUFFIXES):
            return True
    return False


@dataclass(frozen=True)
class ModelRule:
    model: str
    allow_read: bool = False
    allow_search: bool = False
    allow_aggregate: bool = False
    allow_create: bool = False
    allow_write: bool = False
    allow_unlink: bool = False
    max_limit: int = DEFAULT_MAX_LIMIT
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES
    allowed_fields: frozenset[str] = field(default_factory=frozenset)
    denied_fields: frozenset[str] = field(default_factory=frozenset)
    writable_fields: frozenset[str] = field(default_factory=frozenset)
    extra_domain: tuple[Any, ...] = field(default_factory=tuple)

    def allows_operation(self, operation: str) -> bool:
        if operation not in VALID_OPERATIONS:
            return False
        return bool(getattr(self, f'allow_{operation}', False))

    def allowed_operations(self) -> list[str]:
        return [op for op in ('read', 'search', 'aggregate', 'create', 'write', 'unlink') if self.allows_operation(op)]

    def effective_max_limit(self) -> int:
        val = int(self.max_limit or DEFAULT_MAX_LIMIT)
        return max(1, min(val, HARD_MAX_LIMIT))

    def effective_max_response_bytes(self) -> int:
        val = int(self.max_response_bytes or DEFAULT_MAX_RESPONSE_BYTES)
        return max(1024, min(val, HARD_MAX_RESPONSE_BYTES))

    def is_binary_field_allowed(self, field_name: str) -> bool:
        """Binary/attachment fields are denied by default unless explicitly allowlisted."""
        return bool(self.allowed_fields and field_name in self.allowed_fields)

    def is_field_readable(self, field_name: str) -> bool:
        if is_field_hard_denied(field_name):
            return False
        parts = field_name.split('.')
        root = parts[0]
        if field_name in self.denied_fields or root in self.denied_fields:
            return False
        if self.allowed_fields:
            # Dotted traversal checks root field against allowlist; leaf already checked hard-deny.
            if field_name not in self.allowed_fields and root not in self.allowed_fields:
                return False
        return True

    def is_field_writable(self, field_name: str) -> bool:
        if '.' in field_name:
            return False
        if is_field_hard_denied(field_name):
            return False
        if field_name in self.denied_fields:
            return False
        if self.writable_fields:
            return field_name in self.writable_fields
        if self.allowed_fields:
            return field_name in self.allowed_fields
        return True


@dataclass(frozen=True)
class Policy:
    name: str
    active: bool = True
    rules: dict[str, ModelRule] = field(default_factory=dict)

    def get_rule(self, model_name: str, operation: str) -> ModelRule:
        if not self.active:
            raise PolicyDecisionError(f'Policy "{self.name}" is inactive.', 'policy_inactive')
        if is_model_hard_denied(model_name):
            raise PolicyDecisionError(
                f'Model "{model_name}" is permanently blocked by MCP security policy.',
                'model_hard_denied',
            )
        rule = self.rules.get(model_name)
        if rule is None:
            raise PolicyDecisionError(
                f'Model "{model_name}" is not allowlisted in policy "{self.name}" (default-deny).',
                'model_not_allowed',
            )
        if not rule.allows_operation(operation):
            raise PolicyDecisionError(
                f'Operation "{operation}" on model "{model_name}" is denied by policy "{self.name}".',
                'operation_denied',
            )
        return rule

    def has_any_operation(self, operation: str) -> bool:
        if not self.active:
            return False
        return any(
            not is_model_hard_denied(name) and rule.allows_operation(operation)
            for name, rule in self.rules.items()
        )

    def allowed_models(self) -> list[dict[str, Any]]:
        if not self.active:
            return []
        result = []
        for name in sorted(self.rules):
            if is_model_hard_denied(name):
                continue
            rule = self.rules[name]
            ops = rule.allowed_operations()
            if not ops:
                continue
            result.append({
                'model': name,
                'operations': ops,
                'max_limit': rule.effective_max_limit(),
                'allowed_fields': sorted(rule.allowed_fields) if rule.allowed_fields else None,
                'denied_fields': sorted(rule.denied_fields),
                'has_domain_filter': bool(rule.extra_domain),
            })
        return result

    def filter_readable_fields(
        self,
        rule: ModelRule,
        requested_fields: Sequence[str] | None,
        available_fields: Iterable[str],
        field_meta: dict[str, dict[str, Any]] | None = None,
    ) -> list[str]:
        """Return safe readable fields. Denies forbidden fields and un-allowlisted binary fields."""
        available = list(available_fields)
        meta_map = field_meta or {}

        def _is_binary(fname: str) -> bool:
            info = meta_map.get(fname)
            return isinstance(info, dict) and info.get('type') == 'binary'

        if requested_fields is not None:
            if not isinstance(requested_fields, (list, tuple)):
                raise PolicyDecisionError('fields must be a list of field names.', 'invalid_fields')
            safe: list[str] = []
            for fname in requested_fields:
                if not isinstance(fname, str):
                    raise PolicyDecisionError('Field names must be strings.', 'invalid_fields')
                if not rule.is_field_readable(fname):
                    raise PolicyDecisionError(
                        f'Field "{fname}" on model "{rule.model}" is forbidden by policy.',
                        'field_denied',
                    )
                if _is_binary(fname) and not rule.is_binary_field_allowed(fname):
                    raise PolicyDecisionError(
                        f'Binary field "{fname}" on model "{rule.model}" is excluded by default; add it to allowed_fields to expose it.',
                        'binary_field_denied',
                    )
                if fname not in safe:
                    safe.append(fname)
            return safe or ['id']

        # No explicit fields requested: exclude binary fields unless explicitly allowlisted.
        safe_default = [
            f for f in available
            if rule.is_field_readable(f) and (not _is_binary(f) or rule.is_binary_field_allowed(f))
        ]
        if 'id' in available and 'id' not in safe_default:
            safe_default.insert(0, 'id')
        return safe_default

    def validate_write_values(self, rule: ModelRule, values: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(values, dict) or not values:
            raise PolicyDecisionError('values must be a non-empty object.', 'invalid_values')
        for fname in values:
            if not isinstance(fname, str) or not rule.is_field_writable(fname):
                raise PolicyDecisionError(
                    f'Field "{fname}" on model "{rule.model}" is not writable under policy.',
                    'field_write_denied',
                )
        return dict(values)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> 'Policy':
        """Load a Policy from JSON/dict (used by the standalone JSON-2 bridge and tests)."""
        rules: dict[str, ModelRule] = {}
        for model_name, cfg in (data.get('models') or {}).items():
            if is_model_hard_denied(model_name):
                continue
            ops = set(cfg.get('operations') or [])
            rules[model_name] = ModelRule(
                model=model_name,
                allow_read='read' in ops,
                allow_search='search' in ops,
                allow_aggregate='aggregate' in ops,
                allow_create='create' in ops,
                allow_write='write' in ops,
                allow_unlink='unlink' in ops,
                max_limit=int(cfg.get('max_limit', DEFAULT_MAX_LIMIT)),
                max_response_bytes=int(cfg.get('max_response_bytes', DEFAULT_MAX_RESPONSE_BYTES)),
                allowed_fields=frozenset(cfg.get('allowed_fields') or ()),
                denied_fields=frozenset(cfg.get('denied_fields') or ()),
                writable_fields=frozenset(cfg.get('writable_fields') or ()),
                extra_domain=tuple(cfg.get('extra_domain') or ()),
            )
        return cls(
            name=str(data.get('name') or 'default'),
            active=bool(data.get('active', True)),
            rules=rules,
        )


def _check_value_depth(value: Any, depth: int = 0) -> None:
    if depth > MAX_DOMAIN_DEPTH:
        raise PolicyDecisionError('Domain value nesting exceeds safety limit.', 'domain_too_deep')
    if isinstance(value, (list, tuple)):
        for item in value:
            _check_value_depth(item, depth + 1)


def _normalize_domain_list(domain: Any) -> list[Any]:
    if domain is None or domain == [] or domain == ():
        return []
    if not isinstance(domain, (list, tuple)):
        raise PolicyDecisionError('domain must be a list of filter clauses.', 'invalid_domain')
    if len(domain) > MAX_DOMAIN_CLAUSES:
        raise PolicyDecisionError(
            f'domain exceeds maximum clause limit ({MAX_DOMAIN_CLAUSES}).',
            'domain_too_large',
        )
    return list(domain)


def _count_explicit_prefix(tokens: Sequence[Any]) -> list[Any]:
    """Validate Polish-notation Odoo domain arity and explicitly prepend '&' for top-level terms."""
    if not tokens:
        return []
    # Walk prefix expression checking arity.
    stack: list[int] = []  # expected operand count for each pending operator
    terms = 0
    for token in tokens:
        if isinstance(token, str):
            if token == '!':
                if stack:
                    stack[-1] -= 1
                stack.append(1)
            elif token in ('&', '|'):
                if stack:
                    stack[-1] -= 1
                stack.append(2)
            else:
                raise PolicyDecisionError(f'Unsupported domain logical operator: "{token}".', 'invalid_domain')
        else:
            if stack:
                stack[-1] -= 1
            else:
                terms += 1
        while stack and stack[-1] == 0:
            stack.pop()
            if not stack:
                terms += 1
    if stack:
        raise PolicyDecisionError('Malformed domain: incomplete logical operator arguments.', 'invalid_domain')
    if terms <= 1:
        return list(tokens)
    return ['&'] * (terms - 1) + list(tokens)


def validate_domain(domain: Any, rule: ModelRule) -> list[Any]:
    """Validate caller-supplied Odoo domain against syntax, operators, and field policy."""
    tokens = _normalize_domain_list(domain)
    if not tokens:
        return []

    validated: list[Any] = []
    for token in tokens:
        if isinstance(token, str):
            if token not in ('&', '|', '!'):
                raise PolicyDecisionError(
                    f'Unsupported domain logical operator: "{token}".',
                    'invalid_domain',
                )
            validated.append(token)
            continue
        if not isinstance(token, (list, tuple)) or len(token) != 3:
            raise PolicyDecisionError(
                'Each domain leaf must be a 3-element [field, operator, value] list.',
                'invalid_domain',
            )
        field_name, operator, value = token
        if not isinstance(field_name, str) or not isinstance(operator, str):
            raise PolicyDecisionError(
                'Domain field and operator must be strings.',
                'invalid_domain',
            )
        if not rule.is_field_readable(field_name):
            raise PolicyDecisionError(
                f'Filtering on field "{field_name}" on model "{rule.model}" is forbidden by policy.',
                'domain_field_denied',
            )
        op = operator.strip().lower()
        if op not in ALLOWED_DOMAIN_OPERATORS:
            raise PolicyDecisionError(
                f'Domain operator "{operator}" is not permitted.',
                'domain_operator_denied',
            )
        _check_value_depth(value)
        validated.append([field_name, op, value])

    return _count_explicit_prefix(validated)


def merge_domains(policy_domain: Sequence[Any] | None, user_domain: Sequence[Any] | None) -> list[Any]:
    """Strictly AND policy_domain and user_domain without risking OR-injection."""
    left = _count_explicit_prefix(list(policy_domain)) if policy_domain else []
    right = _count_explicit_prefix(list(user_domain)) if user_domain else []
    if not left:
        return right
    if not right:
        return left
    return ['&'] + left + right


def sanitize_record(record: dict[str, Any], rule: ModelRule) -> dict[str, Any]:
    """Defense-in-depth redaction ensuring no blocked/hard-denied field ever leaves the server."""
    return {
        k: v
        for k, v in record.items()
        if k == 'id' or rule.is_field_readable(k)
    }


def is_origin_allowed(origin: str | None, allowed_origins: Sequence[str] | None) -> bool:
    """Validate HTTP Origin header to defend against DNS rebinding attacks.

    Per MCP Streamable HTTP guidance:
    - Absent Origin (non-browser CLI/desktop MCP client) is allowed.
    - Present Origin MUST match the explicit allowlist (or loopback localhost/127.0.0.1
      when allowlist is empty — never arbitrary external origins!).
    """
    if not origin:
        return True
    cleaned = origin.strip().rstrip('/')
    if not cleaned:
        return True
    parsed = urlparse(cleaned)
    if parsed.scheme not in ('http', 'https') or not parsed.hostname:
        return False

    if allowed_origins:
        normalized_allow = {o.strip().rstrip('/').lower() for o in allowed_origins if o.strip()}
        if '*' in normalized_allow:
            return True
        return cleaned.lower() in normalized_allow

    # Fail closed for non-loopback browser origins when no allowlist is configured.
    return parsed.hostname.lower() in ('localhost', '127.0.0.1', '::1')


def is_ip_allowed(remote_ip: str | None, allowed_cidrs: Sequence[str] | None) -> bool:
    """Check client IP against optional allowlist of IPs or CIDR ranges."""
    if not allowed_cidrs:
        return True
    if not remote_ip:
        return False
    try:
        ip = ipaddress.ip_address(remote_ip.strip())
    except ValueError:
        return False
    for raw_entry in allowed_cidrs:
        entry = raw_entry.strip()
        if not entry:
            continue
        try:
            network = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            continue
        if ip in network:
            return True
    return False
