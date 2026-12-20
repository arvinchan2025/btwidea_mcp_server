"""Extension hook interfaces for optional Pro/Enterprise add-ons.

Community (LGPL-3) ships clean no-op/minimal defaults so the core stays lightweight
and zero-coupling. Enterprise add-ons (e.g. `btwidea_mcp_server_pro`) can implement:
- ComplianceAuditHook: immutable audit log with before/after diffs & SIEM export
- WriteApprovalHook: dry-run preview & human-in-the-loop approval queue for mutations
- CustomToolProvider: server-action & workflow tool builders
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass(frozen=True)
class AuditEvent:
    method: str
    tool_name: str | None = None
    model_name: str | None = None
    operation: str | None = None
    status: str = 'ok'  # 'ok' | 'denied' | 'error'
    reason_code: str | None = None
    message: str | None = None
    duration_ms: float = 0.0
    protocol_version: str | None = None
    record_ids: tuple[int, ...] = field(default_factory=tuple)


class AuditHook(Protocol):
    def record(self, event: AuditEvent) -> None:
        ...


class NoOpAuditHook:
    def record(self, event: AuditEvent) -> None:
        return None


class WriteApprovalHook(Protocol):
    def check_write(self, model: str, operation: str, values: dict[str, Any] | None, ids: list[int] | None) -> tuple[bool, str | None]:
        ...


class AllowPolicyWriteHook:
    """Default OSS hook: defers entirely to the default-deny Policy engine."""

    def check_write(self, model: str, operation: str, values: dict[str, Any] | None, ids: list[int] | None) -> tuple[bool, str | None]:
        return True, None
