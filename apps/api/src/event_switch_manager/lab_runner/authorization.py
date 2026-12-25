"""Single-use authorization contract for a controlled live console experiment."""

from __future__ import annotations

import hashlib
import json
import threading
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from event_switch_manager.console.allowlist import resolve_query_for_profile
from event_switch_manager.console.discovery import (
    BluetoothDirection,
    PortTransportKind,
    SerialPortInfo,
)
from event_switch_manager.console.lease import normalize_endpoint
from event_switch_manager.console.session import ConsoleSendOperation
from event_switch_manager.integrations import ConsoleQuery

from .targets import LAB_TARGETS, LabTarget

LAB_AUTHORIZATION_TTL_LIMIT_SECONDS = 30 * 60


class LabAuthorizationError(RuntimeError):
    """The lab authorization is missing, expired, mismatched or already used."""


@dataclass(slots=True)
class LabAuthorization:
    experiment_id: str
    target: LabTarget
    com_endpoint: str
    adapter_identity: str
    allowed_queries: tuple[ConsoleQuery, ...]
    issued_at: datetime
    expires_at: datetime
    operator_confirmed: bool
    artifact_sha256: str
    software_git_sha: str
    binding_mode: str = "stable-usb"
    identity_confidence: str = "stable"
    bluetooth_direction: str | None = None
    enumerated_bluetooth_direction: str | None = None
    _consumed: bool = field(default=False, init=False)
    _cancelled: bool = field(default=False, init=False)
    _bound_transport: object | None = field(default=None, init=False)
    _wake_count: int = field(default=0, init=False)
    _expires_monotonic: float = field(default=0.0, init=False, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)

    _IMMUTABLE = frozenset({
        "experiment_id", "target", "com_endpoint", "adapter_identity",
        "allowed_queries", "issued_at", "expires_at", "operator_confirmed",
        "artifact_sha256", "software_git_sha", "binding_mode",
        "identity_confidence", "bluetooth_direction",
        "enumerated_bluetooth_direction",
    })

    def __post_init__(self) -> None:
        ttl = (self.expires_at - datetime.now(UTC)).total_seconds()
        object.__setattr__(self, "_expires_monotonic", time.monotonic() + ttl)

    def __setattr__(self, name: str, value: object) -> None:
        if name in self._IMMUTABLE and hasattr(self, name):
            raise AttributeError(f"lab authorization field {name} is immutable")
        object.__setattr__(self, name, value)

    @property
    def consumed(self) -> bool:
        with self._lock:
            return self._consumed

    @property
    def cancelled(self) -> bool:
        with self._lock:
            return self._cancelled

    @property
    def digest(self) -> str:
        payload = {
            "experiment_id": self.experiment_id,
            "target": self.target.key,
            "expected_pid": self.target.expected_pid,
            "expected_release": self.target.expected_release,
            "com_endpoint": normalize_endpoint(self.com_endpoint),
            "adapter_identity": self.adapter_identity,
            "allowed_queries": [query.value for query in self.allowed_queries],
            "issued_at": self.issued_at.isoformat(),
            "expires_at": self.expires_at.isoformat(),
            "operator_confirmed": self.operator_confirmed,
            "artifact_sha256": self.artifact_sha256,
            "software_git_sha": self.software_git_sha,
            "binding_mode": self.binding_mode,
            "identity_confidence": self.identity_confidence,
            "bluetooth_direction": self.bluetooth_direction,
            "enumerated_bluetooth_direction": self.enumerated_bluetooth_direction,
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def _is_expired_unlocked(self) -> bool:
        return (
            time.monotonic() >= self._expires_monotonic
            or datetime.now(UTC) >= self.expires_at
        )

    def _ensure_valid(self) -> None:
        canonical = LAB_TARGETS.get(self.target.key)
        if canonical != self.target or self.allowed_queries != canonical.allowed_queries:
            raise LabAuthorizationError("lab target or query scope is not canonical")
        if not self.com_endpoint.strip() or not self.adapter_identity.strip():
            raise LabAuthorizationError("COM endpoint and adapter identity are required")
        ttl = (self.expires_at - self.issued_at).total_seconds()
        if not 0 < ttl <= LAB_AUTHORIZATION_TTL_LIMIT_SECONDS:
            raise LabAuthorizationError("authorization TTL is outside the allowed range")
        if self.binding_mode not in {"stable-usb", "manual-bluetooth"}:
            raise LabAuthorizationError("lab binding mode is not supported")
        if self.binding_mode == "manual-bluetooth":
            if self.identity_confidence != "manual-bound":
                raise LabAuthorizationError("manual lab binding confidence is invalid")
            if self.bluetooth_direction not in {"incoming", "outgoing"}:
                raise LabAuthorizationError(
                    "manual Bluetooth binding must pin a direction",
                )
            if self.enumerated_bluetooth_direction not in {
                "incoming", "outgoing", "unknown",
            }:
                raise LabAuthorizationError(
                    "manual Bluetooth binding must record enumerated direction",
                )
            if (
                self.enumerated_bluetooth_direction != "unknown"
                and self.bluetooth_direction != self.enumerated_bluetooth_direction
            ):
                raise LabAuthorizationError(
                    "operator and enumerated Bluetooth directions conflict",
                )
        elif self.identity_confidence != "stable":
            raise LabAuthorizationError("strict lab binding confidence is invalid")
        if not self.operator_confirmed:
            raise LabAuthorizationError("lab authorization requires operator confirmation")
        with self._lock:
            cancelled = self._cancelled
            expired = self._is_expired_unlocked()
        if cancelled:
            raise LabAuthorizationError("lab authorization was cancelled")
        if expired:
            raise LabAuthorizationError("lab authorization has expired")

    def authorize_open(self, transport: object) -> None:
        """Validate the transport request without consuming the one-shot token."""
        self._ensure_valid()
        if getattr(transport, "authorization", None) is not self:
            raise LabAuthorizationError("transport is not bound to this authorization")
        if getattr(transport, "source", None) is None:
            raise LabAuthorizationError("transport has no source")
        endpoint = str(getattr(transport, "lease_endpoint", ""))
        identity = str(getattr(transport, "port_identity", ""))
        if normalize_endpoint(endpoint) != normalize_endpoint(self.com_endpoint):
            raise LabAuthorizationError("COM endpoint does not match authorization")
        if identity != self.adapter_identity:
            raise LabAuthorizationError("adapter identity does not match authorization")
        with self._lock:
            if self._consumed:
                raise LabAuthorizationError("lab authorization was already used")

    def check_port(self, port: SerialPortInfo) -> None:
        self._ensure_valid()
        if normalize_endpoint(port.port) != normalize_endpoint(self.com_endpoint):
            raise LabAuthorizationError("enumerated COM endpoint changed")
        if port.adapter_identity != self.adapter_identity:
            raise LabAuthorizationError("enumeration adapter identity changed")
        if self.binding_mode == "manual-bluetooth":
            if port.transport_kind is not PortTransportKind.BLUETOOTH_SPP:
                raise LabAuthorizationError("manual binding requires Bluetooth SPP")
            if not port.pnp_instance_identity:
                raise LabAuthorizationError(
                    "manual binding requires a Bluetooth PnP instance identity",
                )
            if port.duplicate_identity:
                raise LabAuthorizationError("Bluetooth PnP identity is duplicated")
            expected = BluetoothDirection(str(self.enumerated_bluetooth_direction))
            if port.bluetooth_direction is not expected:
                raise LabAuthorizationError("Bluetooth enumeration direction changed")
            return
        if (
            port.transport_kind is PortTransportKind.BLUETOOTH_SPP
            or port.duplicate_identity
            or port.identity_quality.value != "stable"
        ):
            raise LabAuthorizationError("adapter identity is not unique and stable")

    def consume_for_open(self, port: SerialPortInfo) -> None:
        self.check_port(port)
        with self._lock:
            if self._consumed:
                raise LabAuthorizationError("lab authorization was already used")
            if self._cancelled:
                raise LabAuthorizationError("lab authorization was cancelled")
            if self._is_expired_unlocked():
                raise LabAuthorizationError("lab authorization has expired")
            self._consumed = True
            self._bound_transport = None

    def bind_transport(self, transport: object) -> None:
        with self._lock:
            if not self._consumed:
                raise LabAuthorizationError("cannot bind transport before consuming authorization")
            if self._bound_transport is not None:
                raise LabAuthorizationError("lab transport is already bound")
            if getattr(transport, "authorization", None) is not self:
                raise LabAuthorizationError("transport is not bound to this authorization")
            self._bound_transport = transport

    def check_active(self) -> None:
        self._ensure_valid()

    def remaining_seconds(self) -> float | None:
        mono_remaining = self._expires_monotonic - time.monotonic()
        wall_remaining = (self.expires_at - datetime.now(UTC)).total_seconds()
        return max(0.0, min(mono_remaining, wall_remaining))

    def _check_send(
        self,
        operation: ConsoleSendOperation,
        text: str,
        query: ConsoleQuery | None,
        *,
        consume_wake: bool,
    ) -> None:
        self._ensure_valid()
        with self._lock:
            consumed = self._consumed
            transport = self._bound_transport
        if not consumed:
            raise LabAuthorizationError("live connection was not opened under authorization")
        if len(text.encode("utf-8", errors="replace")) > 512:
            raise LabAuthorizationError("lab send exceeds the authorized bound")
        if transport is None:
            raise LabAuthorizationError("lab transport is not bound")
        pending = getattr(transport, "pending_data", None)
        if callable(pending) and pending():
            raise LabAuthorizationError("late terminal data is pending")
        if getattr(transport, "cleanup_required", False):
            raise LabAuthorizationError("serial cleanup is required")
        if operation in {
            ConsoleSendOperation.USERNAME,
            ConsoleSendOperation.PASSWORD,
            ConsoleSendOperation.ENABLE,
            ConsoleSendOperation.ENABLE_PASSWORD,
        }:
            if not text.endswith("\r"):
                raise LabAuthorizationError("credential send must end with one CR")
            body = text[:-1]
            if (
                not body
                or "\r" in body
                or "\n" in body
                or any(ord(char) < 32 or ord(char) > 126 for char in body)
            ):
                raise LabAuthorizationError("credential send contains control characters")
            if operation is ConsoleSendOperation.ENABLE and body != "enable":
                raise LabAuthorizationError("enable command text is fixed")
            if len(body) > 256:
                raise LabAuthorizationError("credential send exceeds the authorized bound")
            return
        if operation is ConsoleSendOperation.WAKE:
            with self._lock:
                if text != "\r" or self._wake_count >= 1:
                    raise LabAuthorizationError("only one authorized wake CR is allowed")
                if consume_wake:
                    self._wake_count += 1
            return
        if query is None:
            raise LabAuthorizationError("query identity is required for this send")
        if query not in self.allowed_queries:
            raise LabAuthorizationError("query is outside the authorized scope")
        spec = resolve_query_for_profile(self.target.profile, query)
        if operation is ConsoleSendOperation.QUERY:
            if text != spec.command + "\r":
                raise LabAuthorizationError("send text does not match the typed query")
            return
        if operation is ConsoleSendOperation.PAGINATION:
            if text != " ":
                raise LabAuthorizationError("pagination text is not permitted")
            return
        raise LabAuthorizationError("unrecognized lab send operation")

    def authorize_send(
        self,
        operation: ConsoleSendOperation,
        text: str,
        query: ConsoleQuery | None = None,
    ) -> None:
        self._check_send(operation, text, query, consume_wake=True)

    def authorize_query(self, query: ConsoleQuery) -> None:
        self._ensure_valid()
        with self._lock:
            consumed = self._consumed
            transport = self._bound_transport
        if not consumed:
            raise LabAuthorizationError("live connection was not opened under authorization")
        if query not in self.allowed_queries:
            raise LabAuthorizationError("query is outside the authorized scope")
        pending = getattr(transport, "pending_data", None)
        if callable(pending) and pending():
            # Do not accept a candidate completion while bytes are still
            # arriving.  The operator-assisted runner also checks this.
            raise LabAuthorizationError("late terminal data is pending")
        cleanup = getattr(transport, "cleanup_required", False)
        if cleanup:
            raise LabAuthorizationError("serial cleanup is required")

    def cancel(self) -> None:
        with self._lock:
            self._cancelled = True


def issue_authorization(
    target: LabTarget,
    *,
    com_endpoint: str,
    adapter_identity: str,
    ttl_seconds: float = 20 * 60,
    operator_confirmed: bool,
    artifact_sha256: str = "source-run",
    software_git_sha: str = "unknown",
    experiment_id: str | None = None,
    binding_mode: str = "stable-usb",
    identity_confidence: str = "stable",
    bluetooth_direction: str | None = None,
    enumerated_bluetooth_direction: str | None = None,
) -> LabAuthorization:
    """Create a fresh in-memory authorization; nothing is persisted."""
    if not operator_confirmed:
        raise LabAuthorizationError("operator confirmation is required")
    if not com_endpoint.strip() or not adapter_identity.strip():
        raise LabAuthorizationError("COM endpoint and adapter identity are required")
    if not 0 < ttl_seconds <= LAB_AUTHORIZATION_TTL_LIMIT_SECONDS:
        raise LabAuthorizationError("authorization TTL is outside the allowed range")
    canonical = LAB_TARGETS.get(target.key)
    if canonical is None or canonical != target:
        raise LabAuthorizationError("forged lab target is not accepted")
    if not target.allowed_queries:
        raise LabAuthorizationError("target has no authorized queries")
    if binding_mode not in {"stable-usb", "manual-bluetooth"}:
        raise LabAuthorizationError("unsupported lab binding mode")
    if binding_mode == "manual-bluetooth":
        if identity_confidence != "manual-bound":
            raise LabAuthorizationError("manual Bluetooth binding requires manual confidence")
        if bluetooth_direction not in {"incoming", "outgoing"}:
            raise LabAuthorizationError(
                "manual Bluetooth binding must pin a direction",
            )
        if enumerated_bluetooth_direction is None:
            enumerated_bluetooth_direction = bluetooth_direction
        if enumerated_bluetooth_direction not in {"incoming", "outgoing", "unknown"}:
            raise LabAuthorizationError(
                "manual Bluetooth binding must record enumerated direction",
            )
        if (
            enumerated_bluetooth_direction != "unknown"
            and bluetooth_direction != enumerated_bluetooth_direction
        ):
            raise LabAuthorizationError(
                "operator and enumerated Bluetooth directions conflict",
            )
    elif identity_confidence != "stable":
        raise LabAuthorizationError("strict binding requires stable confidence")
    now = datetime.now(UTC)
    return LabAuthorization(
        experiment_id=experiment_id or str(uuid4()),
        target=target,
        com_endpoint=com_endpoint.strip(),
        adapter_identity=adapter_identity.strip(),
        allowed_queries=tuple(target.allowed_queries),
        issued_at=now,
        expires_at=now + timedelta(seconds=ttl_seconds),
        operator_confirmed=True,
        artifact_sha256=artifact_sha256,
        software_git_sha=software_git_sha,
        binding_mode=binding_mode,
        identity_confidence=identity_confidence,
        bluetooth_direction=bluetooth_direction,
        enumerated_bluetooth_direction=enumerated_bluetooth_direction,
    )


def wait_for_authorization_expiry(authorization: LabAuthorization) -> None:
    """Test/helper hook; never used by product runtime."""
    remaining = authorization.remaining_seconds()
    if remaining is not None and remaining > 0:
        time.sleep(remaining)


__all__ = [
    "LAB_AUTHORIZATION_TTL_LIMIT_SECONDS",
    "LabAuthorization",
    "LabAuthorizationError",
    "issue_authorization",
]
