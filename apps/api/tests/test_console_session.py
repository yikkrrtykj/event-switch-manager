from __future__ import annotations

import time
from collections.abc import Iterator
from dataclasses import replace
from typing import cast

import pytest

from event_switch_manager.console.allowlist import (
    FamilyUnknown,
    QueryNotAllowed,
    QueryNotSupported,
    resolve_profile,
)
from event_switch_manager.console.lease import (
    ConsoleLeaseManager,
    LeaseConflict,
    default_lease_manager,
    normalize_endpoint,
)
from event_switch_manager.console.models import ConsoleSource
from event_switch_manager.console.session import (
    AmbiguousAdapterIdentity,
    AmbiguousConsoleOutput,
    AuthenticationError,
    ConsoleCredentials,
    ConsoleSession,
    ConsoleTimeout,
    CredentialInputError,
    DeviceCommandError,
    EnableError,
    LiveDeviceDisabled,
    SessionCleanupError,
    SessionError,
    SessionState,
    SessionStateError,
    UnexpectedAuthPrompt,
    UnexpectedConsolePrompt,
    UnsafeConsoleState,
)
from event_switch_manager.console.simulator import (
    SimulatedConsoleTransport,
    SimulatorProfile,
    profiles,
)
from event_switch_manager.console.transport import TransportError
from event_switch_manager.integrations import ConsoleQuery

PROFILE = profiles()[3]
CREDS = ConsoleCredentials("console", "synthetic-password", "synthetic-enable")


@pytest.fixture(autouse=True)
def _reset_default_lease_manager() -> Iterator[None]:
    default_lease_manager().reset_for_tests()
    yield
    default_lease_manager().reset_for_tests()


def _session(
    profile: SimulatorProfile = PROFILE, *,
    manager: ConsoleLeaseManager | None = None,
    wrong_password: bool = False,
    enable_failure: bool = False,
    timeout_commands: frozenset[ConsoleQuery] = frozenset(),
    disconnect_commands: frozenset[ConsoleQuery] = frozenset(),
    error_commands: frozenset[ConsoleQuery] = frozenset(),
    pagination: bool = True,
    chunk_size: int = 5,
    timeout: float = 1.0,
) -> ConsoleSession:
    transport = SimulatedConsoleTransport(
        profile=profile,
        chunk_size=chunk_size,
        pagination=pagination,
        wrong_password=wrong_password,
        enable_failure=enable_failure,
        timeout_commands=timeout_commands,
        disconnect_commands=disconnect_commands,
        error_commands=error_commands,
    )
    return ConsoleSession(
        transport,
        lease_manager=manager,
        timeout=timeout,
    )


def test_open_query_close_lease_and_source() -> None:
    session = _session()
    session.open(CREDS)
    assert session.state is SessionState.PRIVILEGED_EXEC
    assert session.source.value == "SIMULATOR"
    assert session.port_identity == "sim:synthetic-9300"
    output = session.query(ConsoleQuery.VERSION)
    assert "FIXTURE930001" in output
    assert "show version" not in output
    assert session.last_query_results[-1].query is ConsoleQuery.VERSION
    session.close()
    assert session.state.value == "CLOSED"
    assert session.last_query_results  # evidence is not lost on close
    session.close()
    assert session.state.value == "CLOSED"


def test_wrong_password_fails_closed_without_secret_or_lease() -> None:
    manager = ConsoleLeaseManager()
    session = _session(manager=manager, wrong_password=True)
    with pytest.raises(AuthenticationError) as error:
        session.open(CREDS)
    assert "synthetic-password" not in str(error.value)
    assert session.state is SessionState.FAILED
    assert manager.active_owner("sim:synthetic-9300") is None


def test_enable_failure_fails_closed_and_releases_lease() -> None:
    manager = ConsoleLeaseManager()
    session = _session(manager=manager, enable_failure=True)
    with pytest.raises(EnableError):
        session.open(CREDS)
    assert session.state is SessionState.FAILED
    assert manager.active_owner("sim:synthetic-9300") is None


def test_single_owner_lease_rejects_concurrent_session_and_recovers() -> None:
    manager = ConsoleLeaseManager()
    first = _session(manager=manager)
    second = _session(manager=manager)
    first.open(CREDS)
    with pytest.raises(LeaseConflict):
        second.open(CREDS)
    first.close()
    second.open(CREDS)
    assert second.state is SessionState.PRIVILEGED_EXEC
    second.close()


def test_two_default_sessions_share_the_global_lease_manager() -> None:
    first = _session()
    second = _session()
    first.open(CREDS)
    try:
        with pytest.raises(LeaseConflict):
            second.open(CREDS)
    finally:
        first.close()


def test_two_default_sessions_on_different_ports_both_open() -> None:
    first = _session(profiles()[3])
    second = _session(profiles()[2])
    first.open(CREDS)
    second.open(ConsoleCredentials("console", "synthetic-password", "synthetic-enable"))
    try:
        assert first.port_identity != second.port_identity
    finally:
        second.close()
        first.close()


def test_same_owner_cannot_acquire_the_same_endpoint_twice() -> None:
    manager = ConsoleLeaseManager()
    first = manager.acquire("usb:0403:6001:ABC", "owner-a", endpoint="COM3")
    try:
        with pytest.raises(LeaseConflict):
            manager.acquire("usb:0403:6001:ABC", "owner-a", endpoint="COM3")
    finally:
        first.release()


def test_lease_aliases_com_and_physical_identity_are_not_reacquired() -> None:
    manager = ConsoleLeaseManager()
    first = manager.acquire(
        "usb:0403:6001:ABC", "owner-a", endpoint="COM3",
    )
    try:
        with pytest.raises(LeaseConflict):
            manager.acquire(
                "usb:0403:9999:XYZ", "owner-b", endpoint=r"\\.\com3",
            )
        assert normalize_endpoint("COM3") == normalize_endpoint(r"\\.\com3")
    finally:
        first.release()
    second = manager.acquire(
        "usb:0403:9999:XYZ", "owner-b", endpoint="COM3",
    )
    first.release()  # stale lease must not release the new owner's lease
    assert manager.active_owner("COM3") == "owner-b"
    second.release()


def test_unsupported_and_arbitrary_queries_are_rejected() -> None:
    session = _session(profiles()[4])  # C1000
    session.open(ConsoleCredentials("console", "synthetic-password", None))
    session.set_profile(resolve_profile("C1000-24P-4G-L", "15.2(7)E1"))
    with pytest.raises(QueryNotSupported):
        session.query(ConsoleQuery.STACK)
    with pytest.raises(QueryNotAllowed):
        session.query("show version")  # type: ignore[arg-type]
    # still usable after a rejected query; no command was sent
    assert "C1000-24P-4G-L" in session.query(ConsoleQuery.INVENTORY)
    session.close()


def test_timeout_closes_session_and_releases_lease() -> None:
    manager = ConsoleLeaseManager()
    session = _session(
        manager=manager,
        timeout_commands=frozenset({ConsoleQuery.VERSION}),
    )
    session.open(CREDS)
    with pytest.raises(ConsoleTimeout):
        session.query(ConsoleQuery.VERSION)
    assert session.state is SessionState.FAILED
    assert manager.active_owner("sim:synthetic-9300") is None


def test_disconnect_closes_session_and_releases_lease() -> None:
    manager = ConsoleLeaseManager()
    session = _session(
        manager=manager,
        disconnect_commands=frozenset({ConsoleQuery.INVENTORY}),
    )
    session.open(CREDS)
    with pytest.raises(SessionError):
        session.query(ConsoleQuery.INVENTORY)
    assert session.state is SessionState.FAILED
    assert manager.active_owner("sim:synthetic-9300") is None


def test_device_command_error_is_bounded_and_does_not_auto_retry() -> None:
    manager = ConsoleLeaseManager()
    session = _session(
        manager=manager,
        error_commands=frozenset({ConsoleQuery.INVENTORY}),
    )
    session.open(CREDS)
    with pytest.raises(DeviceCommandError):
        session.query(ConsoleQuery.INVENTORY)
    assert session.state is SessionState.PRIVILEGED_EXEC
    assert manager.active_owner("sim:synthetic-9300") is not None
    session.close()


def test_pagination_is_bounded_and_does_not_expose_marker() -> None:
    profile = replace(
        PROFILE,
        interfaces=tuple(f"Gi1/0/{index}" for index in range(1, 10)),
    )
    session = _session(profile=profile, pagination=True, chunk_size=7)
    session.open(CREDS)
    session.set_profile(resolve_profile("C9300L-24P-4X", "17.12.4"))
    output = session.query(ConsoleQuery.INTERFACES)
    assert "--More--" not in output
    assert "Gi1/0/9" in output
    session.close()


def test_family_must_be_established_for_non_bootstrap_queries() -> None:
    session = _session()
    session.open(CREDS)
    with pytest.raises(FamilyUnknown):
        session.query(ConsoleQuery.LICENSE)
    session.close()


class _UnsafeTransport:
    source = ConsoleSource.SIMULATOR
    port_identity = "sim:unsafe-mode"

    def __init__(self) -> None:
        self._sent = False
        self._open = False

    def pending_data(self) -> bool:
        return False

    def open(self) -> None:
        self._open = True

    def close(self) -> None:
        self._open = False

    def write(self, text: str) -> None:
        _ = text

    def read_chunk(self, timeout: float) -> str:
        _ = timeout
        if not self._open:
            raise RuntimeError("closed")
        if self._sent:
            return ""
        self._sent = True
        return "R1(config)#"


class _ScriptedTransport:
    source = ConsoleSource.SIMULATOR
    port_identity = "sim:scripted"
    lease_endpoint = "sim:scripted"
    identity_quality = "stable"

    def __init__(
        self,
        initial: str | list[str],
        responses: dict[str, str | tuple[str, ...]],
    ) -> None:
        self._queue: list[str] = (
            list(initial) if isinstance(initial, list) else [initial]
        )
        self._responses = responses
        self._open = False
        self.writes: list[str] = []

    def pending_data(self) -> bool:
        return bool(self._queue)

    def open(self) -> None:
        self._open = True

    def close(self) -> None:
        self._open = False

    def write(self, text: str) -> None:
        self.writes.append(text)
        response = self._responses.get(text.rstrip("\r\n"))
        if isinstance(response, str):
            self._queue.append(response)
        elif response is not None:
            self._queue.extend(response)

    def read_chunk(self, timeout: float) -> str:
        _ = timeout
        if not self._open:
            raise RuntimeError("closed")
        return self._queue.pop(0) if self._queue else ""


def test_configuration_mode_is_rejected_before_queries() -> None:
    manager = ConsoleLeaseManager()
    session = ConsoleSession(
        _UnsafeTransport(), lease_manager=manager, timeout=1.0,
    )
    with pytest.raises(SessionError):
        session.open(CREDS)
    assert session.state is SessionState.FAILED
    assert manager.active_owner("sim:unsafe-mode") is None


def test_prompt_identity_must_remain_bound_to_initial_exec_prompt() -> None:
    manager = ConsoleLeaseManager()
    transport = _ScriptedTransport(
        "R1>\n",
        {"show version": "show version\nCisco IOS XE\nEvil#\n"},
    )
    session = ConsoleSession(transport, lease_manager=manager, timeout=1.0)
    session.open(None)
    with pytest.raises(UnexpectedConsolePrompt):
        session.query(ConsoleQuery.VERSION)
    assert session.state is SessionState.FAILED
    assert manager.active_owner("sim:scripted") is None


def test_query_prompt_privilege_mode_cannot_silently_change() -> None:
    manager = ConsoleLeaseManager()
    transport = _ScriptedTransport(
        "R1#\n",
        {"show version": "show version\nR1>\n"},
    )
    session = ConsoleSession(transport, lease_manager=manager, timeout=1.0)
    session.open(None)
    with pytest.raises(UnexpectedConsolePrompt):
        session.query(ConsoleQuery.VERSION)
    assert session.state is SessionState.FAILED
    assert manager.active_owner("sim:scripted") is None


def test_prompt_like_text_in_body_fails_complete_output() -> None:
    manager = ConsoleLeaseManager()
    transport = _ScriptedTransport(
        "R1>\n",
        {"show version": "show version\nR1#\nmore output\nR1>\n"},
    )
    session = ConsoleSession(transport, lease_manager=manager, timeout=1.0)
    session.open(None)
    with pytest.raises(AmbiguousConsoleOutput):
        session.query(ConsoleQuery.VERSION)
    assert session.state is SessionState.FAILED
    assert manager.active_owner("sim:scripted") is None


def test_prompt_like_chunk_boundary_is_not_accepted() -> None:
    transport = _ScriptedTransport(
        "R1>\n",
        {"show version": ("show version\nR1#", "\nmore output\nR1>\n")},
    )
    session = ConsoleSession(transport, lease_manager=ConsoleLeaseManager(), timeout=1.0)
    session.open(None)
    with pytest.raises(AmbiguousConsoleOutput):
        session.query(ConsoleQuery.VERSION)


def test_auth_prompt_during_query_does_not_send_credentials() -> None:
    transport = _ScriptedTransport(
        "R1>\n",
        {"show version": "Username: "},
    )
    session = ConsoleSession(transport, lease_manager=ConsoleLeaseManager(), timeout=1.0)
    session.open(None)
    with pytest.raises(UnexpectedAuthPrompt):
        session.query(ConsoleQuery.VERSION)
    assert transport.writes == ["show version\r"]


def test_buffered_trailing_response_after_candidate_prompt_is_rejected() -> None:
    transport = _ScriptedTransport(
        "R1>\n",
        {"show version": ("show version\nR1>", "\nstill in response")},
    )
    session = ConsoleSession(transport, lease_manager=ConsoleLeaseManager(), timeout=1.0)
    session.open(None)
    with pytest.raises(SessionError):
        session.query(ConsoleQuery.VERSION)
    assert transport.writes == ["show version\r"]


@pytest.mark.parametrize("chunk_size", [1, 9])
def test_simulator_restores_exec_state_after_pagination(chunk_size: int) -> None:
    profile = replace(
        PROFILE,
        interfaces=tuple(f"Gi1/0/{index}" for index in range(1, 10)),
    )
    session = _session(
        profile=profile, pagination=True, chunk_size=chunk_size,
    )
    session.open(CREDS)
    session.set_profile(resolve_profile("C9300L-24P-4X", "17.12.4"))
    try:
        interfaces = session.query(ConsoleQuery.INTERFACES)
        assert "Gi1/0/9" in interfaces
        assert "FIXTURE930001" in session.query(ConsoleQuery.VERSION)
        assert session.state is SessionState.PRIVILEGED_EXEC
    finally:
        session.close()


def test_discovery_deadline_bounds_silent_transport_read() -> None:
    import time

    session = _session(
        timeout=0.5,
        timeout_commands=frozenset({ConsoleQuery.VERSION}),
    )
    session.open(CREDS)
    session.start_discovery(deadline_seconds=0.01)
    started = time.monotonic()
    try:
        with pytest.raises(Exception) as error:
            session.query(ConsoleQuery.VERSION)
        elapsed = time.monotonic() - started
        assert type(error.value).__name__ == "DiscoveryTimeout"
        assert elapsed < 0.25
    finally:
        session.close()


class _WhitespacePendingTransport(_ScriptedTransport):
    def __init__(self) -> None:
        super().__init__("R1>\n", {"show version": "show version\n--More--"})
        self.whitespace_reads = 0
        self.query_started = False

    def write(self, text: str) -> None:
        self.query_started = True
        super().write(text)

    def pending_data(self) -> bool:
        return self.query_started and self.whitespace_reads < 100

    def read_chunk(self, timeout: float) -> str:
        if self.query_started and self.whitespace_reads < 100:
            import time

            time.sleep(0.005)
            self.whitespace_reads += 1
            return "\n"
        return super().read_chunk(timeout)


def test_pagination_whitespace_drain_uses_one_deadline() -> None:
    import time

    session = ConsoleSession(
        _WhitespacePendingTransport(),
        lease_manager=ConsoleLeaseManager(),
        timeout=0.2,
        startup_quiet_seconds=0.05,
    )
    session.open(None)
    started = time.monotonic()
    try:
        with pytest.raises(SessionError):
            session.query(ConsoleQuery.VERSION)
        assert time.monotonic() - started < 0.5
    finally:
        session.close()


def test_body_pagination_at_chunk_boundary_is_not_continued() -> None:
    transport = _ScriptedTransport(
        "R1>\n",
        {"show version": ("show version\n--More--", "\nmore output\nR1>\n")},
    )
    session = ConsoleSession(transport, lease_manager=ConsoleLeaseManager(), timeout=1.0)
    session.open(None)
    with pytest.raises(SessionError):
        session.query(ConsoleQuery.VERSION)
    assert transport.writes == ["show version\r"]


def test_login_pagination_is_not_continued() -> None:
    manager = ConsoleLeaseManager()
    transport = _ScriptedTransport("R1>\n--More--\n", {})
    session = ConsoleSession(transport, lease_manager=manager, timeout=1.0)
    with pytest.raises(SessionError):
        session.open(None)
    assert transport.writes == []
    assert manager.active_owner("sim:scripted") is None


def test_cumulative_session_response_limit_fails_closed() -> None:
    transport = _ScriptedTransport(
        "R1>\n",
        {"show version": "show version\n" + "x" * 100 + "\nR1>\n"},
    )
    session = ConsoleSession(
        transport,
        lease_manager=ConsoleLeaseManager(),
        timeout=1.0,
        max_total_response_bytes=20,
    )
    session.open(None)
    with pytest.raises(SessionError):
        session.query(ConsoleQuery.VERSION)
    assert session.state is SessionState.FAILED


@pytest.mark.parametrize("value", [
    "bad\rvalue",
    "bad\nvalue",
    "bad\x1bvalue",
    "bad\x00value",
    "bad\x7fvalue",
    "x" * 129,
])
def test_authentication_inputs_reject_terminal_control_and_overlength(
    value: str,
) -> None:
    manager = ConsoleLeaseManager()
    session = ConsoleSession(
        SimulatedConsoleTransport(profile=PROFILE), lease_manager=manager, timeout=1.0,
    )
    credentials = ConsoleCredentials(value, "synthetic-password", None)
    with pytest.raises(CredentialInputError):
        session.open(credentials)
    assert manager.active_owner("sim:synthetic-9300") is None


def test_live_and_ambiguous_transports_are_not_connectable() -> None:
    class Live(_ScriptedTransport):
        source = ConsoleSource.LIVE_DEVICE

    class Ambiguous(_ScriptedTransport):
        identity_quality = "ambiguous"

    live = ConsoleSession(Live("R1>\n", {}), timeout=1.0)
    with pytest.raises(LiveDeviceDisabled):
        live.open(None)
    ambiguous = ConsoleSession(Ambiguous("R1>\n", {}), timeout=1.0)
    with pytest.raises(AmbiguousAdapterIdentity):
        ambiguous.open(None)


def test_two_concurrent_queries_on_one_session_are_serialized() -> None:
    from concurrent.futures import ThreadPoolExecutor

    session = _session()
    session.open(CREDS)
    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(
                session.query,
                [ConsoleQuery.VERSION, ConsoleQuery.INVENTORY],
            ))
        assert any("FIXTURE930001" in item for item in results)
        assert session.state is SessionState.PRIVILEGED_EXEC
    finally:
        session.close()


class _SlowTransport(_ScriptedTransport):
    def read_chunk(self, timeout: float) -> str:
        import time

        time.sleep(0.03)
        return super().read_chunk(timeout)


def test_cancel_discovery_does_not_block_on_query_held_state_lock() -> None:
    import threading
    import time

    session = ConsoleSession(
        _SlowTransport("R1>\n", {"show version": "show version\nR1>\n"}),
        lease_manager=ConsoleLeaseManager(),
        timeout=2.0,
    )
    session.open(None)
    session.start_discovery(deadline_seconds=30)
    errors: list[BaseException] = []

    def run_query() -> None:
        try:
            session.query(ConsoleQuery.VERSION)
        except BaseException as exc:  # record the expected cancellation
            errors.append(exc)

    query_thread = threading.Thread(target=run_query)
    query_thread.start()
    time.sleep(0.01)
    started = time.monotonic()
    session.cancel_discovery()
    cancel_elapsed = time.monotonic() - started
    query_thread.join(timeout=5)
    try:
        assert not query_thread.is_alive()
        assert cancel_elapsed < 0.5
        assert errors and isinstance(errors[0], SessionError)
        assert session.state is SessionState.FAILED
    finally:
        session.close()


def test_close_during_query_has_a_defined_serialized_outcome() -> None:
    import threading
    import time

    session = ConsoleSession(
        _SlowTransport("R1>\n", {"show version": "show version\nR1>\n"}),
        lease_manager=ConsoleLeaseManager(),
        timeout=2.0,
    )
    session.open(None)
    result: list[str | None] = [None]

    def run_query() -> None:
        try:
            result[0] = session.query(ConsoleQuery.VERSION)
        except SessionError:
            result[0] = None

    query_thread = threading.Thread(target=run_query)
    query_thread.start()
    time.sleep(0.01)
    closer = threading.Thread(target=session.close)
    closer.start()
    query_thread.join(timeout=5)
    closer.join(timeout=5)
    assert not query_thread.is_alive()
    assert not closer.is_alive()
    assert session.state is SessionState.CLOSED
    assert result[0] is None or "show version" not in result[0]


class _OpenFailure(_ScriptedTransport):
    def open(self) -> None:
        raise TransportError("safe-open-failure")


class _CloseFailure(_ScriptedTransport):
    def __init__(self, *args: object, **kwargs: object) -> None:
        super().__init__(*args, **kwargs)  # type: ignore[arg-type]
        self.close_attempts = 0

    def close(self) -> None:
        self.close_attempts += 1
        raise TransportError("safe-close-failure")


class _RecoveringCloseFailure(_CloseFailure):
    def close(self) -> None:
        self.close_attempts += 1
        if self.close_attempts == 1:
            raise TransportError("safe-close-failure")
        super(_CloseFailure, self).close()


class _WriteFailure(_ScriptedTransport):
    def write(self, text: str) -> None:
        raise TransportError("safe-write-failure")


def test_transport_open_failure_releases_lease() -> None:
    manager = ConsoleLeaseManager()
    session = ConsoleSession(_OpenFailure("R1>\n", {}), lease_manager=manager)
    with pytest.raises(SessionError):
        session.open(None)
    assert session.state is SessionState.FAILED
    assert manager.active_owner("sim:scripted") is None


def test_transport_close_failure_does_not_claim_safe_release() -> None:
    manager = ConsoleLeaseManager()
    session = ConsoleSession(_CloseFailure("R1>\n", {}), lease_manager=manager)
    session.open(None)
    with pytest.raises(SessionCleanupError):
        session.close()
    assert session.state is SessionState.FAILED
    # The transport may still own the endpoint; the application lease must
    # remain held rather than falsely advertising a safe release.
    assert manager.active_owner("sim:scripted") is not None


def test_failed_cleanup_can_be_retried_after_transport_recovers() -> None:
    manager = ConsoleLeaseManager()
    transport = _RecoveringCloseFailure("R1>\n", {})
    session = ConsoleSession(transport, lease_manager=manager)
    session.open(None)
    with pytest.raises(SessionCleanupError):
        session.close()
    assert manager.active_owner("sim:scripted") is not None
    session.close()
    assert session.state is SessionState.CLOSED
    assert manager.active_owner("sim:scripted") is None


class _ReadAndCloseFailure(_ScriptedTransport):
    def __init__(self, initial: str, responses: dict[str, str | tuple[str, ...]]):
        super().__init__(initial, responses)
        self._quiet_started: float | None = None

    def read_chunk(self, timeout: float) -> str:
        _ = timeout
        if self._queue:
            return self._queue.pop(0)
        now = time.monotonic()
        if self._quiet_started is None:
            self._quiet_started = now
        if now - self._quiet_started < 0.2:
            time.sleep(0.01)
            return ""
        raise TransportError("safe-read-failure")

    def close(self) -> None:
        raise TransportError("safe-close-failure")


class _PromptTrailingWhitespaceTransport(_ScriptedTransport):
    def __init__(
        self,
        initial: str,
        tail: str = "\n",
        responses: dict[str, str | tuple[str, ...]] | None = None,
    ) -> None:
        super().__init__(initial, responses or {})
        self.tail = tail
        self.tail_read = False

    def pending_data(self) -> bool:
        return bool(self._queue) or not self.tail_read

    def read_chunk(self, timeout: float) -> str:
        if self._queue:
            return super().read_chunk(timeout)
        if not self.tail_read:
            self.tail_read = True
            return self.tail
        return ""


def test_prompt_trailing_whitespace_is_drained_before_next_query() -> None:
    transport = _PromptTrailingWhitespaceTransport(
        "R1#\n",
        tail="\n",
        responses={"show version": "show version\nCisco IOS\nR1#\n"},
    )
    session = ConsoleSession(transport, lease_manager=ConsoleLeaseManager(), timeout=1.0)
    session.open(None)
    result = session.query_result(ConsoleQuery.VERSION)
    session.close()
    assert result.status.value == "ok"
    assert result.command_sent is True
    assert result.sent_bytes == len("show version\r")


def test_prompt_trailing_non_whitespace_fails_closed() -> None:
    transport = _PromptTrailingWhitespaceTransport("R1>\n", tail="X")
    session = ConsoleSession(transport, lease_manager=ConsoleLeaseManager(), timeout=1.0)
    with pytest.raises(SessionError):
        session.open(None)
    assert session.state is SessionState.FAILED


def test_partial_response_bytes_counted_without_final_prompt() -> None:
    chunk = "show version\npartial output without prompt"
    transport = _ScriptedTransport(
        "R1>\n",
        {"show version": chunk},
    )
    session = ConsoleSession(
        transport,
        lease_manager=ConsoleLeaseManager(),
        timeout=0.2,
        startup_quiet_seconds=0.05,
    )
    session.open(None)
    try:
        with pytest.raises(SessionError):
            session.query_result(ConsoleQuery.VERSION)
        failed = session.last_results[-1]
        assert failed.command_sent is True
        assert failed.sent_bytes == len("show version\r")
        assert failed.response_bytes == len(chunk)
        assert failed.output_bytes == 0
        assert failed.failure_stage == "read"
    finally:
        session.close()


def test_startup_readiness_requires_explicit_single_wake() -> None:
    transport = _ScriptedTransport(
        "lab-c1000 con0 is now available\r\n"
        "Press RETURN to get started.\r\n",
        {"": "lab-c1000>\r\n"},
    )
    session = ConsoleSession(
        transport, lease_manager=ConsoleLeaseManager(), timeout=1.0,
    )
    session.open(None, allow_silent=True)
    try:
        assert session.state is SessionState.AWAITING_RETURN
        assert session.startup_readiness_seen is True
        assert transport.writes == []
        # Single operator-controlled wake is exercised end-to-end in
        # test_startup_readiness_to_c1000_queries_complete.
    finally:
        session.close()


def test_existing_exec_prompt_does_not_send_extra_cr() -> None:
    transport = _ScriptedTransport("R1#\r\n", {})
    session = ConsoleSession(
        transport, lease_manager=ConsoleLeaseManager(), timeout=1.0,
    )
    session.open(None)
    try:
        assert session.state is SessionState.PRIVILEGED_EXEC
        assert session.startup_readiness_seen is False
        assert transport.writes == []
    finally:
        session.close()


def test_ordinary_banner_is_not_startup_readiness() -> None:
    transport = _ScriptedTransport("Cisco IOS Software\r\n", {})
    session = ConsoleSession(
        transport,
        lease_manager=ConsoleLeaseManager(),
        timeout=0.2,
        startup_quiet_seconds=0.05,
    )
    with pytest.raises(SessionError):
        session.open(None, allow_silent=True)
    assert session.state is SessionState.FAILED
    assert transport.writes == []


def test_startup_readiness_with_existing_prompt_fails_closed() -> None:
    transport = _ScriptedTransport(
        "Press RETURN to get started.\r\nR1#\r\n",
        {},
    )
    session = ConsoleSession(
        transport, lease_manager=ConsoleLeaseManager(), timeout=1.0,
    )
    with pytest.raises((AmbiguousConsoleOutput, UnsafeConsoleState)):
        session.open(None, allow_silent=True)
    assert session.state is SessionState.FAILED
    assert transport.writes == []


def test_delayed_startup_whitespace_is_confirmed_after_quiet_window() -> None:
    transport = _ScriptedTransport(
        [
            "lab-c1000 con0 is now available\r\n"
            "Press RETURN to get started.",
            "\r\n",
        ],
        {"": "lab-c1000>\r\n"},
    )
    session = ConsoleSession(
        transport,
        lease_manager=ConsoleLeaseManager(),
        timeout=1.0,
        startup_quiet_seconds=0.05,
    )
    session.open(None, allow_silent=True)
    try:
        assert session.state is SessionState.AWAITING_RETURN
        assert transport.writes == []
        assert transport._queue == []
    finally:
        session.close()


def test_unknown_suffix_after_startup_candidate_fails_closed() -> None:
    transport = _ScriptedTransport(
        [
            "Press RETURN to get started.\r\n",
            "banner\r\n",
        ],
        {},
    )
    session = ConsoleSession(
        transport,
        lease_manager=ConsoleLeaseManager(),
        timeout=1.0,
        startup_quiet_seconds=0.05,
    )
    with pytest.raises((AmbiguousConsoleOutput, UnsafeConsoleState)):
        session.open(None, allow_silent=True)
    assert session.state is SessionState.FAILED
    assert transport.writes == []


class _SimulatorLabGate:
    authorization = object()

    def authorize_open(self, transport: object) -> None:
        _ = transport

    def authorize_query(self, query: object) -> None:
        _ = query

    def authorize_send(
        self,
        operation: object,
        text: str,
        query: object = None,
    ) -> None:
        _ = (operation, text, query)

    def check_active(self) -> None:
        return None

    def remaining_seconds(self) -> float:
        return 60.0


def test_unknown_data_before_wake_cr_fails_closed() -> None:
    transport = _ScriptedTransport(
        "Press RETURN to get started.\r\n",
        {},
    )
    session = ConsoleSession(
        transport,
        lease_manager=ConsoleLeaseManager(),
        lab_gate=_SimulatorLabGate(),
        timeout=1.0,
        startup_quiet_seconds=0.05,
    )
    session.open(None, allow_silent=True)
    try:
        assert session.state is SessionState.AWAITING_RETURN
        transport._queue.append("banner\r\n")
        with pytest.raises((AmbiguousConsoleOutput, UnsafeConsoleState)):
            session.wake_once()
        assert transport.writes == []
        assert cast(SessionState, session.state) is SessionState.FAILED
        with pytest.raises(SessionStateError):
            session.wake_once()
        with pytest.raises(SessionStateError):
            session.finish_attach(None, timeout=0.5)
        assert transport.writes == []
    finally:
        session.close()


def test_prompt_before_startup_readiness_fails_closed() -> None:
    transport = _ScriptedTransport(
        "R1#\r\nPress RETURN to get started.\r\n",
        {},
    )
    session = ConsoleSession(
        transport, lease_manager=ConsoleLeaseManager(), timeout=1.0,
    )
    with pytest.raises((AmbiguousConsoleOutput, UnsafeConsoleState)):
        session.open(None, allow_silent=True)
    assert session.state is SessionState.FAILED
    assert transport.writes == []


@pytest.mark.parametrize(
    "prefix",
    [
        "R1(config)#\r\n",
        "rommon 1 >\r\n",
        "switch: \r\n",
        "Username: \r\n",
    ],
)
def test_unsafe_prefix_before_startup_readiness_fails_closed(prefix: str) -> None:
    transport = _ScriptedTransport(
        prefix + "Press RETURN to get started.\r\n",
        {},
    )
    session = ConsoleSession(
        transport, lease_manager=ConsoleLeaseManager(), timeout=1.0,
    )
    with pytest.raises((AmbiguousConsoleOutput, UnsafeConsoleState)):
        session.open(None, allow_silent=True)
    assert session.state is SessionState.FAILED
    assert transport.writes == []


def test_startup_readiness_text_in_query_output_fails_closed() -> None:
    transport = _ScriptedTransport(
        "R1#\r\n",
        {
            "show version": (
                "Press RETURN to get started.\r\nR1#\r\n",
            ),
        },
    )
    session = ConsoleSession(
        transport, lease_manager=ConsoleLeaseManager(), timeout=1.0,
    )
    session.open(None)
    try:
        with pytest.raises(SessionError):
            session.query_result(ConsoleQuery.VERSION)
        assert session.state is SessionState.FAILED
    finally:
        session.close()


def test_transport_read_failure_retains_lease_when_close_fails() -> None:
    manager = ConsoleLeaseManager()
    session = ConsoleSession(
        _ReadAndCloseFailure("R1>\n", {}),
        lease_manager=manager,
        startup_quiet_seconds=0.05,
    )
    session.open(None)
    with pytest.raises(SessionCleanupError):
        session.query(ConsoleQuery.VERSION)
    assert session.state is SessionState.FAILED
    assert manager.active_owner("sim:scripted") is not None


def test_transport_write_failure_closes_and_releases_lease() -> None:
    manager = ConsoleLeaseManager()
    session = ConsoleSession(_WriteFailure("R1>\n", {}), lease_manager=manager)
    session.open(None)
    with pytest.raises(SessionError) as error:
        session.query(ConsoleQuery.VERSION)
    assert "safe-write-failure" not in str(error.value)
    assert manager.active_owner("sim:scripted") is None


def test_error_detection_precedes_credential_redaction() -> None:
    transport = _ScriptedTransport(
        "R1>\n",
        {"show version": "show version\n% Invalid input detected at '^' marker.\nR1>\n"},
    )
    session = ConsoleSession(
        transport,
        lease_manager=ConsoleLeaseManager(),
        timeout=1.0,
    )
    session.open(ConsoleCredentials("console", "input", None))
    try:
        with pytest.raises(DeviceCommandError):
            session.query(ConsoleQuery.VERSION)
    finally:
        session.close()


def test_query_output_redacts_exact_credential_values() -> None:
    transport = _ScriptedTransport(
        "R1>\n",
        {"show version": "show version\nsynthetic-password\nR1>\n"},
    )
    session = ConsoleSession(
        transport, lease_manager=ConsoleLeaseManager(), timeout=1.0,
    )
    session.open(ConsoleCredentials("console", "synthetic-password", None))
    try:
        output = session.query(ConsoleQuery.VERSION)
    finally:
        session.close()
    assert "synthetic-password" not in output
    assert "[REDACTED]" in output


def test_explicit_credentials_reject_control_chars() -> None:
    transport = _ScriptedTransport("R1>\n", {})
    session = ConsoleSession(
        transport, lease_manager=ConsoleLeaseManager(), timeout=1.0,
    )
    with pytest.raises(SessionError):
        session.open(ConsoleCredentials("user\r", "pass", None))
    assert session.state is SessionState.DISCONNECTED


def test_enable_accepts_enable_password_prompt_and_respects_empty_explicit_password() -> None:
    transport = _ScriptedTransport(
        "R1>\n",
        {
            "enable": "enable\nEnable Password: ",
            "en-secret": "en-secret\nR1#\n",
        },
    )
    session = ConsoleSession(
        transport, lease_manager=ConsoleLeaseManager(), timeout=1.0,
    )
    session.open(ConsoleCredentials("u", "p", "en-secret"))
    try:
        assert session.state is SessionState.PRIVILEGED_EXEC
    finally:
        session.close()

    from event_switch_manager.console.parser import AuthPromptKind

    calls: list[AuthPromptKind] = []

    def _provider(kind: AuthPromptKind) -> str:
        calls.append(kind)
        return "fallback"

    empty_transport = _ScriptedTransport(
        "R1>\n",
        {"enable": "enable\nEnable Password: "},
    )
    empty_session = ConsoleSession(
        empty_transport,
        lease_manager=ConsoleLeaseManager(),
        credential_provider=_provider,
        timeout=1.0,
    )
    with pytest.raises(SessionError):
        empty_session.open(ConsoleCredentials("u", "p", ""))
    assert calls == []


def test_complete_attach_stops_before_third_username_send() -> None:
    class _RetryAuthTransport(_ScriptedTransport):
        def write(self, text: str) -> None:
            self.writes.append(text)
            if self.writes.count("admin\r") >= 1 and len(self.writes) % 2 == 1:
                self._queue.append("Password: ")
            else:
                self._queue.append("Username: ")

    transport = _RetryAuthTransport("Username: ", {})
    session = ConsoleSession(
        transport,
        lease_manager=ConsoleLeaseManager(),
        timeout=1.0,
        auth_timeout=2.0,
    )
    with pytest.raises(AuthenticationError):
        session.open(ConsoleCredentials("admin", "wrong", None))
    assert transport.writes.count("admin\r") == 2


def test_query_clears_prior_command_error_and_maps_disconnected() -> None:
    from event_switch_manager.console.models import QueryStatus
    from event_switch_manager.console.transport import TransportDisconnected

    transport = _ScriptedTransport(
        "R1#\n",
        {
            "show version": "show version\n% Invalid input detected\nR1#\n",
            "show inventory": 'show inventory\nNAME: "1"\nR1#\n',
        },
    )
    session = ConsoleSession(
        transport, lease_manager=ConsoleLeaseManager(), timeout=1.0,
    )
    session.open(None)
    try:
        with pytest.raises(DeviceCommandError):
            session.query_result(ConsoleQuery.VERSION)
        assert session.last_failure is not None
        assert session.last_failure["code"] == "device-command-error"
        ok = session.query_result(ConsoleQuery.INVENTORY)
        assert ok.status is QueryStatus.OK
        assert session.last_failure is None
    finally:
        session.close()

    class _DisconnectTransport(_ScriptedTransport):
        def read_chunk(self, timeout: float) -> str:
            if "show version\r" in self.writes:
                raise TransportDisconnected("link lost")
            return super().read_chunk(timeout)

    disc = _DisconnectTransport("R1#\n", {})
    disc_session = ConsoleSession(disc, lease_manager=ConsoleLeaseManager(), timeout=1.0)
    disc_session.open(None)
    try:
        with pytest.raises(SessionError):
            disc_session.query_result(ConsoleQuery.VERSION)
        assert disc_session.last_results[-1].status is QueryStatus.DISCONNECTED
    finally:
        disc_session.close()


def test_send_invokes_lab_gate_authorize_send_without_write_authorized() -> None:
    class _TrackingGate(_SimulatorLabGate):
        def __init__(self) -> None:
            self.sent: list[tuple[object, str, object]] = []

        def authorize_send(
            self,
            operation: object,
            text: str,
            query: object = None,
        ) -> None:
            self.sent.append((operation, text, query))

    gate = _TrackingGate()
    transport = _ScriptedTransport(
        "R1#\n",
        {"show version": "show version\nCisco IOS\nR1#\n"},
    )
    session = ConsoleSession(
        transport,
        lease_manager=ConsoleLeaseManager(),
        lab_gate=gate,
        timeout=1.0,
    )
    session.open(None)
    try:
        session.query_result(ConsoleQuery.VERSION)
        assert any(text == "show version\r" for _, text, _ in gate.sent)
    finally:
        session.close()


def test_raw_byte_cap_aborts_ansi_padded_flood() -> None:
    class _FloodTransport(_ScriptedTransport):
        def read_chunk(self, timeout: float) -> str:
            if "show version\r" in self.writes:
                return "\x1b[31m" * 200
            return super().read_chunk(timeout)

    session = ConsoleSession(
        _FloodTransport("R1#\n", {}),
        lease_manager=ConsoleLeaseManager(),
        timeout=1.0,
        max_response_bytes=128,
        max_total_response_bytes=128,
    )
    session.open(None)
    try:
        with pytest.raises(ConsoleTimeout):
            session.query_result(ConsoleQuery.VERSION)
        assert session.last_failure is not None
        assert session.last_failure["code"] == "ConsoleOutputLimit"
    finally:
        session.close()
