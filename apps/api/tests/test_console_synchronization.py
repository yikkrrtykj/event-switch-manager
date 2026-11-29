from __future__ import annotations

import json
import random
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

import pytest

from event_switch_manager.console.lease import ConsoleLeaseManager
from event_switch_manager.console.models import ConsoleSource
from event_switch_manager.console.session import (
    ConsoleSession,
    SessionError,
    SessionState,
    SessionStateError,
)
from event_switch_manager.console.synchronization import (
    MAX_INITIAL_SYNC_BYTES,
    InitialSyncResult,
    InitialTerminalSynchronizer,
    SyncLimitExceeded,
    SyncStatus,
)
from event_switch_manager.integrations import ConsoleQuery

FIXTURES = Path(__file__).parent / "fixtures" / "console"
UNKNOWN = (
    "% Unknown command or computer name, or unable to find computer address"
)


def _load(name: str) -> dict[str, Any]:
    return cast(
        dict[str, Any],
        json.loads((FIXTURES / name).read_text(encoding="utf-8")),
    )


def _fixture(name: str) -> tuple[dict[str, Any], list[str]]:
    data = _load(name)
    return data, [item["text"] for item in data["chunks"]]


def _sync(
    chunks: list[str],
    *,
    at: list[float] | None = None,
) -> InitialSyncResult:
    synchronizer = InitialTerminalSynchronizer()
    for index, chunk in enumerate(chunks):
        synchronizer.feed(chunk, at=(at[index] if at is not None else None))
    return synchronizer.finalize()


def _raw_fixture() -> dict[str, Any]:
    return _load("r93_c1000_historical_189b.json")


def _assumption_fixture() -> dict[str, Any]:
    return _load("r93_c1000_unknown_command_assumption_189b.json")


def test_raw_masked_structure_is_not_accepted_as_evidence() -> None:
    data, chunks = _fixture("r93_c1000_historical_189b.json")
    result = _sync(chunks, at=[index * 0.02 for index in range(len(chunks))])
    assert result.status is SyncStatus.FAILED
    assert result.reason == "unknown-initial-output"
    assert result.bytes == 189
    assert result.chunks == 59
    assert result.arrival_span_ms == pytest.approx(1160.0)
    assert result.max_gap_ms == pytest.approx(20.0)
    assert data["aggregate"]["chunks"] == 59
    assert data["aggregate"]["bytes"] == 189
    assert data["masked_error_line"].startswith("%")
    assert len(data["masked_error_line"]) == 70


def test_unknown_command_assumption_fixture_is_not_raw_transcript() -> None:
    data, chunks = _fixture(
        "r93_c1000_unknown_command_assumption_189b.json",
    )
    result = _sync(chunks)
    assert data["provenance"] == "SYNTHETIC_HYPOTHESIS"
    assert data["not_real_transcript"] is True
    assert result.status is SyncStatus.HISTORICAL_CANDIDATE
    assert result.error_classes == (
        "cisco-unknown-command",
        "cisco-unknown-command",
    )
    assert result.bytes == 189
    assert result.chunks == 59


@pytest.mark.parametrize(
    "make_chunks",
    [
        lambda chunks: ["".join(chunks)],
        lambda chunks: list("".join(chunks)),
        lambda chunks: _random_chunks("".join(chunks)),
    ],
)
def test_historical_fixture_chunking_invariance(
    make_chunks: Callable[[list[str]], list[str]],
) -> None:
    _, chunks = _fixture("r93_c1000_unknown_command_assumption_189b.json")
    variants = make_chunks(chunks)
    result = _sync(variants)
    assert result.status is SyncStatus.HISTORICAL_CANDIDATE
    assert result.bytes == 189
    assert result.prompt_count == 3


def _random_chunks(text: str) -> list[str]:
    rng = random.Random(9300)
    chunks: list[str] = []
    index = 0
    while index < len(text):
        width = rng.randint(1, 9)
        chunks.append(text[index:index + width])
        index += width
    return chunks


def test_clean_prompt_has_no_history() -> None:
    result = _sync(["R1#\r\n"])
    assert result.status is SyncStatus.CLEAN_PROMPT
    assert result.prompt_count == 1
    assert result.safe_to_query is True
    assert result.boundary_required is False


def test_same_identity_repeated_prompts_need_confirmation() -> None:
    result = _sync(["R1#\r\n", "\r\n", "R1#\r\n"])
    assert result.status is SyncStatus.HISTORICAL_CANDIDATE
    assert result.prompt_count == 2
    assert result.prompt_repeats == 1
    assert result.boundary_required is True


def test_prompt_with_command_echo_is_history() -> None:
    result = _sync(["R1#show version\r\nR1#\r\n"])
    # A line that starts with a prompt and carries a command is a historical
    # echo, not an idle prompt.
    assert result.status is SyncStatus.HISTORICAL_CANDIDATE
    assert result.command_echo_suspected is True


def test_known_cisco_error_is_classified() -> None:
    result = _sync([f"{UNKNOWN}\r\nR1>\r\n"])
    assert result.status is SyncStatus.HISTORICAL_CANDIDATE
    assert result.error_classes == ("cisco-unknown-command",)


@pytest.mark.parametrize(
    "chunks",
    [
        ["R1#\r\nunknown output\r\nR1#\r\n"],
        ["% SYS-5-CONFIG_I: asynchronous event\r\nR1#\r\n"],
        ["% Something unexpected happened\r\nR1#\r\n"],
        ["R1#\r\ncopy running-config startup-config\r\nR1#\r\n"],
    ],
)
def test_unknown_initial_output_fails_closed(chunks: list[str]) -> None:
    result = _sync(chunks)
    assert result.status is SyncStatus.FAILED
    assert result.reason == "unknown-initial-output"


def test_incomplete_command_tail_fails_closed() -> None:
    result = _sync(["R1#\r\nshow version"])
    assert result.status is SyncStatus.FAILED
    assert result.reason in {
        "unknown-initial-output",
        "incomplete-command-or-nonprompt-tail",
    }


@pytest.mark.parametrize(
    "chunks",
    [
        ["R1#\r\nR2#\r\n"],
        ["R1>\r\nR1#\r\n"],
        ["R1#\r\nR1(config)#\r\n"],
        ["R1#\r\nrommon 1 >\r\n"],
        ["R1#\r\nswitch: \r\n"],
        ["R1#\r\ninitial configuration dialog? [yes/no]:\r\n"],
        ["Username: \r\nR1#\r\n"],
    ],
)
def test_identity_mode_and_unsafe_initial_states_fail_closed(
    chunks: list[str],
) -> None:
    result = _sync(chunks)
    assert result.status is SyncStatus.FAILED


def test_authentication_prompt_alone_is_preserved() -> None:
    result = _sync(["Username: "])
    assert result.status is SyncStatus.AUTH_PROMPT
    assert result.auth_prompt is not None
    assert result.prompt is None
    assert result.safe_to_query is False


def test_startup_readiness_regression() -> None:
    result = _sync(
        ["lab-c1000 con0 is now available\r\nPress RETURN to get started.\r\n"],
    )
    assert result.status is SyncStatus.STARTUP_READY
    assert result.startup_host_token is not None
    assert "lab-c1000" not in json.dumps(result.diagnostics())


@pytest.mark.parametrize(
    "chunks",
    [
        ["banner\r\nPress RETURN to get started.\r\n"],
        ["Press RETURN to get started.\r\nR1#\r\n"],
        ["Press RETURN to get started.\r\nbanner\r\n"],
    ],
)
def test_startup_readiness_strict_context_fails_closed(chunks: list[str]) -> None:
    result = _sync(chunks)
    assert result.status is SyncStatus.FAILED


def test_sync_limits_are_bounded() -> None:
    synchronizer = InitialTerminalSynchronizer()
    with pytest.raises(SyncLimitExceeded):
        synchronizer.feed("x" * (MAX_INITIAL_SYNC_BYTES + 1))


def test_sync_diagnostics_have_no_raw_terminal_content() -> None:
    _, chunks = _fixture("r93_c1000_unknown_command_assumption_189b.json")
    result = _sync(chunks)
    dumped = json.dumps(result.diagnostics())
    assert "xx-xxxxx-xx" not in dumped
    assert "Unknown command" not in dumped
    assert "show" not in dumped
    assert result.prompt_identity is not None


class _SyncTransport:
    source = ConsoleSource.SIMULATOR
    port_identity = "sim:r93-sync"
    lease_endpoint = "sim:r93-sync"
    identity_quality = "stable"

    def __init__(
        self,
        chunks: list[str],
        response: str,
        query_response: str = "",
    ) -> None:
        self._queue = list(chunks)
        self._response = response
        self.query_response = query_response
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
        if text == "\r":
            self._queue.append(self._response)
        elif text:
            self._queue.append(self.query_response)

    def read_chunk(self, timeout: float) -> str:
        _ = timeout
        if not self._open:
            raise RuntimeError("closed")
        return self._queue.pop(0) if self._queue else ""


class _Gate:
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


def test_session_historical_fixture_requires_boundary_and_new_prompt() -> None:
    _, chunks = _fixture("r93_c1000_unknown_command_assumption_189b.json")
    transport = _SyncTransport(chunks, "xx-xxxxx-xx>\r\n")
    session = ConsoleSession(
        transport,
        lease_manager=ConsoleLeaseManager(),
        lab_gate=_Gate(),
        timeout=1.0,
        startup_quiet_seconds=0.05,
    )
    session.open(None, allow_silent=True)
    try:
        assert session.state is SessionState.AWAITING_SYNC_CONFIRMATION
        assert session.is_attached is False
        assert transport.writes == []
        assert session.initial_sync is not None
        assert session.initial_sync.status is SyncStatus.HISTORICAL_CANDIDATE
        session.begin_fresh_boundary()
        session.wake_once()
        assert transport.writes == ["\r"]
        session.finish_attach(None, timeout=1.0)
        assert session.is_attached is True
        assert session.terminal_diagnostics["sync_boundary_confirmed"] is True
    finally:
        session.close()


def test_fresh_boundary_rejects_unconfirmed_or_late_data() -> None:
    _, chunks = _fixture("r93_c1000_unknown_command_assumption_189b.json")
    transport = _SyncTransport(chunks, "xx-xxxxx-xx>\r\n")
    session = ConsoleSession(
        transport,
        lease_manager=ConsoleLeaseManager(),
        lab_gate=_Gate(),
        timeout=1.0,
        startup_quiet_seconds=0.05,
    )
    session.open(None, allow_silent=True)
    try:
        with pytest.raises(SessionStateError):
            session.finish_attach(None, timeout=1.0)
        session.begin_fresh_boundary()
        transport._queue.append("banner\r\n")
        with pytest.raises(SessionError):
            session.wake_once()
        assert transport.writes == []
    finally:
        session.close()


def test_session_boundary_prompt_identity_change_fails_closed() -> None:
    _, chunks = _fixture("r93_c1000_unknown_command_assumption_189b.json")
    transport = _SyncTransport(chunks, "other-host>\r\n")
    session = ConsoleSession(
        transport,
        lease_manager=ConsoleLeaseManager(),
        lab_gate=_Gate(),
        timeout=1.0,
        startup_quiet_seconds=0.05,
    )
    session.open(None, allow_silent=True)
    try:
        session.begin_fresh_boundary()
        session.wake_once()
        with pytest.raises(SessionError):
            session.finish_attach(None, timeout=1.0)
        assert session.state is SessionState.FAILED
    finally:
        session.close()


def test_historical_sync_rules_do_not_apply_to_queries() -> None:
    _, chunks = _fixture("r93_c1000_unknown_command_assumption_189b.json")
    transport = _SyncTransport(
        chunks,
        "xx-xxxxx-xx>\r\n",
        query_response=(
            "xx-xxxxx-xx>\r\n"
            "xx-xxxxx-xx>show\r\n"
            "xx-xxxxx-xx>\r\n"
        ),
    )
    session = ConsoleSession(
        transport,
        lease_manager=ConsoleLeaseManager(),
        lab_gate=_Gate(),
        timeout=1.0,
        startup_quiet_seconds=0.05,
    )
    session.open(None, allow_silent=True)
    try:
        session.begin_fresh_boundary()
        session.wake_once()
        session.finish_attach(None, timeout=1.0)
        with pytest.raises(SessionError):
            session.query_result(ConsoleQuery.VERSION)
        assert session.state is SessionState.FAILED
    finally:
        session.close()
