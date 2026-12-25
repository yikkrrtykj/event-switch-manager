"""Initial terminal synchronization for console sessions.

This phase is deliberately separate from command-response completion.  Before
the application has sent any credential, query or wake byte it may observe
historical terminal output left by an earlier client.  The synchronizer only
classifies bounded, known structures; it never executes, replays or derives a
command from terminal text.

The result is data-only and contains no raw transcript.  A historical terminal
requires an operator-confirmed fresh boundary before the strict command parser
is allowed to establish a session.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from enum import StrEnum

from .parser import (
    _AUTH_PROMPT,
    _CONFIG_PROMPT,
    _INITIAL_DIALOG,
    _PROMPT,
    _ROMMON_PROMPT,
    _STARTUP_RETURN,
    _SWITCH_PROMPT,
    AuthPromptKind,
    PromptMode,
    _auth_kind,
    _startup_prefix,
    prompt_identity_token,
    sanitize_console_text,
)

MAX_INITIAL_SYNC_BYTES = 16 * 1024
MAX_INITIAL_SYNC_CHUNKS = 256
MAX_INITIAL_SYNC_PROMPTS = 8
MAX_INITIAL_SYNC_ERRORS = 8

_PROMPT_WITH_ECHO = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]{0,63})(?P<suffix>[>#])"
    r"(?P<echo>\s*\S.*)$",
)

_CISCO_ERRORS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"(?i)^%\s*Unknown command or computer name, or unable to find "
            r"computer address\.?\s*$",
        ),
        "cisco-unknown-command",
    ),
    (
        re.compile(r"(?i)^%\s*Incomplete command\.?\s*$"),
        "cisco-incomplete-command",
    ),
    (
        re.compile(r"(?i)^%\s*Invalid input detected at '\^' marker\.?\s*$"),
        "cisco-invalid-input",
    ),
    (
        re.compile(r"(?i)^%\s*Ambiguous command:.*$"),
        "cisco-ambiguous-command",
    ),
)


class SyncStatus(StrEnum):
    CLEAN_PROMPT = "CLEAN_PROMPT"
    HISTORICAL_CANDIDATE = "HISTORICAL_CANDIDATE"
    STARTUP_READY = "STARTUP_READY"
    AUTH_PROMPT = "AUTH_PROMPT"
    NO_DATA = "NO_DATA"
    FAILED = "FAILED"


class SyncError(RuntimeError):
    """Initial synchronization failed closed."""


class SyncLimitExceeded(SyncError):
    pass


@dataclass(frozen=True, slots=True)
class PromptObservation:
    prompt: str
    mode: PromptMode
    echo: bool


@dataclass(frozen=True, slots=True)
class _Meta:
    chunks: int
    bytes: int
    arrival_span_ms: float
    max_gap_ms: float


@dataclass(frozen=True, slots=True)
class InitialSyncResult:
    status: SyncStatus
    prompt: str | None = None
    mode: PromptMode | None = None
    auth_prompt: AuthPromptKind | None = None
    startup_host_token: str | None = None
    prompt_count: int = 0
    prompt_repeats: int = 0
    final_prompt_terminated: bool = False
    history_kinds: tuple[str, ...] = ()
    error_classes: tuple[str, ...] = ()
    command_echo_suspected: bool = False
    boundary_required: bool = False
    chunks: int = 0
    bytes: int = 0
    arrival_span_ms: float = 0.0
    max_gap_ms: float = 0.0
    reason: str | None = None

    @property
    def prompt_identity(self) -> str | None:
        if self.prompt is None or self.mode is None:
            return None
        return prompt_identity_token(self.prompt, self.mode)

    @property
    def safe_to_query(self) -> bool:
        return self.status is SyncStatus.CLEAN_PROMPT

    def diagnostics(self) -> dict[str, object]:
        """Redacted diagnostics; never includes hostname or terminal text."""
        return {
            "status": self.status.value,
            "prompt_mode": self.mode.value if self.mode is not None else None,
            "prompt_identity": self.prompt_identity,
            "prompt_count": self.prompt_count,
            "prompt_repeats": self.prompt_repeats,
            "final_prompt_terminated": self.final_prompt_terminated,
            "history_kinds": list(self.history_kinds),
            "error_classes": list(self.error_classes),
            "command_echo_suspected": self.command_echo_suspected,
            "boundary_required": self.boundary_required,
            "chunks": self.chunks,
            "bytes": self.bytes,
            "arrival_span_ms": round(self.arrival_span_ms, 3),
            "max_gap_ms": round(self.max_gap_ms, 3),
            "reason": self.reason,
        }


@dataclass(slots=True)
class _Chunk:
    text: str
    at: float
    length: int


@dataclass(slots=True)
class InitialTerminalSynchronizer:
    """Accumulate bounded initial receive data and classify it.

    The caller must stop feeding data at the first operator decision point.
    This class does not send bytes and does not invoke the command parser.
    """

    _chunks: list[_Chunk] = field(default_factory=list)
    _total_bytes: int = 0
    _started_at: float | None = None

    @property
    def chunks(self) -> int:
        return len(self._chunks)

    @property
    def bytes(self) -> int:
        return self._total_bytes

    def feed(self, chunk: str, *, at: float | None = None) -> None:
        if not isinstance(chunk, str):
            raise TypeError("terminal synchronization input must be text")
        if not chunk:
            return
        size = len(chunk.encode("utf-8"))
        self._total_bytes += size
        if self._total_bytes > MAX_INITIAL_SYNC_BYTES:
            raise SyncLimitExceeded("initial terminal synchronization byte limit")
        if len(self._chunks) >= MAX_INITIAL_SYNC_CHUNKS:
            raise SyncLimitExceeded("initial terminal synchronization chunk limit")
        timestamp = time.monotonic() if at is None else at
        if self._started_at is None:
            self._started_at = timestamp
        self._chunks.append(_Chunk(chunk, timestamp, size))

    def finalize(self) -> InitialSyncResult:
        text = sanitize_console_text("".join(chunk.text for chunk in self._chunks))
        timings = [chunk.at for chunk in self._chunks]
        span = (timings[-1] - timings[0]) * 1000.0 if len(timings) > 1 else 0.0
        gaps = [
            (right - left) * 1000.0
            for left, right in zip(timings, timings[1:], strict=False)
        ]
        metadata = _Meta(
            chunks=len(self._chunks),
            bytes=self._total_bytes,
            arrival_span_ms=span,
            max_gap_ms=max(gaps, default=0.0),
        )
        if not text.strip():
            return _empty(SyncStatus.NO_DATA, metadata)
        return _analyze(text, metadata)


def _empty(status: SyncStatus, metadata: _Meta) -> InitialSyncResult:
    return InitialSyncResult(
        status,
        chunks=metadata.chunks,
        bytes=metadata.bytes,
        arrival_span_ms=metadata.arrival_span_ms,
        max_gap_ms=metadata.max_gap_ms,
    )


def _analyze(text: str, metadata: _Meta) -> InitialSyncResult:
    startup_match = _STARTUP_RETURN.search(text)
    if startup_match is not None:
        line_start = text.rfind("\n", 0, startup_match.start()) + 1
        prefix = text[:line_start]
        remainder = text[startup_match.end():]
        prefix_ok, host_token = _startup_prefix(prefix)
        if not prefix_ok or remainder.strip():
            return _failed("startup-context-unrecognized", metadata)
        return _result(
            SyncStatus.STARTUP_READY,
            metadata,
            startup_host_token=host_token,
        )

    if _INITIAL_DIALOG.search(text):
        return _failed("initial-configuration-dialog", metadata)

    nonempty = [(index, line.strip()) for index, line in enumerate(
        text.splitlines(),
    ) if line.strip()]
    if not nonempty:
        return _empty(SyncStatus.NO_DATA, metadata)

    prompts: list[PromptObservation] = []
    errors: list[str] = []
    history: list[str] = []
    saw_echo = False
    auth_prompts: list[AuthPromptKind] = []
    banner_lines = 0
    for _, line in nonempty:
        if _CONFIG_PROMPT.fullmatch(line):
            return _failed("configuration-mode", metadata)
        if _ROMMON_PROMPT.fullmatch(line):
            return _failed("bootloader-rommon", metadata)
        if _SWITCH_PROMPT.fullmatch(line):
            return _failed("switch-boot-prompt", metadata)
        if line.casefold() == "user access verification":
            banner_lines += 1
            if banner_lines > 1:
                return _failed("unknown-initial-output", metadata)
            continue
        auth = _AUTH_PROMPT.fullmatch(line)
        if auth is not None:
            auth_prompts.append(_auth_kind(auth.group("label")))
            continue
        standalone = _PROMPT.fullmatch(line)
        if standalone is not None:
            suffix = standalone.group("suffix")
            prompts.append(PromptObservation(
                prompt=line,
                mode=(
                    PromptMode.PRIVILEGED_EXEC
                    if suffix == "#" else PromptMode.USER_EXEC
                ),
                echo=False,
            ))
            continue
        echo = _PROMPT_WITH_ECHO.fullmatch(line)
        if echo is not None:
            suffix = echo.group("suffix")
            prompts.append(PromptObservation(
                prompt=echo.group("name") + suffix,
                mode=(
                    PromptMode.PRIVILEGED_EXEC
                    if suffix == "#" else PromptMode.USER_EXEC
                ),
                echo=True,
            ))
            saw_echo = True
            history.append("command-echo")
            continue
        error_class = _classify_error(line)
        if error_class is not None:
            if len(errors) >= MAX_INITIAL_SYNC_ERRORS:
                return _failed("excessive-known-errors", metadata)
            errors.append(error_class)
            history.append(error_class)
            continue
        # Any other non-empty line is unknown historical output.
        return _failed("unknown-initial-output", metadata)

    if auth_prompts:
        if prompts or errors or saw_echo or len(auth_prompts) != 1:
            return _failed("authentication-conflict", metadata)
        if banner_lines and nonempty[0][1].casefold() != "user access verification":
            return _failed("unknown-initial-output", metadata)
        return _result(
            SyncStatus.AUTH_PROMPT,
            metadata,
            auth_prompt=auth_prompts[0],
        )
    if banner_lines:
        return _failed("unknown-initial-output", metadata)
    if not prompts:
        return _failed("no-safe-prompt", metadata)
    if len(prompts) > MAX_INITIAL_SYNC_PROMPTS:
        return _failed("excessive-prompt-candidates", metadata)

    identities = {(item.prompt, item.mode) for item in prompts}
    modes = {item.mode for item in prompts}
    if len(identities) != 1 or len(modes) != 1:
        return _failed("prompt-identity-or-mode-changed", metadata)
    final = prompts[-1]
    if final.echo:
        return _failed("incomplete-command-or-nonprompt-tail", metadata)
    if nonempty[-1][1] != final.prompt:
        return _failed("nonprompt-after-final-prompt", metadata)

    prompt_repeats = 0
    last = None
    for item in prompts:
        if last is not None and item.prompt == last:
            prompt_repeats += 1
        last = item.prompt
    historical = bool(errors or saw_echo or len(prompts) > 1)
    history_kinds = tuple(dict.fromkeys(history))
    if historical:
        status = SyncStatus.HISTORICAL_CANDIDATE
    else:
        status = SyncStatus.CLEAN_PROMPT
    return _result(
        status,
        metadata,
        prompt=final.prompt,
        mode=final.mode,
        prompt_count=len(prompts),
        prompt_repeats=prompt_repeats,
        final_prompt_terminated=text.endswith("\n"),
        history_kinds=history_kinds,
        error_classes=tuple(errors),
        command_echo_suspected=saw_echo,
        boundary_required=historical,
    )


def _result(
    status: SyncStatus,
    metadata: _Meta,
    **kwargs: object,
) -> InitialSyncResult:
    return InitialSyncResult(
        status,
        chunks=metadata.chunks,
        bytes=metadata.bytes,
        arrival_span_ms=metadata.arrival_span_ms,
        max_gap_ms=metadata.max_gap_ms,
        **kwargs,  # type: ignore[arg-type]
    )


def _classify_error(line: str) -> str | None:
    for pattern, name in _CISCO_ERRORS:
        if pattern.fullmatch(line):
            return name
    return None


def _failed(reason: str, metadata: _Meta) -> InitialSyncResult:
    return _result(SyncStatus.FAILED, metadata, reason=reason)


__all__ = [
    "InitialSyncResult",
    "InitialTerminalSynchronizer",
    "MAX_INITIAL_SYNC_BYTES",
    "MAX_INITIAL_SYNC_CHUNKS",
    "MAX_INITIAL_SYNC_ERRORS",
    "MAX_INITIAL_SYNC_PROMPTS",
    "PromptObservation",
    "SyncError",
    "SyncLimitExceeded",
    "SyncStatus",
]
