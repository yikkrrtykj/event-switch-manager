"""R91 receive-only passive terminal diagnostics tests; no real COM."""

from __future__ import annotations

import argparse
import json
import zipfile
from pathlib import Path

import pytest

from event_switch_manager.console.discovery import (
    IdentityQuality,
    SerialDiscovery,
    SerialPlatformStatus,
    SerialPortInfo,
)
from event_switch_manager.lab_runner.passive import run_passive_diagnostics
from event_switch_manager.lab_runner.reporting import LabBuildMetadata


class PassiveSerial:
    def __init__(self, chunks: list[str], *, close_failures: int = 0) -> None:
        self.chunks = list(chunks)
        self.writes: list[bytes] = []
        self.closed = False
        self.close_failures = close_failures
        self.timeout = 1.0

    @property
    def in_waiting(self) -> int:
        return len(self.chunks[0].encode()) if self.chunks else 0

    def write(self, data: bytes) -> int:
        self.writes.append(data)
        return len(data)

    def read(self, count: int) -> bytes:
        _ = count
        if not self.chunks:
            return b""
        return self.chunks.pop(0).encode("ascii")

    def close(self) -> None:
        if self.close_failures:
            self.close_failures -= 1
            raise OSError("synthetic passive close failure")
        self.closed = True


def _port(*, serial_number: str | None = None) -> SerialPortInfo:
    return SerialPortInfo(
        port="COM3",
        description="USB Serial",
        adapter_identity="usb:0403:6001:TEST",
        identity_quality=IdentityQuality.STABLE,
        serial_number=serial_number,
    )


def _discovery(port: SerialPortInfo | None = None) -> SerialDiscovery:
    return SerialDiscovery(
        platform="win32",
        status=SerialPlatformStatus.SUPPORTED,
        supported=True,
        ports=(port or _port(),),
    )


def _args(tmp_path: Path, duration: float = 0.4) -> argparse.Namespace:
    return argparse.Namespace(
        target="2960x",
        com="COM3",
        manual_bluetooth_binding=False,
        bluetooth_direction="unknown",
        output_dir=str(tmp_path),
        duration_seconds=duration,
        ttl_minutes=5.0,
        operator_confirmed=True,
    )


def _metadata() -> LabBuildMetadata:
    return LabBuildMetadata("a" * 40, "b" * 64, "test", True, True)


def test_passive_mode_receives_and_never_writes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    serial = PassiveSerial([
        "banner Password: <secret> IP 10.1.2.3 MAC 00:11:22:33:44:55\r\n",
        "\x1b[2Jterminal\x08 R1#\r\n",
    ])
    monkeypatch.setattr(
        LabBuildMetadata, "load", classmethod(lambda _cls: _metadata()),
    )
    result = run_passive_diagnostics(
        _args(tmp_path),
        discovery_factory=_discovery,
        serial_factory=lambda _port, _params: serial,
    )
    assert result.transport_opened is True
    assert result.bytes_written == 0
    assert serial.writes == []
    assert result.status == "COMPLETED", (result.error, result.primary_failure)
    assert result.cleanup_status == "RELEASED"
    payload = json.loads(result.report_path.read_text(encoding="utf-8"))
    assert payload["mode"] == "receive-only"
    assert payload["transport"]["bytes_written"] == 0
    assert payload["privacy"]["raw_transcript_saved"] is False
    assert payload["privacy"]["credentials_saved"] is False
    combined = (
        result.report_path.read_text(encoding="utf-8")
        + result.events_path.read_text(encoding="utf-8")
        + result.summary_path.read_text(encoding="utf-8")
    )
    for forbidden in ("<secret>", "10.1.2.3", "00:11:22:33:44:55"):
        assert forbidden not in combined
    assert "<CR>" in combined or "<LF>" in combined
    assert result.zip_path is not None and result.zip_path.exists()
    zip_path = result.zip_path
    with zipfile.ZipFile(zip_path) as archive:
        names = set(archive.namelist())
        assert names == {
            "passive-report.json",
            "passive-events.jsonl",
            "passive-summary.txt",
            "SHA256SUMS.passive",
        }
        for name in names:
            assert "<secret>" not in archive.read(name).decode("utf-8")


def test_passive_auth_prompt_stops_without_sending(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    serial = PassiveSerial(["Username: \r\n"])
    monkeypatch.setattr(
        LabBuildMetadata, "load", classmethod(lambda _cls: _metadata()),
    )
    result = run_passive_diagnostics(
        _args(tmp_path, duration=0.5),
        discovery_factory=_discovery,
        serial_factory=lambda _port, _params: serial,
    )
    assert result.status == "AUTH_PROMPT_OBSERVED"
    assert serial.writes == []
    assert result.bytes_written == 0
    payload = json.loads(result.report_path.read_text(encoding="utf-8"))
    assert payload["primary_failure"]["stage"] == "authentication"
    assert payload["terminal"]["parser_event_counts"].get("auth-prompt", 0) >= 1


def test_passive_reuses_application_lease_gate(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from event_switch_manager.console.lease import ConsoleLeaseManager

    manager = ConsoleLeaseManager()
    held = manager.acquire(
        "usb:0403:6001:TEST", "other-owner", endpoint="COM3",
    )
    serial = PassiveSerial([])
    monkeypatch.setattr(
        LabBuildMetadata, "load", classmethod(lambda _cls: _metadata()),
    )
    try:
        result = run_passive_diagnostics(
            _args(tmp_path, duration=0.2),
            discovery_factory=_discovery,
            serial_factory=lambda _port, _params: serial,
            lease_manager=manager,
        )
    finally:
        held.release()
    assert result.transport_opened is False
    assert serial.writes == []
    assert result.status == "OPEN_FAILED"
    assert manager.active_owner("COM3") is None


def test_known_identity_is_redacted_across_chunk_boundaries(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret = "test-identity-value"
    port = _port(serial_number=secret)
    serial = PassiveSerial([
        secret[:5],
        secret[5:] + "\r\nR1#\r\n",
        secret.lower()[:4],
        secret.lower()[4:] + "\r\n",
    ])
    monkeypatch.setattr(
        LabBuildMetadata, "load", classmethod(lambda _cls: _metadata()),
    )
    result = run_passive_diagnostics(
        _args(tmp_path, duration=0.4),
        discovery_factory=lambda: _discovery(port),
        serial_factory=lambda _port, _params: serial,
    )
    combined = (
        result.report_path.read_text(encoding="utf-8")
        + result.events_path.read_text(encoding="utf-8")
        + result.summary_path.read_text(encoding="utf-8")
    )
    assert secret not in combined
    assert secret.lower() not in combined
    assert secret[:5].casefold() not in combined.casefold()
    assert secret[-5:].casefold() not in combined.casefold()
    assert "<identity>" not in combined
    for event in result.events:
        assert secret.casefold() not in json.dumps(event, ensure_ascii=False).casefold()
    assert all(
        item.get("preview_kind") == "structural"
        for item in json.loads(result.report_path.read_text(encoding="utf-8"))["chunks"]
    )


def test_live_preview_withholds_split_identity_prefix(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret = "test-live-value"
    port = _port(serial_number=secret)
    serial = PassiveSerial([
        secret[:7],
        secret[7:],
        "\r\nR1#\r\n",
    ])
    seen: list[str] = []
    monkeypatch.setattr(
        LabBuildMetadata, "load", classmethod(lambda _cls: _metadata()),
    )
    from event_switch_manager.lab_runner.passive import PassiveCallbacks

    result = run_passive_diagnostics(
        _args(tmp_path, duration=0.4),
        callbacks=PassiveCallbacks(on_event=seen.append),
        discovery_factory=lambda: _discovery(port),
        serial_factory=lambda _port, _params: serial,
    )
    live = "\n".join(seen)
    assert secret[:7] not in live
    assert secret[7:] not in live
    assert "<identity>" in live
    assert result.bytes_written == 0
    assert serial.writes == []


def test_passive_close_failure_retains_lease_until_retry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from event_switch_manager.console.lease import ConsoleLeaseManager
    from event_switch_manager.lab_runner import cli as lab_cli
    from event_switch_manager.lab_runner import passive as passive_module

    manager = ConsoleLeaseManager()
    serial = PassiveSerial(["\r\nR1#\r\n"], close_failures=1)
    monkeypatch.setattr(
        LabBuildMetadata, "load", classmethod(lambda _cls: _metadata()),
    )
    result = run_passive_diagnostics(
        _args(tmp_path, duration=0.2),
        discovery_factory=_discovery,
        serial_factory=lambda _port, _params: serial,
        lease_manager=manager,
    )
    assert result.status == "CLEANUP_REQUIRED"
    assert result.cleanup_status == "CLEANUP_REQUIRED"
    assert passive_module.cleanup_required() is True
    assert lab_cli.cleanup_required() is True
    assert manager.active_owner("COM3") == "passive-terminal-diagnostic"
    assert serial.closed is False
    with pytest.raises(PermissionError):
        run_passive_diagnostics(
            _args(tmp_path, duration=0.1),
            discovery_factory=_discovery,
            serial_factory=lambda _port, _params: serial,
            lease_manager=manager,
        )
    assert passive_module.retry_cleanup() is True
    assert passive_module.cleanup_required() is False
    assert lab_cli.cleanup_required() is False
    assert serial.closed is True
    assert manager.active_owner("COM3") is None


def test_passive_flush_does_not_publish_unterminated_identity_prefix(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret = "test-live-value"
    port = _port(serial_number=secret)
    serial = PassiveSerial([secret[:7]])
    seen: list[str] = []
    monkeypatch.setattr(
        LabBuildMetadata, "load", classmethod(lambda _cls: _metadata()),
    )
    from event_switch_manager.lab_runner.passive import PassiveCallbacks

    run_passive_diagnostics(
        _args(tmp_path, duration=0.2),
        callbacks=PassiveCallbacks(on_event=seen.append),
        discovery_factory=lambda: _discovery(port),
        serial_factory=lambda _port, _params: serial,
    )
    live = "\n".join(seen)
    assert secret[:7] not in live
    assert serial.writes == []


def test_passive_reenumerates_before_open(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    initial = _port()
    changed = SerialPortInfo(
        port="COM3",
        description="USB Serial",
        adapter_identity="usb:0403:6001:CHANGED",
        identity_quality=IdentityQuality.STABLE,
    )
    calls: list[int] = []
    serial = PassiveSerial(["\r\nR1#\r\n"])

    def factory() -> SerialDiscovery:
        calls.append(len(calls) + 1)
        return _discovery(initial if len(calls) == 1 else changed)

    monkeypatch.setattr(
        LabBuildMetadata, "load", classmethod(lambda _cls: _metadata()),
    )
    result = run_passive_diagnostics(
        _args(tmp_path, duration=0.2),
        discovery_factory=factory,
        serial_factory=lambda _port, _params: serial,
    )
    assert len(calls) >= 2
    assert result.transport_opened is False
    assert result.status == "OPEN_FAILED"
    assert serial.writes == []
    assert serial.closed is False


def test_passive_export_is_bounded_and_checksummed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    serial = PassiveSerial(["x" * 1000 + "\r\n"] * 200)
    monkeypatch.setattr(
        LabBuildMetadata, "load", classmethod(lambda _cls: _metadata()),
    )
    result = run_passive_diagnostics(
        _args(tmp_path, duration=0.3),
        discovery_factory=_discovery,
        serial_factory=lambda _port, _params: serial,
    )
    assert result.bytes_written == 0
    assert result.events_path.exists()
    payload = json.loads(result.report_path.read_text(encoding="utf-8"))
    assert payload["terminal"]["bounded_limits"]["max_events"] == 256
    assert payload["terminal"]["rx_chunk_count"] <= 512
    assert len(payload["events"]) <= 256
    assert len(payload["chunks"]) <= 512
    assert result.zip_path is not None
    with zipfile.ZipFile(result.zip_path) as archive:
        checksums = archive.read("SHA256SUMS.passive").decode("utf-8")
        assert "passive-report.json" in checksums
        assert "passive-events.jsonl" in checksums


def test_passive_unsafe_state_reports_status_failure_and_bytes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    chunk = "R1(config)#\r\n"
    serial = PassiveSerial([chunk])
    monkeypatch.setattr(
        LabBuildMetadata, "load", classmethod(lambda _cls: _metadata()),
    )
    result = run_passive_diagnostics(
        _args(tmp_path, duration=0.4),
        discovery_factory=_discovery,
        serial_factory=lambda _port, _params: serial,
    )
    assert result.status == "UNSAFE_STATE"
    assert result.primary_failure is not None
    assert result.primary_failure["stage"] == "terminal"
    assert result.primary_failure["code"] == "configuration-mode"
    payload = json.loads(result.report_path.read_text(encoding="utf-8"))
    assert payload["terminal"]["rx_total_bytes"] == len(chunk.encode("utf-8"))


def test_passive_preset_cancel_reports_cancelled(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import threading

    cancel = threading.Event()
    cancel.set()
    serial = PassiveSerial([])
    monkeypatch.setattr(
        LabBuildMetadata, "load", classmethod(lambda _cls: _metadata()),
    )
    result = run_passive_diagnostics(
        _args(tmp_path, duration=0.4),
        cancel_event=cancel,
        discovery_factory=_discovery,
        serial_factory=lambda _port, _params: serial,
    )
    assert result.status == "CANCELLED"
    assert serial.writes == []


def test_passive_line_redactor_strips_ansi_and_redacts_hardware_id(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from event_switch_manager.lab_runner.passive import PassiveCallbacks, _LineRedactor

    redactor = _LineRedactor(("HWID-SECRET-99",))
    emitted = redactor.feed("HWID-\x1b[31mSECRET-99\r\n")
    assert "HWID" not in emitted or "SECRET-99" not in emitted
    assert "SECRET-99" not in emitted

    port = SerialPortInfo(
        port="COM3",
        description="USB Serial",
        hardware_id="USB\\VID_0403&PID_6001\\HWID-XYZ",
        adapter_identity="usb:0403:6001:TEST",
        identity_quality=IdentityQuality.STABLE,
    )
    seen: list[str] = []
    serial = PassiveSerial(["USB\\VID_0403&PID_6001\\HWID-XYZ\r\n"])
    monkeypatch.setattr(
        LabBuildMetadata, "load", classmethod(lambda _cls: _metadata()),
    )
    run_passive_diagnostics(
        _args(tmp_path, duration=0.2),
        callbacks=PassiveCallbacks(on_event=seen.append),
        discovery_factory=lambda: _discovery(port),
        serial_factory=lambda _port, _params: serial,
    )
    assert "HWID-XYZ" not in "\n".join(seen)


def test_passive_after_preview_captures_next_chunk_without_double_encoding(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    serial = PassiveSerial(["R1#\r\n", "ok\r\n"])
    monkeypatch.setattr(
        LabBuildMetadata, "load", classmethod(lambda _cls: _metadata()),
    )
    result = run_passive_diagnostics(
        _args(tmp_path, duration=0.3),
        discovery_factory=_discovery,
        serial_factory=lambda _port, _params: serial,
    )
    prompt_event = next(item for item in result.events if item["kind"] == "prompt")
    assert prompt_event["after_preview"] == "xx<CR><LF>"
    assert "<" + "CR>" in prompt_event["after_preview"]


def test_passive_preview_budget_is_strictly_clamped() -> None:
    from event_switch_manager.lab_runner.passive import (
        MAX_PASSIVE_PREVIEW_TOTAL,
        _clamp_preview_budget,
    )

    chunks = [{"preview": "x" * 240} for _ in range(60)]
    events: list[dict[str, object]] = []
    _clamp_preview_budget(chunks, events)
    kept = [
        str(item["preview"]) for item in chunks
        if item["preview"] != "<preview-budget-exhausted>"
    ]
    assert sum(len(item) for item in kept) <= MAX_PASSIVE_PREVIEW_TOTAL


def test_passive_parser_buffer_limit_sets_bounded_limit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from event_switch_manager.lab_runner.passive import MAX_PASSIVE_BYTES

    serial = PassiveSerial(["a" * (MAX_PASSIVE_BYTES + 16)])
    monkeypatch.setattr(
        LabBuildMetadata, "load", classmethod(lambda _cls: _metadata()),
    )
    result = run_passive_diagnostics(
        _args(tmp_path, duration=0.3),
        discovery_factory=_discovery,
        serial_factory=lambda _port, _params: serial,
    )
    assert result.status == "BOUNDED_LIMIT"
    assert result.primary_failure is not None
    assert result.primary_failure["code"] == "buffer-limit"
