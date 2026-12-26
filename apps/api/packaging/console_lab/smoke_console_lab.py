"""Offline ConsoleLab artifact smoke checks; never opens a COM port."""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import subprocess
from pathlib import Path


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _pe_subsystem(path: Path) -> int:
    with path.open("rb") as handle:
        dos_header = handle.read(0x40)
        if len(dos_header) < 0x40 or dos_header[:2] != b"MZ":
            raise ValueError("not a PE file")
        pe_offset = struct.unpack_from("<I", dos_header, 0x3C)[0]
        handle.seek(pe_offset)
        pe_header = handle.read(24 + 70)
    if len(pe_header) < 24 + 70 or pe_header[:4] != b"PE\0\0":
        raise ValueError("not a PE file")
    return int(struct.unpack_from("<H", pe_header, 24 + 68)[0])


def _check_layout(
    package: Path, gui_exe: Path, cli_exe: Path, checks: list[str], errors: list[str],
) -> None:
    for name, path in (("gui-executable", gui_exe), ("cli-executable", cli_exe)):
        if path.exists():
            checks.append(name)
        else:
            errors.append(f"missing-{name}")
    for name, relative in (
        ("instructions", "instructions/README.zh-CN.txt"),
        ("acceptance-template", "instructions/H0-H4-ACCEPTANCE-TEMPLATE.txt"),
        ("dependency-manifest", "DEPENDENCIES-SHA256SUMS.txt"),
        ("build-record", "EventSwitchManager-ConsoleLab-build-record.json"),
    ):
        if (package / relative).exists():
            checks.append(f"{name}-present")
        else:
            errors.append(f"missing-{name}")
    nested_zips = [
        item for item in package.rglob("*.zip")
        if item.relative_to(package).as_posix() != "_internal/base_library.zip"
    ]
    if nested_zips:
        errors.append("nested-zip-present")
    else:
        checks.append("single-extraction-no-nested-zip")
    if list(package.rglob("*.sqlite3")):
        errors.append("product-database-present")
    else:
        checks.append("no-product-database")
    if (package / "web").exists() or (package / "EventSwitchManager.exe").exists():
        errors.append("product-runtime-mixed")
    else:
        checks.append("product-runtime-separate")
    if list(package.rglob("python.exe")) or list(package.rglob("node_modules")):
        errors.append("host-runtime-dependency-present")
    else:
        checks.append("no-host-python-node")


def _check_manifest(package: Path, checks: list[str], errors: list[str]) -> None:
    manifest = package / "DEPENDENCIES-SHA256SUMS.txt"
    if not manifest.exists():
        return
    excluded = {
        manifest.resolve(),
        (package / "EventSwitchManager-ConsoleLab-build-record.json").resolve(),
        (package / "SHA256SUMS.runtime").resolve(),
    }
    listed: set[Path] = set()
    lines = [line for line in manifest.read_text(encoding="utf-8").splitlines() if line.strip()]
    if not lines:
        errors.append("dependency-manifest-empty")
        return
    for line in lines:
        digest, sep, relative = line.partition("  ")
        if not sep or not digest or not relative:
            errors.append("dependency-manifest-malformed")
            return
        rel_path = Path(relative)
        if rel_path.is_absolute() or ".." in rel_path.parts:
            errors.append(f"dependency-manifest-traversal:{relative}")
            return
        target = (package / rel_path).resolve()
        try:
            target.relative_to(package)
        except ValueError:
            errors.append(f"dependency-manifest-traversal:{relative}")
            return
        if not target.is_file() or _sha256(target) != digest:
            errors.append(f"dependency-manifest-mismatch:{relative}")
            return
        listed.add(target)
    actual = {
        item.resolve() for item in package.rglob("*")
        if item.is_file() and item.resolve() not in excluded
    }
    if actual != listed:
        errors.append("dependency-manifest-file-set-mismatch")
        return
    checks.append("dependency-manifest-integrity")


def _check_build_record(
    package: Path, gui_exe: Path, cli_exe: Path, checks: list[str], errors: list[str],
) -> None:
    record_path = package / "EventSwitchManager-ConsoleLab-build-record.json"
    if not record_path.exists():
        return
    try:
        record = json.loads(record_path.read_text(encoding="utf-8"))
        if not isinstance(record, dict):
            errors.append("build-record-invalid")
            return
        if gui_exe.exists() and record.get("executable_sha256") == _sha256(gui_exe):
            checks.append("gui-record-sha")
        else:
            errors.append("gui-record-sha-mismatch")
        if cli_exe.exists() and record.get("cli_executable_sha256") == _sha256(cli_exe):
            checks.append("cli-record-sha")
        else:
            errors.append("cli-record-sha-mismatch")
        manifest = package / "DEPENDENCIES-SHA256SUMS.txt"
        expected_manifest_sha = record.get("dependencies_manifest_sha256")
        if (
            manifest.exists()
            and isinstance(expected_manifest_sha, str)
            and expected_manifest_sha == _sha256(manifest)
        ):
            checks.append("dependency-manifest-sha")
        else:
            errors.append("dependency-manifest-sha-mismatch")
        if record.get("delivery_layout") == "onedir-single-extraction":
            checks.append("single-extraction-layout")
        else:
            errors.append("single-extraction-layout-missing")
        if record.get("artifact_contains_build_zip") is False:
            checks.append("no-build-zip-in-user-artifact")
        else:
            errors.append("build-zip-must-be-separate")
    except (OSError, ValueError, AttributeError):
        errors.append("build-record-invalid")


def _run_gui_smoke(package: Path, gui_exe: Path, checks: list[str], errors: list[str]) -> None:
    if not gui_exe.exists():
        return
    gui_report = package.parent / "EventSwitchManager-ConsoleLab-gui-smoke.json"
    try:
        gui_result = subprocess.run(
            [
                str(gui_exe), "--gui-smoke",
                "--gui-smoke-report", str(gui_report),
            ],
            capture_output=True, timeout=60, check=False,
        )
        if gui_result.returncode != 0:
            errors.append(f"gui-smoke-exit-{gui_result.returncode}")
        elif not gui_report.exists():
            errors.append("gui-smoke-report-missing")
        else:
            payload = json.loads(gui_report.read_text(encoding="utf-8"))
            if (
                isinstance(payload, dict)
                and payload.get("status") == "passed"
                and payload.get("real_serial_opened") == "NO"
            ):
                checks.append("gui-smoke")
            else:
                errors.append("gui-smoke-not-passed")
    except (OSError, subprocess.SubprocessError, ValueError, AttributeError):
        errors.append("gui-smoke-failed")
    finally:
        try:
            gui_report.unlink()
        except OSError:
            pass


def _run_cli_checks(cli_exe: Path, checks: list[str], errors: list[str]) -> None:
    if not cli_exe.exists():
        return
    for name, command in (
        ("cli-artifact-check", [str(cli_exe), "--artifact-check"]),
        ("cli-self-test", [str(cli_exe), "--self-test"]),
        ("cli-list-ports-json", [str(cli_exe), "--list-ports", "--json"]),
    ):
        try:
            cli_result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=45,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            errors.append(f"{name}-failed:{type(exc).__name__}")
            continue
        if cli_result.returncode != 0:
            errors.append(f"{name}-exit-{cli_result.returncode}")
            continue
        if (
            name == "cli-artifact-check"
            and "CONSOLE-LAB ARTIFACT CHECK PASS" not in cli_result.stdout
        ):
            errors.append("cli-artifact-check-output")
            continue
        if (
            name == "cli-self-test"
            and "CONSOLE-LAB SELF-TEST PASS" not in cli_result.stdout
        ):
            errors.append("cli-self-test-output")
            continue
        if name == "cli-list-ports-json":
            try:
                payload = json.loads(cli_result.stdout)
                if not isinstance(payload, dict) or payload.get("supported") is not True:
                    errors.append("cli-enumeration-unsupported")
                    continue
            except ValueError:
                errors.append("cli-list-ports-json-invalid")
                continue
        checks.append(name)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--package", required=True)
    parser.add_argument("--report", required=True)
    args = parser.parse_args()
    package = Path(args.package).resolve()
    gui_exe = package / "EventSwitchManager-ConsoleLab.exe"
    cli_exe = package / "EventSwitchManager-ConsoleLab-CLI.exe"
    checks: list[str] = []
    errors: list[str] = []

    _check_layout(package, gui_exe, cli_exe, checks, errors)
    _check_manifest(package, checks, errors)

    if gui_exe.exists() and cli_exe.exists():
        try:
            gui_subsystem = _pe_subsystem(gui_exe)
            cli_subsystem = _pe_subsystem(cli_exe)
            if gui_subsystem == 2:
                checks.append("gui-windows-subsystem")
            else:
                errors.append(f"gui-console-subsystem-{gui_subsystem}")
            if cli_subsystem == 3:
                checks.append("cli-console-subsystem")
            else:
                errors.append(f"cli-subsystem-{cli_subsystem}")
        except (OSError, ValueError, struct.error):
            errors.append("pe-subsystem-check-failed")

    _check_build_record(package, gui_exe, cli_exe, checks, errors)
    _run_gui_smoke(package, gui_exe, checks, errors)
    _run_cli_checks(cli_exe, checks, errors)

    report = {
        "status": "passed" if not errors else "failed",
        "gui_executable_sha256": _sha256(gui_exe) if gui_exe.exists() else None,
        "cli_executable_sha256": _sha256(cli_exe) if cli_exe.exists() else None,
        "checks": checks,
        "errors": errors,
        "real_serial_opened": "NO",
        "hardware_verified": False,
    }
    Path(args.report).write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8",
    )
    print(json.dumps(report, ensure_ascii=False, sort_keys=True))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
