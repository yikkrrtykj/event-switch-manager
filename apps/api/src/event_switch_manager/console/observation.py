"""Parse read-only console outputs into CON-01 observation evidence."""

from __future__ import annotations

import re
import threading
from collections.abc import Callable
from dataclasses import dataclass

from event_switch_manager.cisco_catalog import PROFILES
from event_switch_manager.domain import DeviceFamily
from event_switch_manager.integrations import ConsoleEngine, ConsoleQuery, SwitchObservation

from .allowlist import (
    QUERY_SPECS,
    ProfileNotVerified,
    resolve_profile,
    resolve_query,
    resolve_query_for_profile,
    supported_queries_for_profile,
)
from .models import (
    ConsoleBootEntry,
    ConsoleEvidence,
    ConsoleInterface,
    ConsoleInventoryMember,
    ConsoleObservation,
    ConsoleQueryResult,
    ConsoleSource,
    ConsoleStackMember,
    ConsoleStorageEntry,
    LabProvenance,
    LicenseFeature,
    LicenseObservation,
    ObservationCompleteness,
    QueryStatus,
    build_evidence,
)
from .redaction import redact_console_output
from .session import (
    ConsoleOperatorAbort,
    ConsoleSession,
    ConsoleTimeout,
    DiscoveryCancelled,
    DiscoveryTimeout,
    UnexpectedAuthPrompt,
)
from .transport import TransportDisconnected

_MODEL = re.compile(r"(?im)^cisco\s+([A-Za-z0-9][A-Za-z0-9-]*)\s+\([^)]*\)\s+processor")
_VERSION_IOS = re.compile(r"(?im)^Cisco IOS Software.*?Version\s+([^\s,]+)")
_VERSION_IOS_XE = re.compile(r"(?im)^Cisco IOS XE Software, Version\s+([^\s,]+)")
_IOS_XE_DOTTED = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")
_PID = re.compile(r"(?im)^PID:\s*([^,\s]+)")
_SERIAL = re.compile(r"(?im)^Processor board ID\s*([^\s,]+)")
_SERIAL_INVENTORY = re.compile(r"(?im)\bSN:\s*([^\s,]+)")
_INVENTORY_NAME = re.compile(r'(?im)^NAME:\s*"([^"]+)"')
_LICENSE_LEVEL = re.compile(r"(?im)^License Level:\s*([^\n]+)")
_LICENSE_BLOCK = re.compile(
    r"(?ims)^Index\s+\d+\s+Feature:\s*(\S+)(.*?)(?=^Index\s+\d+\s+Feature:|\Z)",
)
_LICENSE_TYPE = re.compile(r"(?im)^\s*License Type\s*:\s*([^\n]+)")
_LICENSE_STATE = re.compile(r"(?im)^\s*License State\s*:\s*([^\n]+)")
_LICENSE_LIFE = re.compile(r"(?im)^\s*License (?:Life|Term)\s*:\s*([^\n]+)")
_LICENSE_PERIOD = re.compile(r"(?im)^\s*Period left\s*:\s*([^\n]+)")
_LICENSE_NEXT = re.compile(r"(?im)^\s*Next reboot license level\s*:\s*([^\n]+)")
_BOOT = re.compile(r"(?im)^BOOT variable\s*=\s*([^;\n]+)")
_BOOT_MEMBER = re.compile(r"(?im)^Switch\s+(\d+)\s*$")
_BOOT_NEXT_RELOAD = re.compile(r"(?im)^Boot Variables on next reload\s*:")
_BOOT_FIELD = re.compile(
    r"(?im)^\s*(BOOT path-list|BOOT variable|Config file|CONFIG_FILE variable|"
    r"Private Config file|PRIVATE_CONFIG_FILE variable|Manual Boot|Enable Break)"
    r"\s*[:=]\s*([^\n]*)",
)
_INTERFACE = re.compile(
    r"^(?P<name>(?:Gi|Te|Twe|Tw|Fa|Et|Fo|Hu|Ap|Po|Vl|Lo|Nu)"
    r"[A-Za-z0-9/.-]*\d[A-Za-z0-9/.-]*)\s+(?P<rest>.*)$",
    re.IGNORECASE,
)
_STACK_ROW = re.compile(
    r"^(?P<number>\d+)\s+(?P<role>Active|Standby|Member|Master|Unassigned)\s+"
    r"(?P<pid>\S+)\s+(?P<serial>\S+)\s+(?P<version>\S+)\s+(?P<state>\w+)$",
    re.IGNORECASE,
)
_STACK_REAL = re.compile(
    r"^(?P<star>\*)?(?P<number>\d+)\s+"
    r"(?P<role>Master|Member|Active|Standby|Unassigned)\s+"
    r"(?P<mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}|\S+)\s+"
    r"(?P<priority>\d+)\s+(?P<hardware>[A-Za-z0-9/.-]+)\s+"
    r"(?P<state>[A-Za-z][A-Za-z0-9/ -]*?)\s*$",
    re.IGNORECASE,
)
_STORAGE_SIZES = re.compile(r"^\*?\s*(\d+|-)\s+(\d+|-)\s+")
_STORAGE_PREFIX = re.compile(r"\b([A-Za-z][A-Za-z0-9_.-]*:)")
_STORAGE_TYPES = frozenset({
    "flash", "nvram", "disk", "tftp", "ftp", "http", "https", "usbflash", "bsl",
    "opaque", "network",
})
_LICENSE_NAMES = {
    "lanlite": "LAN Lite",
    "lanbase": "LAN Base",
    "ipbase": "IP Base",
    "ipservices": "IP Services",
    "networkessentials": "Network Essentials",
    "networkadvantage": "Network Advantage",
    "dnaessentials": "DNA Essentials",
    "dnaadvantage": "DNA Advantage",
}


@dataclass(frozen=True, slots=True)
class _InventoryComponent:
    name: str
    pid: str | None
    serial: str | None


class ObservationError(RuntimeError):
    pass


class IdentityConflict(ObservationError):
    pass


def _first(pattern: re.Pattern[str], text: str) -> str | None:
    match = pattern.search(text)
    return match.group(1).strip() if match else None


def _extract_software_version(version_output: str) -> str | None:
    return _first(_VERSION_IOS, version_output) or _first(_VERSION_IOS_XE, version_output)


def _normalize_ios_xe_version(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    match = _IOS_XE_DOTTED.match(stripped)
    if match is None:
        return stripped
    return f"{int(match.group(1))}.{int(match.group(2))}.{int(match.group(3))}"


def _family(pid: str | None) -> DeviceFamily | None:
    if pid is None:
        return None
    upper = pid.upper()
    for prefix, family in (
        ("WS-C2960X", DeviceFamily.CATALYST_2960X),
        ("WS-C3850", DeviceFamily.CATALYST_3850),
        ("C9200", DeviceFamily.CATALYST_9200),
        ("C9300", DeviceFamily.CATALYST_9300),
        ("C1000", DeviceFamily.CATALYST_C1000),
    ):
        if upper.startswith(prefix):
            return family
    return None


def _inventory_components(output: str) -> tuple[_InventoryComponent, ...]:
    components: list[_InventoryComponent] = []
    name: str | None = None
    pid: str | None = None
    serial: str | None = None

    def finish() -> None:
        nonlocal name, pid, serial
        if name is not None:
            components.append(_InventoryComponent(name, pid, serial))
        name, pid, serial = None, None, None

    for line in output.splitlines():
        stripped = line.strip()
        name_match = _INVENTORY_NAME.match(stripped)
        if name_match is not None:
            finish()
            name = name_match.group(1)
            continue
        if name is None:
            continue
        serial_match = _SERIAL_INVENTORY.search(stripped)
        if serial_match is not None and serial is None:
            serial = serial_match.group(1)
        pid_match = _PID.match(stripped)
        if pid_match is not None and pid is None:
            pid = pid_match.group(1)
    finish()
    return tuple(components)


def _chassis_inventory(output: str) -> tuple[str | None, str | None, tuple[str, ...]]:
    components = _inventory_components(output)
    chassis = [
        item for item in components
        if "chassis" in item.name.casefold()
        and "member" not in item.name.casefold()
    ]
    if len(chassis) == 1:
        return chassis[0].pid, chassis[0].serial, ()
    if len(chassis) > 1:
        raise IdentityConflict("multiple chassis components in inventory")
    if len(components) == 1:
        return components[0].pid, components[0].serial, ()
    return None, None, ("inventory-chassis-missing",)


def _license_name(value: str | None) -> str | None:
    if not value:
        return None
    compact = re.sub(r"[\s_-]+", "", value).casefold()
    mapped = _LICENSE_NAMES.get(compact)
    if mapped is not None:
        return mapped
    return value.strip()


def _license_status_is_active(status: str | None) -> bool:
    if not status:
        return False
    normalized = " ".join(status.casefold().split())
    if "inactive" in normalized or "not in use" in normalized:
        return False
    if "active" in normalized:
        return True
    return normalized == "in use"


def _license_info(version_output: str, license_output: str | None) -> LicenseObservation:
    declared = _license_name(_first(_LICENSE_LEVEL, version_output))
    features: list[LicenseFeature] = []
    if license_output is not None:
        for match in _LICENSE_BLOCK.finditer(license_output):
            block = match.group(2)
            feature = _license_name(match.group(1).strip())
            if feature is None:
                continue
            features.append(LicenseFeature(
                feature=feature,
                license_type=_first(_LICENSE_TYPE, block),
                status=_first(_LICENSE_STATE, block),
                life_time=_first(_LICENSE_LIFE, block),
                period_left=_first(_LICENSE_PERIOD, block),
                next_boot=_license_name(_first(_LICENSE_NEXT, block)),
            ))
    active = tuple(
        feature.feature for feature in features
        if _license_status_is_active(feature.status)
    )
    # Do not treat every parsed feature as observed-active.  If no feature has
    # an unambiguous active state, the active entitlement remains UNKNOWN.
    observed = ", ".join(active) or None
    statuses = [
        feature.status for feature in features if feature.status is not None
    ]
    types = [
        feature.license_type for feature in features if feature.license_type is not None
    ]
    next_boot = next(
        (feature.next_boot for feature in features if feature.next_boot is not None),
        None,
    )
    status = "; ".join(types + statuses) or None
    active_set = {feature.casefold() for feature in active}
    ambiguous = bool(
        (declared and active and declared.casefold() not in active_set)
        or (declared and features and not active)
    )
    return LicenseObservation(
        declared=declared,
        observed=observed,
        next_boot=next_boot,
        status=status,
        features=tuple(features),
        active_features=active,
        ambiguous=ambiguous,
    )


_INTERFACE_STATUSES = frozenset({
    "connected", "notconnect", "disabled", "err-disabled", "monitoring",
    "suspended", "down", "up", "inactive", "sfpabsent",
})
_INTERFACE_NAME = re.compile(
    r"^(?P<prefix>Gi|Te|Twe|Fa|Et|Po|Vl|Lo|Nu)(?P<member>\d+)/"
    r"(?P<slot>\d+)/(?P<index>\d+)$",
    re.IGNORECASE,
)


def _interfaces(output: str | None) -> tuple[ConsoleInterface, ...]:
    if output is None:
        return ()
    values: dict[str, ConsoleInterface] = {}
    for line in output.splitlines():
        match = _INTERFACE.match(line.strip())
        if match is None:
            continue
        name = match.group("name")
        if name.casefold() in {"port", "switch", "interface"}:
            continue
        rest = match.group("rest")
        lower_rest = rest.casefold()
        tokens = rest.split()
        status_index: int | None = None
        status: str | None = None
        for idx in range(len(tokens) - 1, -1, -1):
            candidate = tokens[idx].casefold()
            if candidate in _INTERFACE_STATUSES:
                status_index = idx
                status = candidate
                break
        tail = (
            " ".join(tokens[status_index + 1:]).casefold()
            if status_index is not None else lower_rest
        )
        present = "not present" not in tail and status != "sfpabsent"
        physical = not name.casefold().startswith(("po", "vl", "lo", "nu"))
        member: int | None = None
        port_index: int | None = None
        name_match = _INTERFACE_NAME.match(name)
        if name_match is not None:
            member = int(name_match.group("member"))
            port_index = int(name_match.group("index"))
        medium = None
        if "sfp" in tail or ("1000base" in tail and "10/100/1000" not in tail):
            medium = "sfp"
        elif "10/100/1000" in tail:
            medium = "copper"
        values.setdefault(name, ConsoleInterface(
            name=name,
            status=status,
            physical=physical,
            present=present,
            member=member,
            port_index=port_index,
            medium=medium,
        ))
    return tuple(values.values())


def _match_stack_module_member(lower_name: str) -> int | None:
    patterns = (
        r"(?:switch|member)\s+(\d+).*?(?:flexstack|stack).*?module",
        r"(?:switch|member)\s+(\d+).*?module.*?(?:flexstack|stack)",
        r"(?:flexstack|stack).*?module.*?(?:switch|member)\s+(\d+)",
        r"module.*?(?:flexstack|stack).*?(?:switch|member)\s+(\d+)",
    )
    for pattern in patterns:
        match = re.search(pattern, lower_name)
        if match is not None:
            return int(match.group(1))
    return None


def _inventory_members(output: str) -> tuple[ConsoleInventoryMember, ...]:
    components = _inventory_components(output)
    modules: dict[int, _InventoryComponent] = {}
    chassis: list[tuple[int, _InventoryComponent]] = []
    seen_members: set[int] = set()
    seen_serials: set[str] = set()
    seen_module_serials: set[str] = set()
    for component in components:
        lower = component.name.casefold()
        module_member = _match_stack_module_member(lower)
        if module_member is not None:
            if module_member in modules:
                raise IdentityConflict("duplicate stack module member")
            if (
                component.serial is not None
                and component.serial.casefold() in seen_module_serials
            ):
                raise IdentityConflict("duplicate stack module serial")
            if component.serial is not None:
                seen_module_serials.add(component.serial.casefold())
            modules[module_member] = component
            continue
        if component.name.isdigit():
            member = int(component.name)
        elif lower == "chassis":
            member = 1
        else:
            switch_match = (
                re.fullmatch(r"switch\s+(\d+)(?:\s+chassis)?", lower)
                if "module" not in lower else None
            )
            if switch_match is None:
                continue
            member = int(switch_match.group(1))
        if member in seen_members:
            raise IdentityConflict("duplicate inventory chassis member")
        seen_members.add(member)
        if (
            component.serial is not None
            and component.serial.casefold() in seen_serials
        ):
            raise IdentityConflict("duplicate inventory chassis serial")
        if component.serial is not None:
            seen_serials.add(component.serial.casefold())
        chassis.append((member, component))
    result: list[ConsoleInventoryMember] = []
    for member, component in chassis:
        module = modules.get(member)
        result.append(ConsoleInventoryMember(
            name=component.name,
            pid=component.pid,
            serial_number=component.serial,
            member=member,
            component="chassis",
            module_pid=module.pid if module else None,
            module_serial=module.serial if module else None,
        ))
    return tuple(result)


def _stack(
    output: str | None,
    inventory: tuple[ConsoleInventoryMember, ...] = (),
) -> tuple[ConsoleStackMember, ...]:
    if output is None:
        return ()
    inventory_by_member = {
        item.member: item for item in inventory if item.member is not None
    }
    values: list[ConsoleStackMember] = []
    for line in output.splitlines():
        stripped = line.strip()
        real = _STACK_REAL.match(stripped)
        if real is not None:
            number = int(real.group("number"))
            bound = inventory_by_member.get(number)
            values.append(ConsoleStackMember(
                number=number,
                exact_pid=bound.pid if bound else None,
                serial_number=bound.serial_number if bound else None,
                role=real.group("role"),
                state=real.group("state"),
                priority=int(real.group("priority")),
                hardware_version=real.group("hardware"),
                mac=real.group("mac"),
                master_star=real.group("star") is not None,
                module_pid=bound.module_pid if bound else None,
                module_serial=bound.module_serial if bound else None,
            ))
            continue
        old = _STACK_ROW.match(stripped)
        if old is not None:
            values.append(ConsoleStackMember(
                number=int(old.group("number")),
                exact_pid=old.group("pid"),
                serial_number=old.group("serial"),
                role=old.group("role"),
                state=old.group("state"),
                software_version=old.group("version"),
                master_star=old.group("role").casefold() in {"master", "active"},
            ))
            continue
        if re.match(r"^\*?\d+\s+", stripped):
            raise IdentityConflict("malformed stack member row")
    numbers = [item.number for item in values]
    serials = [
        item.serial_number.casefold()
        for item in values if item.serial_number is not None
    ]
    if len(numbers) != len(set(numbers)):
        raise IdentityConflict("duplicate stack member number")
    if len(serials) != len(set(serials)):
        raise IdentityConflict("duplicate stack member serial")
    if values:
        masters = [
            item for item in values
            if (item.role or "").casefold() in {"master", "active"}
        ]
        if len(masters) != 1:
            raise IdentityConflict("stack must have exactly one master")
        numeric_inventory = {
            item.member for item in inventory
            if item.member is not None and item.name.isdigit()
        }
        if numeric_inventory and set(numbers) != numeric_inventory:
            raise IdentityConflict("stack and inventory member sets differ")
    return tuple(values)


def _boot_info(output: str | None) -> tuple[ConsoleBootEntry, ...]:
    if output is None:
        return ()
    values: dict[int | None, dict[str, str]] = {}
    current_member: int | None = None
    in_next_reload = False
    for line in output.splitlines():
        stripped = line.strip()
        member_match = _BOOT_MEMBER.match(stripped)
        if member_match is not None:
            current_member = int(member_match.group(1))
            in_next_reload = False
            values.setdefault(current_member, {})
            continue
        if _BOOT_NEXT_RELOAD.match(stripped):
            in_next_reload = True
            continue
        if in_next_reload:
            continue
        field = _BOOT_FIELD.match(stripped)
        if field is None:
            continue
        key = field.group(1).strip().casefold()
        value = field.group(2).strip().rstrip(";")
        fields = values.setdefault(current_member, {})
        if key in {"boot path-list", "boot variable"}:
            fields["boot_path_list"] = value
            fields["boot_variable"] = value
        elif key in {"config file", "config_file variable"}:
            fields["config_file"] = value
        elif key in {"private config file", "private_config_file variable"}:
            fields["private_config_file"] = value
        elif key == "manual boot":
            fields["manual_boot"] = value
        elif key == "enable break":
            fields["enable_break"] = value
    result: list[ConsoleBootEntry] = []
    for member, fields in values.items():
        if not fields:
            continue
        result.append(ConsoleBootEntry(
            member=member,
            boot_path_list=fields.get("boot_path_list"),
            boot_variable=fields.get("boot_variable"),
            config_file=fields.get("config_file"),
            private_config_file=fields.get("private_config_file"),
            manual_boot=fields.get("manual_boot"),
            enable_break=fields.get("enable_break"),
        ))
    return tuple(result)


def _storage_entries(output: str | None) -> tuple[ConsoleStorageEntry, ...]:
    if output is None:
        return ()
    result: list[ConsoleStorageEntry] = []
    seen: set[tuple[object, ...]] = set()
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped or stripped.lower().startswith(("file systems", "size")):
            continue
        if "--More--" in stripped or "Prefixes" in stripped:
            continue
        prefixes = tuple(dict.fromkeys(_STORAGE_PREFIX.findall(stripped)))
        if not prefixes:
            continue
        size_match = _STORAGE_SIZES.match(stripped)
        total_bytes = (
            int(size_match.group(1))
            if size_match is not None and size_match.group(1).isdigit()
            else None
        )
        free_bytes = (
            int(size_match.group(2))
            if size_match is not None and size_match.group(2).isdigit()
            else None
        )
        tokens = [token.casefold() for token in stripped.split()]
        file_type = next(
            (token for token in tokens if token in _STORAGE_TYPES), None,
        )
        flags = next(
            (token for token in tokens if token in {"rw", "ro", "wo"}), None,
        )
        entry = ConsoleStorageEntry(
            total_bytes=total_bytes,
            free_bytes=free_bytes,
            file_type=file_type,
            flags=flags,
            prefixes=prefixes,
        )
        # Only byte-for-byte identical parsed rows are safe to collapse.  Two
        # rows with the same prefix but different sizes/types/flags are
        # contradictory observations and must survive to conflict detection.
        key = (
            entry.total_bytes, entry.free_bytes, entry.file_type,
            entry.flags, entry.prefixes,
        )
        if key in seen:
            continue
        seen.add(key)
        result.append(entry)
    owners: dict[str, int] = {}
    conflicts: set[int] = set()
    for index, entry in enumerate(result):
        for prefix in entry.prefixes:
            previous = owners.get(prefix)
            if previous is not None and previous != index:
                conflicts.add(previous)
                conflicts.add(index)
            else:
                owners[prefix] = index
    if conflicts:
        result = [
            entry.model_copy(update={"alias_conflict": True})
            if index in conflicts else entry
            for index, entry in enumerate(result)
        ]
    return tuple(result)


def _storage_from_entries(entries: tuple[ConsoleStorageEntry, ...]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(
        entry.primary_prefix for entry in entries if entry.primary_prefix
    ))


def _failure_status(exc: Exception) -> QueryStatus:
    cause = exc.__cause__
    if isinstance(exc, TransportDisconnected) or isinstance(cause, TransportDisconnected):
        return QueryStatus.DISCONNECTED
    if isinstance(exc, ConsoleTimeout) or isinstance(cause, ConsoleTimeout):
        return QueryStatus.TIMEOUT
    if isinstance(exc, UnexpectedAuthPrompt) or isinstance(cause, UnexpectedAuthPrompt):
        return QueryStatus.INCOMPLETE
    return QueryStatus.FAILED


def _failed_result(
    query: ConsoleQuery,
    command: str,
    status: QueryStatus,
) -> ConsoleQueryResult:
    return ConsoleQueryResult(
        query=query,
        command=command,
        status=status,
        output="",
        unknown_fields=("console-query-failed",),
    )


def _incomplete_evidence(
    session: ConsoleSession,
    results: tuple[ConsoleQueryResult, ...],
    reason: str,
    *,
    lab_provenance: LabProvenance | None = None,
    failure_stage: str | None = None,
    failure_code: str | None = None,
) -> ConsoleEvidence:
    observation = ConsoleObservation(
        source=session.source,
        session_identity=session.session_identity,
        port_identity=session.port_identity,
        unknown_fields=(reason,),
        completeness=ObservationCompleteness.INCOMPLETE,
        failure_stage=failure_stage,
        failure_code=failure_code,
    )
    return build_evidence(
        observation,
        results,
        fixture_id=session.fixture_id,
        lab_provenance=lab_provenance,
    )


class CiscoObservationAdapter:
    """Read-only adapter from a typed ConsoleQuery session to observations."""

    def observe(
        self,
        session: ConsoleSession,
        *,
        deadline_seconds: float = 30.0,
        cancel_event: threading.Event | None = None,
        expected_pid: str | None = None,
        expected_release: str | None = None,
        query_hook: Callable[[ConsoleQuery, ConsoleQueryResult], None] | None = None,
        lab_provenance: LabProvenance | None = None,
        partial_evidence_callback: (
            Callable[[ConsoleObservation, tuple[ConsoleQueryResult, ...]], None] | None
        ) = None,
    ) -> ConsoleEvidence:
        session.start_discovery(
            deadline_seconds=deadline_seconds,
            cancel_event=cancel_event,
        )
        try:
            return self._observe(
                session,
                expected_pid=expected_pid,
                expected_release=expected_release,
                query_hook=query_hook,
                lab_provenance=lab_provenance,
                partial_evidence_callback=partial_evidence_callback,
            )
        finally:
            session.end_discovery()

    def _run_bootstrap_query(
        self,
        session: ConsoleSession,
        query: ConsoleQuery,
        command: str,
        results: list[ConsoleQueryResult],
        lab_provenance: LabProvenance | None,
    ) -> ConsoleQueryResult | ConsoleEvidence:
        try:
            result = session.query_result(query)
        except (ConsoleOperatorAbort, DiscoveryCancelled, DiscoveryTimeout):
            raise
        except Exception as exc:
            if session.is_cancelled:
                raise DiscoveryCancelled("console discovery cancelled") from exc
            status = _failure_status(exc)
            last_results = session.last_results
            if last_results and last_results[-1].query is query:
                failed = last_results[-1].model_copy(update={"status": status})
            else:
                failed = _failed_result(query, command, status)
            failure = session.last_failure or {}
            return _incomplete_evidence(
                session,
                (*results, failed),
                "bootstrap-query-failed",
                lab_provenance=lab_provenance,
                failure_stage=str(failure.get("stage") or "query"),
                failure_code=str(failure.get("code") or type(exc).__name__),
            )
        results.append(result)
        return result

    def _emit_partial(
        self,
        partial_evidence_callback: (
            Callable[[ConsoleObservation, tuple[ConsoleQueryResult, ...]], None] | None
        ),
        session: ConsoleSession,
        results: list[ConsoleQueryResult],
        *,
        family: DeviceFamily | None,
        exact_pid: str | None,
        serial: str | None,
        software_version: str | None,
        reason: str,
    ) -> None:
        if partial_evidence_callback is None:
            return
        observation = ConsoleObservation(
            source=session.source,
            session_identity=session.session_identity,
            port_identity=session.port_identity,
            family=family,
            hardware_model=exact_pid,
            exact_pid=exact_pid,
            serial_number=serial,
            software_version=software_version,
            unknown_fields=(reason,),
            completeness=ObservationCompleteness.PARTIAL,
        )
        partial_evidence_callback(observation, tuple(results))

    def _run_extended_queries(
        self,
        session: ConsoleSession,
        profile: object,
        supported_list: tuple[ConsoleQuery, ...],
        results: list[ConsoleQueryResult],
        unknown: list[str],
        query_hook: Callable[[ConsoleQuery, ConsoleQueryResult], None] | None,
    ) -> tuple[dict[ConsoleQuery, str], bool]:
        outputs: dict[ConsoleQuery, str] = {}
        failed_query = False
        for query in supported_list:
            if query in {ConsoleQuery.VERSION, ConsoleQuery.INVENTORY}:
                continue
            try:
                result = session.query_result(query)
            except (ConsoleOperatorAbort, DiscoveryCancelled, DiscoveryTimeout):
                raise
            except Exception as exc:
                if session.is_cancelled:
                    raise DiscoveryCancelled("console discovery cancelled") from exc
                spec = resolve_query_for_profile(profile, query)  # type: ignore[arg-type]
                last_results = session.last_results
                failure_status = _failure_status(exc)
                if last_results and last_results[-1].query is query:
                    results.append(
                        last_results[-1].model_copy(update={"status": failure_status}),
                    )
                else:
                    results.append(_failed_result(query, spec.command, failure_status))
                unknown.append(query.value)
                failed_query = True
                break
            results.append(result)
            if query_hook is not None:
                query_hook(query, result)
            outputs[query] = result.output
        return outputs, failed_query

    def _observe(
        self,
        session: ConsoleSession,
        *,
        expected_pid: str | None = None,
        expected_release: str | None = None,
        query_hook: Callable[[ConsoleQuery, ConsoleQueryResult], None] | None = None,
        lab_provenance: LabProvenance | None = None,
        partial_evidence_callback: (
            Callable[[ConsoleObservation, tuple[ConsoleQueryResult, ...]], None] | None
        ) = None,
    ) -> ConsoleEvidence:
        results: list[ConsoleQueryResult] = []
        bootstrap_commands = {
            query: resolve_query(None, query).command
            for query in (ConsoleQuery.VERSION, ConsoleQuery.INVENTORY)
        }
        version_step = self._run_bootstrap_query(
            session, ConsoleQuery.VERSION, bootstrap_commands[ConsoleQuery.VERSION],
            results, lab_provenance,
        )
        if isinstance(version_step, ConsoleEvidence):
            return version_step
        version_result = version_step
        if query_hook is not None:
            query_hook(ConsoleQuery.VERSION, version_result)

        inventory_step = self._run_bootstrap_query(
            session, ConsoleQuery.INVENTORY, bootstrap_commands[ConsoleQuery.INVENTORY],
            results, lab_provenance,
        )
        if isinstance(inventory_step, ConsoleEvidence):
            return inventory_step
        inventory_result = inventory_step
        if query_hook is not None:
            query_hook(ConsoleQuery.INVENTORY, inventory_result)

        version_output = version_result.output
        inventory_output = inventory_result.output
        version_model = _first(_MODEL, version_output)
        version_serial = _first(_SERIAL, version_output)
        software_version = _extract_software_version(version_output)
        try:
            inventory_members = _inventory_members(inventory_output)
        except IdentityConflict:
            self._emit_partial(
                partial_evidence_callback, session, results,
                family=_family(version_model), exact_pid=version_model,
                serial=version_serial, software_version=software_version,
                reason="identity-conflict-inventory",
            )
            raise
        inventory_pids = {
            item.pid.upper() for item in inventory_members if item.pid is not None
        }
        inventory_pid = next(iter(inventory_pids), None)
        exact_pid = inventory_pid or version_model
        inventory_serials = {
            item.serial_number.casefold()
            for item in inventory_members if item.serial_number is not None
        }
        family = _family(exact_pid)
        partial_serial = (
            inventory_members[0].serial_number
            if len(inventory_members) == 1 else version_serial
        )

        def retain_partial(reason: str) -> None:
            self._emit_partial(
                partial_evidence_callback, session, results,
                family=family, exact_pid=exact_pid,
                serial=partial_serial, software_version=software_version,
                reason=reason,
            )

        if len(inventory_pids) > 1:
            retain_partial("identity-conflict-multiple-pids")
            raise IdentityConflict("multiple chassis PIDs in inventory")
        if (
            version_model is not None
            and inventory_pid is not None
            and version_model.upper() != inventory_pid.upper()
        ):
            retain_partial("identity-conflict-fields")
            raise IdentityConflict("console identity fields conflict")
        if (
            version_serial is not None
            and inventory_serials
            and version_serial.casefold() not in inventory_serials
        ):
            retain_partial("identity-conflict-serials")
            raise IdentityConflict("version and inventory serials conflict")
        profile = None
        normalized_release = _normalize_ios_xe_version(software_version)
        if exact_pid is not None and normalized_release is not None:
            try:
                profile = resolve_profile(exact_pid, normalized_release)
            except ProfileNotVerified:
                profile = None
        if profile is not None:
            session.set_profile(profile)
        if expected_pid is not None and (
            exact_pid is None or exact_pid.upper() != expected_pid.upper()
        ):
            retain_partial("identity-conflict-expected-pid")
            raise IdentityConflict("observed PID does not match the authorized target")
        normalized_expected = _normalize_ios_xe_version(expected_release)
        if normalized_expected is not None and (
            normalized_release is None
            or normalized_release.casefold() != normalized_expected.casefold()
        ):
            retain_partial("identity-conflict-expected-release")
            raise IdentityConflict("observed release does not match the authorized target")

        unknown: list[str] = []
        serial = inventory_members[0].serial_number if len(inventory_members) == 1 else None
        if len(inventory_members) == 1 and serial is None:
            serial = version_serial
        if not inventory_members:
            unknown.append("inventory-chassis-missing")
        if version_model is None:
            # The complete PID came from Inventory. Do not invent the missing
            # Version identity line from a truncated/paginated transcript.
            unknown.append("version-model-missing")
        if exact_pid is None:
            unknown.append("exact-pid")
        if software_version is None:
            unknown.append("software-version")
        if family is None:
            unknown.append("family")
        if profile is None:
            unknown.append("exact-profile")

        supported_list: tuple[ConsoleQuery, ...] = ()
        supported_set: set[ConsoleQuery] = set()
        outputs: dict[ConsoleQuery, str] = {}
        unsupported: list[ConsoleQuery] = []
        failed_query = False
        if profile is not None:
            supported_list = supported_queries_for_profile(profile)
            supported_set = set(supported_list)
            outputs, failed_query = self._run_extended_queries(
                session, profile, supported_list, results, unknown, query_hook,
            )
            unsupported = [
                query for query in QUERY_SPECS[profile.family]
                if query not in supported_set
            ]
            if family is DeviceFamily.CATALYST_C1000:
                # C1000 show license returns an Incomplete command in the
                # reviewed transcript; it is not queried or inferred.
                unsupported.append(ConsoleQuery.LICENSE)
        else:
            unknown.extend(("license", "interfaces", "stack", "boot", "storage"))

        license_output = outputs.get(ConsoleQuery.LICENSE)
        interfaces_output = outputs.get(ConsoleQuery.INTERFACES)
        stack_output = outputs.get(ConsoleQuery.STACK)
        boot_output = outputs.get(ConsoleQuery.BOOT)
        storage_output = outputs.get(ConsoleQuery.STORAGE)

        license_info = _license_info(version_output, license_output)
        if license_output is not None and not license_info.features:
            unknown.append("license-feature-missing")
        if license_info.ambiguous:
            unknown.append("license-declared-observed-mismatch")
        interfaces = _interfaces(interfaces_output)
        try:
            stack = _stack(stack_output, inventory_members)
        except IdentityConflict:
            retain_partial("identity-conflict-stack")
            raise
        if stack:
            master = next(
                (member for member in stack
                 if (member.role or "").casefold() in {"master", "active"}),
                None,
            )
            serial = master.serial_number if master else None
            if serial is None:
                unknown.append("master-serial")
        if serial is None:
            unknown.append("serial")
        boot_entries = _boot_info(boot_output)
        boot_state = next(
            (
                entry.boot_path_list or entry.boot_variable
                for entry in boot_entries
                if entry.boot_path_list or entry.boot_variable
            ),
            _first(_BOOT, boot_output or ""),
        )
        storage_entries = _storage_entries(storage_output)
        storage = _storage_from_entries(storage_entries)
        if any(entry.alias_conflict for entry in storage_entries):
            unknown.append("storage-alias-conflict")
        if profile is not None:
            if ConsoleQuery.INTERFACES in supported_set and not interfaces:
                unknown.append("interfaces")
            if (
                session.source in {
                    ConsoleSource.RECORDED_FIXTURE,
                    ConsoleSource.AUTHORIZED_LIVE_LAB,
                }
                and profile.exact_pid in PROFILES
                and interfaces
            ):
                physical_observed = sum(1 for item in interfaces if item.physical)
                expected = sum(
                    group.count for group in PROFILES[profile.exact_pid].ports
                ) * (len(stack) if stack else 1)
                if 0 < physical_observed < expected:
                    # Observed rows are real observations; the hardware profile
                    # describes expected capacity, which must not be fabricated
                    # into observed interfaces.
                    unknown.append("interfaces-partial")
            if ConsoleQuery.STACK in supported_set and not stack:
                unknown.append("stack")
            boot_has_path = any(
                entry.boot_path_list or entry.boot_variable
                for entry in boot_entries
            )
            if ConsoleQuery.BOOT in supported_set and not boot_has_path:
                unknown.append("boot")
            if ConsoleQuery.STORAGE in supported_set and not storage_entries:
                unknown.append("storage")
            if ConsoleQuery.LICENSE in supported_set and not license_info.features:
                unknown.append("license")
            if stack and any(
                (member.state or "").casefold() != "ready" for member in stack
            ):
                unknown.append("stack-member-not-ready")
            if stack and any(
                member.exact_pid is None or member.serial_number is None
                for member in stack
            ):
                unknown.append("stack-member-identity-missing")
            if (
                len(inventory_members) > 1
                and all(item.name.isdigit() for item in inventory_members)
                and len(inventory_members) != len(stack)
            ):
                unknown.append("stack-inventory-mismatch")
            if (
                unsupported
                and not (
                    family is DeviceFamily.CATALYST_C1000
                    and all(query is ConsoleQuery.LICENSE for query in unsupported)
                )
            ):
                unknown.append("queries-not-reviewed")
        completeness = (
            ObservationCompleteness.INCOMPLETE
            if family is None
            else ObservationCompleteness.PARTIAL
            if failed_query or unknown or profile is None
            else ObservationCompleteness.COMPLETE
        )
        observation = ConsoleObservation(
            source=session.source,
            session_identity=session.session_identity,
            port_identity=session.port_identity,
            family=family,
            hardware_model=exact_pid,
            ordering_sku=None,
            exact_pid=exact_pid,
            serial_number=serial,
            software_version=software_version,
            license=license_info,
            interfaces=interfaces,
            stack=stack,
            inventory=inventory_members,
            boot_entries=boot_entries,
            boot_state=boot_state,
            storage_entries=storage_entries,
            storage=storage,
            unknown_fields=tuple(sorted(set(unknown))),
            completeness=completeness,
            failure_stage=(
                str((session.last_failure or {}).get("stage") or "query")
                if failed_query else None
            ),
            failure_code=(
                str((session.last_failure or {}).get("code") or "query-failed")
                if failed_query else None
            ),
        )
        return build_evidence(
            observation,
            tuple(results),
            fixture_id=session.fixture_id,
            unsupported_queries=tuple(unsupported),
            lab_provenance=lab_provenance,
        )

    def discover(self, console: ConsoleEngine) -> SwitchObservation:
        if not isinstance(console, ConsoleSession):
            raise ObservationError("CON-01 discovery requires a ConsoleSession")
        return self.observe(console).observation.to_switch_observation()


__all__ = [
    "CiscoObservationAdapter",
    "IdentityConflict",
    "ObservationError",
    "redact_console_output",
]
