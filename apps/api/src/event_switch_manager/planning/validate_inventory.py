import re
from collections.abc import Mapping
from ipaddress import IPv4Address
from uuid import UUID

from .addressing import Vlan
from .inventory import (
    EventDeviceAssignment,
    LogicalInterface,
    PhysicalInterface,
    PortSettings,
)
from .validation import Validation

MAX_HALF_DUPLEX_SPEED_MBPS = 1000
STACK_PORT = re.compile(r"^[A-Za-z]+(\d+)/\d+/\d+(?:[:.]\d+)?$")
_LIMITED_BROADCAST = IPv4Address("255.255.255.255")


def _valid_unicast_ipv4(address: IPv4Address) -> bool:
    return not (
        address.is_unspecified
        or address.is_multicast
        or address.is_loopback
        or address.is_link_local
        or address.is_reserved
        or address == _LIMITED_BROADCAST
    )


def _check_telemetry_ips(
    v: Validation, addresses: tuple[IPv4Address, ...], path: str, label: str,
) -> None:
    seen: set[IPv4Address] = set()
    for j, addr in enumerate(addresses):
        v.require(
            _valid_unicast_ipv4(addr),
            f"{path}.{j}", "telemetry_server_invalid",
            f"Invalid {label} IPv4 address {addr}",
        )
        v.require(
            addr not in seen,
            f"{path}.{j}", "duplicate",
            f"Duplicate {label} IPv4 address {addr}",
        )
        seen.add(addr)


def _check_telemetry_credential(
    v: Validation,
    reference: str | None,
    event_id: UUID,
    path: str,
    *,
    required: bool,
    reason: str,
) -> None:
    if reference is None:
        if required:
            v.error(path, "telemetry_credential_required", reason)
        return
    prefix, _, rest = reference.partition(":")
    scope, _, opaque = rest.partition(":")
    try:
        scoped_event = UUID(scope)
    except ValueError:
        scoped_event = None
    v.require(
        prefix == "credref" and bool(opaque) and scoped_event == event_id,
        path, "telemetry_credential_event_mismatch",
        "Telemetry credential reference must belong to this event",
    )


def _check_telemetry(
    v: Validation,
    entry: EventDeviceAssignment,
    path: str,
    event_id: UUID,
) -> None:
    telemetry = entry.telemetry
    if telemetry is None:
        return
    if telemetry.snmp is not None:
        snmp = telemetry.snmp
        _check_telemetry_ips(
            v, snmp.trap_hosts, f"{path}.telemetry.snmp.trap_hosts", "SNMP trap host",
        )
        if snmp.enabled:
            v.require(
                bool(snmp.group_name),
                f"{path}.telemetry.snmp.group_name", "telemetry_snmp_group_required",
                "SNMPv3 group_name is required when SNMP is enabled",
            )
            v.require(
                bool(snmp.username),
                f"{path}.telemetry.snmp.username", "telemetry_snmp_username_required",
                "SNMPv3 username is required when SNMP is enabled",
            )
        _check_telemetry_credential(
            v, snmp.credential_reference, event_id,
            f"{path}.telemetry.snmp.credential_reference",
            required=snmp.enabled,
            reason="SNMPv3 credential reference is required when SNMP is enabled",
        )
    if telemetry.syslog is not None:
        _check_telemetry_ips(
            v, telemetry.syslog.servers,
            f"{path}.telemetry.syslog.servers", "Syslog server",
        )
    if telemetry.ntp is not None:
        ntp = telemetry.ntp
        _check_telemetry_ips(
            v, ntp.servers, f"{path}.telemetry.ntp.servers", "NTP server",
        )
        _check_telemetry_credential(
            v, ntp.credential_reference, event_id,
            f"{path}.telemetry.ntp.credential_reference",
            required=ntp.authentication_required,
            reason="NTP credential reference is required when authentication is enabled",
        )


def check_port(v: Validation, settings: PortSettings, path: str, vlans: Mapping[int, Vlan]) -> None:
    access = settings.access_vlan
    native = settings.native_vlan
    allowed = settings.allowed_vlans
    if settings.mode == "access":
        valid = access is not None and native is None and not allowed and settings.address is None
    elif settings.mode == "trunk":
        valid = access is None and bool(allowed) and settings.address is None
        valid = valid and (native is None or native in allowed)
    else:
        valid = access is None and native is None and not allowed
    v.require(valid, path, "port_mode", "VLAN and address fields must match the port mode")
    v.require(len(allowed) == len(set(allowed)), path, "duplicate", "Repeated allowed VLAN")
    for vlan in (access, native, *allowed):
        if vlan is not None:
            v.require(vlan in vlans, path, "vlan_reference", f"Unknown VLAN {vlan}")


def check_port_intent(
    v: Validation, settings: PortSettings, path: str, *, aggregate: bool,
) -> None:
    half_speed = (
        settings.speed if settings.duplex == "half" and isinstance(settings.speed, int) else 0
    )
    for field in ("speed", "duplex", "poe_mode"):
        if getattr(settings, field) is None:
            continue
        if aggregate:
            v.error(f"{path}.{field}", "port_physical_only",
                    "Apply media or power settings to physical interfaces")
        elif field == "duplex" and half_speed > MAX_HALF_DUPLEX_SPEED_MBPS:
            v.error(f"{path}.duplex", "port_speed_duplex",
                    "Half duplex is incompatible with fixed speeds above 1000 Mbps")
        elif field == "duplex" and half_speed == MAX_HALF_DUPLEX_SPEED_MBPS:
            v.warning(f"{path}.duplex", "port_gigabit_half_unverified",
                      "Verify 1000 Mbps half duplex on the exact interface and media")
        else:
            v.warning(f"{path}.{field}", "port_setting_unverified",
                      "Verify the requested setting on the actual interface and media")

    for field in ("portfast", "bpdu_guard"):
        if getattr(settings, field) is None:
            continue
        if settings.mode == "routed":
            v.error(f"{path}.{field}", "port_layer2_only",
                    "An explicit spanning-tree setting requires a Layer 2 port")
        elif field == "portfast" and (
            (settings.portfast == "edge" and settings.mode != "access")
            or (settings.portfast == "edge-trunk" and settings.mode != "trunk")
        ):
            v.error(f"{path}.{field}", "portfast_mode",
                    "Match the PortFast edge setting to access or trunk mode")
        else:
            v.warning(f"{path}.{field}", "port_setting_unverified",
                      "Verify spanning-tree support and edge role on the actual interface")


def check_member_intent(
    v: Validation, settings: PortSettings, members: list[tuple[int, PortSettings]], path: str,
) -> None:
    # Auto and unset leave negotiation open. Fixed intent must share one speed/duplex pair.
    fixed_speeds = {member.speed for _, member in members if isinstance(member.speed, int)}
    fixed_duplexes = {member.duplex for _, member in members if member.duplex in ("full", "half")}
    speed = next(iter(fixed_speeds)) if len(fixed_speeds) == 1 else None
    joint_conflict = (
        speed is not None and speed > MAX_HALF_DUPLEX_SPEED_MBPS and fixed_duplexes == {"half"}
    )
    for field, fixed in (("speed", fixed_speeds), ("duplex", fixed_duplexes)):
        if len(fixed) > 1:
            for index, member in members:
                if getattr(member, field) in fixed:
                    v.error(f"physical_interfaces.{index}.settings.{field}",
                            f"port_channel_{field}_conflict",
                            f"Members of {path} have conflicting fixed {field} settings")
        elif joint_conflict:
            for index, member in members:
                # A same-port contradiction already has an error from check_port_intent.
                local_conflict = member.speed == speed and member.duplex == "half"
                if getattr(member, field) in fixed and not local_conflict:
                    v.error(f"physical_interfaces.{index}.settings.{field}",
                            "port_channel_speed_duplex_conflict",
                            f"Members of {path} cannot share {speed} Mbps and half duplex")
        elif fixed and any(getattr(member, field) in (None, "auto") for _, member in members):
            v.warning(f"{path}.member_ids", f"port_channel_{field}_unverified",
                      f"Verify member {field} with both fixed and negotiated or default settings")

    for field in ("portfast", "bpdu_guard"):
        stp_values = {getattr(member, field) for _, member in members}
        stp_values.add(getattr(settings, field))
        stp_values.discard(None)
        if len(stp_values) > 1:
            v.error(f"{path}.settings.{field}", "port_channel_stp_conflict",
                    f"Port-Channel and members must agree on explicit {field} intent")


def check_linked_channels(v: Validation, channel_by_port: dict[UUID, int]) -> None:
    """Check negotiation only where planned links identify both aggregates."""
    channels = v.plan.port_channels
    checked: set[tuple[int, int]] = set()
    for link in v.plan.links:
        left, right = (channel_by_port.get(port) for port in link.endpoints)
        if left is None or right is None or left == right:
            continue
        pair = (min(left, right), max(left, right))
        if pair in checked:
            continue
        checked.add(pair)
        modes = {channels[left].lacp, channels[right].lacp}
        if modes == {"passive"}:
            message = "Both linked Port-Channels use passive LACP, so neither starts negotiation"
        elif "static" in modes and len(modes) > 1:
            message = "Linked Port-Channels must both use static aggregation or both use LACP"
        else:
            continue
        for index in pair:
            v.error(f"port_channels.{index}.lacp", "port_channel_peer_lacp", message)


def check_inventory(v: Validation) -> None:
    p = v.plan
    devices = v.index("physical_devices", p.physical_devices, lambda x: x.id)
    serials: set[tuple[str, str]] = set()
    for i, asset in enumerate(p.physical_devices):
        path = f"physical_devices.{i}.verified_serial"
        if asset.verified_serial is None:
            v.warning(path, "hardware_identity_unknown", "Chassis identity awaits preflight")
        else:
            identity = (asset.vendor, asset.verified_serial)
            v.require(identity not in serials, path, "duplicate", "Duplicate vendor and serial")
            serials.add(identity)
    assignments = v.index("assignments", p.assignments, lambda x: x.id)
    v.index("assignments", p.assignments, lambda x: x.hostname.casefold())
    seen_management_ips: set[object] = set()
    for i, entry in enumerate(p.assignments):
        if entry.management_ip is None:
            continue
        if entry.management_ip in seen_management_ips:
            v.error(f"assignments.{i}", "duplicate", f"Duplicate value {entry.management_ip}")
        seen_management_ips.add(entry.management_ip)
    vlans = {x.id: x for x in p.vlans}
    stacks: dict[UUID, dict[int, UUID]] = {}
    used_chassis: dict[UUID, UUID] = {}
    for i, entry in enumerate(p.assignments):
        path = f"assignments.{i}"
        chassis = entry.physical_device_id
        if chassis:
            v.require(chassis in devices, f"{path}.physical_device_id",
                      "reference", "Unknown chassis")
            owner = used_chassis.setdefault(chassis, entry.id)
            v.require(owner == entry.id, path, "duplicate", "Chassis is already assigned")
        if entry.software:
            v.index(f"{path}.software.capabilities", entry.software.capabilities,
                    lambda x: x.capability)
        _check_telemetry(v, entry, path, p.event_id)
    v.index("stacks", p.stacks, lambda x: x.assignment_id)
    for i, stack in enumerate(p.stacks):
        path = f"stacks.{i}"
        assignment = assignments.get(stack.assignment_id)
        v.require(assignment, path, "reference", "Stack assignment is missing")
        v.require(stack.members, f"{path}.members", "stack_members", "Stack has no members")
        v.index(f"{path}.members", stack.members, lambda x: x.number)
        v.index(f"{path}.members", stack.members, lambda x: x.physical_device_id)
        members = {x.number: x.physical_device_id for x in stack.members}
        stacks[stack.assignment_id] = members
        if assignment and assignment.physical_device_id:
            v.require(assignment.physical_device_id in members.values(), path, "stack_chassis",
                      "The assignment chassis must be a member of the Stack")
        for j, member in enumerate(stack.members):
            chassis = member.physical_device_id
            owner = used_chassis.setdefault(chassis, stack.assignment_id)
            v.require(chassis in devices and owner == stack.assignment_id,
                      f"{path}.members.{j}", "stack_chassis", "Invalid or already assigned chassis")
    ports = v.index("physical_interfaces", p.physical_interfaces, lambda x: x.id)
    port_indices = {port.id: i for i, port in enumerate(p.physical_interfaces)}
    logical = v.index("logical_interfaces", p.logical_interfaces, lambda x: x.id)
    interfaces: tuple[PhysicalInterface | LogicalInterface, ...] = (
        *p.physical_interfaces, *p.logical_interfaces,
    )
    v.index("interfaces", interfaces, lambda x: x.id)
    v.index("interfaces", interfaces, lambda x: (x.assignment_id, x.name.casefold()))
    for i, port in enumerate(p.physical_interfaces):
        path = f"physical_interfaces.{i}"
        assignment = assignments.get(port.assignment_id)
        stack_members = stacks.get(port.assignment_id)
        v.require(assignment and port.physical_device_id in devices, path, "reference",
                  "Port requires an existing assignment and chassis")
        if stack_members is not None:
            parsed = STACK_PORT.fullmatch(port.name)
            v.require(port.stack_member is not None
                      and stack_members.get(port.stack_member) == port.physical_device_id
                      and parsed and int(parsed[1]) == port.stack_member,
                      f"{path}.stack_member", "stack_port", "Port name must match Stack chassis")
        else:
            v.require(port.stack_member is None and assignment
                      and assignment.physical_device_id == port.physical_device_id,
                      f"{path}.physical_device_id", "port_chassis",
                      "Port must belong to its chassis")
        check_port(v, port.settings, f"{path}.settings", vlans)
        check_port_intent(v, port.settings, f"{path}.settings", aggregate=False)
        if port.capability_status != "verified":
            v.warning(f"{path}.capability_status", "port_capability_unverified",
                      "Check the expected port and its capabilities during preflight")
    for i, interface in enumerate(p.logical_interfaces):
        path = f"logical_interfaces.{i}"
        v.require(interface.assignment_id in assignments, path, "reference", "Unknown assignment")
        if interface.kind == "svi":
            v.require(interface.vlan in vlans and interface.address is not None, path, "svi",
                      "SVI requires an existing VLAN and an IPv4 interface address")
        else:
            v.require(interface.vlan is None, path, "svi", "Only an SVI declares its VLAN here")
    channels = v.index("port_channels", p.port_channels, lambda x: x.interface_id)
    member_owner: set[UUID] = set()
    channel_by_port: dict[UUID, int] = {}
    numbers: set[tuple[UUID, int]] = set()
    for i, channel in enumerate(p.port_channels):
        path = f"port_channels.{i}"
        aggregate = logical.get(channel.interface_id)
        v.require(aggregate and aggregate.kind == "port-channel", path, "port_channel_interface",
                  "Port-Channel requires a matching logical interface")
        if aggregate:
            key = (aggregate.assignment_id, channel.number)
            v.require(key not in numbers, f"{path}.number", "duplicate", "Repeated channel number")
            numbers.add(key)
            v.require(aggregate.address is None, path, "port_channel_address",
                      "Set the aggregate address in its port settings")
        check_port(v, channel.settings, f"{path}.settings", vlans)
        check_port_intent(v, channel.settings, f"{path}.settings", aggregate=True)
        v.require(channel.member_ids, f"{path}.member_ids", "empty", "Port-Channel needs members")
        member_settings: list[tuple[int, PortSettings]] = []
        for j, port_id in enumerate(channel.member_ids):
            member_port = ports.get(port_id)
            v.require(member_port and aggregate
                      and member_port.assignment_id == aggregate.assignment_id
                      and member_port.settings.mode == channel.settings.mode
                      and member_port.settings.access_vlan == channel.settings.access_vlan
                      and member_port.settings.native_vlan == channel.settings.native_vlan
                      and set(member_port.settings.allowed_vlans)
                      == set(channel.settings.allowed_vlans)
                      and member_port.settings.address is None,
                      f"{path}.member_ids.{j}", "port_channel_member",
                      "Member must share the assignment and aggregate settings")
            v.require(port_id not in member_owner, f"{path}.member_ids.{j}", "duplicate",
                      "Physical port may join only one aggregate")
            member_owner.add(port_id)
            if member_port and aggregate and member_port.assignment_id == aggregate.assignment_id:
                channel_by_port.setdefault(port_id, i)
                member_settings.append((port_indices[port_id], member_port.settings))
        check_member_intent(v, channel.settings, member_settings, path)
    check_linked_channels(v, channel_by_port)
    for i, interface in enumerate(p.logical_interfaces):
        if interface.kind == "port-channel":
            v.require(interface.id in channels, f"logical_interfaces.{i}", "port_channel_interface",
                      "Logical Port-Channel requires an aggregate record")
    v.index("links", p.links, lambda x: x.id)
    linked_ports: set[UUID] = set()
    for i, link in enumerate(p.links):
        first, second = link.endpoints
        a, b = ports.get(first), ports.get(second)
        v.require(first != second and a and b and a.assignment_id != b.assignment_id,
                  f"links.{i}.endpoints", "topology_endpoints",
                  "A link connects two physical ports on different assignments")
        for j, endpoint in enumerate(link.endpoints):
            v.require(endpoint not in linked_ports, f"links.{i}.endpoints.{j}", "duplicate",
                      "A physical port has only one link")
            linked_ports.add(endpoint)
