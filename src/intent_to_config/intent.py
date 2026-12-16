"""Canonical vendor-neutral intent model (Plan v2 section 4).

Strict by default: unknown fields are rejected, never silently ignored.
Secrets are typed references only; plaintext credentials have no field to
live in, and the compiler additionally scans raw input for them.
"""

from __future__ import annotations

import ipaddress
import re
from enum import Enum
from typing import Annotated, Literal, Union

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

INTENT_SCHEMA_VERSION = "1.0"


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


# --- ownership + reconciliation (Plan v2 section 2) -------------------------

class ReconciliationMode(str, Enum):
    MERGED = "merged"          # declared changes, preserve unmanaged state
    REPLACED = "replaced"      # replace the owned resource
    OVERRIDDEN = "overridden"  # managed scope is authoritative
    DELETED = "deleted"        # remove the owned resource


class FieldSemantics(str, Enum):
    REPLACE = "replace"
    ADDITIVE = "additive"
    MERGE_LIST = "merge-list"
    DELETE_ABSENT = "delete-absent"


class ReferenceAction(str, Enum):
    REFERENCE = "reference"  # use it, do not own it
    PRESERVE = "preserve"    # leave it exactly as it is


class ManagedResource(StrictModel):
    """One resource (or field set) this intent owns, and how to reconcile it.

    resource_id is a canonical path such as ``interfaces.eth1`` or
    ``vlans.100``. ``fields`` declares field-partial ownership: when set,
    only those fields are owned. When omitted, the whole resource is
    owned -- unless ``field_semantics`` names specific fields, which is
    also treated as field-partial for destructive modes (fail closed:
    the scope named specific fields, so a whole-resource reset would
    destroy configuration outside the declared scope; see ADR 0002).
    Declaring ``fields`` covering every configurable field of the
    resource is explicit whole-resource ownership.
    field_semantics overrides per field, e.g.
    ``{"allowed_vlans": "replace"}`` for trunk lists that replace rather
    than add on several platforms.
    """

    resource_id: str = Field(min_length=1)
    mode: ReconciliationMode = ReconciliationMode.MERGED
    fields: list[str] | None = None
    field_semantics: dict[str, FieldSemantics] = Field(default_factory=dict)

    @field_validator("fields")
    @classmethod
    def _fields_nonempty_unique(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        if not value:
            raise ValueError(
                "fields must be omitted for whole-resource ownership or "
                "name at least one owned field")
        if len(set(value)) != len(value):
            raise ValueError("fields must not contain duplicates")
        return sorted(value)  # set semantics: canonical order

    def declared_fields(self) -> set[str]:
        """Specific fields this scope entry names, via either mechanism."""
        return set(self.fields or []) | set(self.field_semantics)

    def is_field_partial(self, whole_resource_fields: set[str]) -> bool:
        """True when scope names specific fields short of the whole resource."""
        if self.fields is not None and set(self.fields) >= whole_resource_fields:
            return False  # explicit whole-resource ownership
        return bool(self.declared_fields())


class ManagedScope(StrictModel):
    resources: list[ManagedResource] = Field(default_factory=list)


class ExternalReference(StrictModel):
    """An object that exists on the device but is NOT owned by this intent."""

    id: str = Field(min_length=1)
    kind: str = Field(min_length=1, description="e.g. vrf, vlan, prefix-list")
    action: ReferenceAction = ReferenceAction.REFERENCE
    native_name: str | None = None


# --- target + metadata -------------------------------------------------------

class TargetProfile(StrictModel):
    """Capability key: vendor/os/version/platform/persona (Plan v2 section 5)."""

    vendor: str = Field(min_length=1)
    os_family: str = Field(min_length=1)
    version_range: str | None = None
    platform_profile: str | None = None
    persona: str | None = None


class Metadata(StrictModel):
    name: str = Field(min_length=1)
    description: str | None = None
    labels: dict[str, str] = Field(default_factory=dict)


# --- secrets: references only ------------------------------------------------

class SecretFormat(str, Enum):
    PLAINTEXT_AT_APPLY = "plaintext_at_apply"
    IOS_TYPE_9 = "ios_type_9"
    JUNOS_DOLLAR_9 = "junos_dollar_9"
    VENDOR_HASH = "vendor_hash"


class SecretReference(StrictModel):
    """Typed pointer to a secret. The compiler never resolves it."""

    ref: str = Field(pattern=r"^[a-z][a-z0-9+.-]*://\S+$",
                     description="e.g. vault://network/aaa/primary")
    required_format: SecretFormat = SecretFormat.PLAINTEXT_AT_APPLY


# --- P1 domains ---------------------------------------------------------------

class LocalUser(StrictModel):
    name: str = Field(min_length=1)
    privilege: int | None = Field(default=None, ge=0, le=15)
    secret_ref: SecretReference | None = None


class AaaAuthMethod(str, Enum):
    LOCAL = "local"
    TACACS = "tacacs"
    RADIUS = "radius"


class AaaConfig(StrictModel):
    """AAA skeleton (full AAA depth is P3). Renderers must keep a local
    fallback or flag self-lockout risk (Plan v2 section 7)."""

    enabled: bool = True
    authentication_login: AaaAuthMethod = AaaAuthMethod.LOCAL
    authorization_exec: bool = False


class SystemConfig(StrictModel):
    hostname: str | None = None
    domain_name: str | None = None
    dns_servers: list[str] = Field(default_factory=list)
    ntp_servers: list[str] = Field(default_factory=list)
    syslog_servers: list[str] = Field(default_factory=list)
    snmp_community_ref: SecretReference | None = None
    users: list[LocalUser] = Field(default_factory=list)
    aaa: AaaConfig | None = None

    @field_validator("dns_servers", "ntp_servers", "syslog_servers")
    @classmethod
    def _valid_ips(cls, values: list[str]) -> list[str]:
        for v in values:
            ipaddress.ip_address(v)
        return values


class InterfaceType(str, Enum):
    PHYSICAL = "physical"
    SUBINTERFACE = "subinterface"
    SVI = "svi"
    LAG = "lag"
    LOOPBACK = "loopback"
    TUNNEL = "tunnel"
    MANAGEMENT = "management"


class InterfaceMode(str, Enum):
    ACCESS = "access"
    TRUNK = "trunk"
    ROUTED = "routed"


class InterfaceRole(str, Enum):
    """Operator-declared role, for self-lockout/danger analysis only.

    No renderer emits config from role, and no heuristic infers it from
    descriptions or names: if it is not declared, it is unknown.
    """

    MANAGEMENT = "management"
    UPLINK = "uplink"
    ACCESS = "access"


class MtuKind(str, Enum):
    L2_FRAME = "l2_frame"   # whole frame incl. headers
    IP_MTU = "ip_mtu"       # IP payload MTU; NOT interchangeable with l2_frame


class Mtu(StrictModel):
    value: int = Field(ge=64, le=65535)
    kind: MtuKind


class EncapsulationAction(str, Enum):
    NONE = "none"
    PUSH = "push"
    POP = "pop"
    SWAP = "swap"


class Encapsulation(StrictModel):
    vlan_id: int = Field(ge=1, le=4094)
    action: EncapsulationAction = EncapsulationAction.NONE


class StormControlAction(str, Enum):
    NONE = "none"
    SHUTDOWN = "shutdown"
    TRAP = "trap"


class StormControl(StrictModel):
    """Per-interface storm-control levels, percent of bandwidth (0-100)."""

    broadcast_level_percent: float | None = Field(default=None, ge=0, le=100)
    multicast_level_percent: float | None = Field(default=None, ge=0, le=100)
    unicast_level_percent: float | None = Field(default=None, ge=0, le=100)
    action: StormControlAction = StormControlAction.NONE

    @model_validator(mode="after")
    def _needs_a_level(self) -> "StormControl":
        if all(v is None for v in (self.broadcast_level_percent,
                                   self.multicast_level_percent,
                                   self.unicast_level_percent)):
            raise ValueError("storm_control needs at least one level")
        return self


def _valid_cidrs(values: list[str], version: int) -> list[str]:
    for v in values:
        iface = ipaddress.ip_interface(v)
        if iface.version != version:
            raise ValueError(f"{v} is not an IPv{version} address/prefix")
    return values


class Interface(StrictModel):
    """Canonical resource identity: stable id + optional vendor-native name."""

    id: str = Field(min_length=1)
    native_name: str | None = None
    type: InterfaceType = InterfaceType.PHYSICAL
    parent_id: str | None = None
    description: str | None = None
    enabled: bool = True
    management: bool = False
    role: InterfaceRole | None = None
    mode: InterfaceMode | None = None
    access_vlan: int | None = Field(default=None, ge=1, le=4094)
    allowed_vlans: list[int] = Field(default_factory=list)
    native_vlan: int | None = Field(default=None, ge=1, le=4094)
    ipv4_addresses: list[str] = Field(default_factory=list)
    ipv6_addresses: list[str] = Field(default_factory=list)
    vrf_id: str | None = None
    lag_id: str | None = None
    mtu: Mtu | None = None
    encapsulation: Encapsulation | None = None
    # L2 security bundle, per-interface parts (Plan v2 P1, pulled forward).
    storm_control: StormControl | None = None
    stp_portfast: bool | None = None
    stp_root_guard: bool | None = None
    stp_bpdu_guard: bool | None = None
    stp_bpdu_filter: bool | None = None

    @field_validator("allowed_vlans")
    @classmethod
    def _vlan_range(cls, values: list[int]) -> list[int]:
        for v in values:
            if not 1 <= v <= 4094:
                raise ValueError(f"VLAN id {v} out of range 1-4094")
        return sorted(set(values))  # set semantics: canonical order

    @field_validator("ipv4_addresses")
    @classmethod
    def _v4(cls, values: list[str]) -> list[str]:
        return _valid_cidrs(values, 4)

    @field_validator("ipv6_addresses")
    @classmethod
    def _v6(cls, values: list[str]) -> list[str]:
        return _valid_cidrs(values, 6)

    @model_validator(mode="after")
    def _mode_fields_consistent(self) -> "Interface":
        """Trunk/access/routed fields are mutually exclusive, loudly.

        ``allowed_vlans``/``native_vlan`` belong to a trunk uplink
        (physical/LAG port carrying VLANs between switches);
        ``access_vlan`` to an access port; an SVI routes one VLAN and
        binds via ``vlans[].svi_interface_id`` — it never carries
        trunk/access fields. IP addresses belong to routed interfaces.
        """
        l2_types = (InterfaceType.PHYSICAL, InterfaceType.LAG)
        if self.allowed_vlans or self.native_vlan is not None:
            if self.mode is not InterfaceMode.TRUNK:
                raise ValueError(
                    "conflicting_fields: allowed_vlans/native_vlan are "
                    "trunk fields; set mode: trunk on the uplink "
                    "interface (an SVI binds via "
                    "vlans[].svi_interface_id, it does not allow VLANs)")
            if self.type not in l2_types:
                raise ValueError(
                    "conflicting_fields: trunk allowed_vlans/native_vlan "
                    f"only on physical/lag interfaces, not {self.type.value}")
        if self.access_vlan is not None:
            if self.mode is not InterfaceMode.ACCESS:
                raise ValueError(
                    "conflicting_fields: access_vlan is an access-port "
                    "field; set mode: access (trunk uses allowed_vlans)")
            if self.type not in l2_types:
                raise ValueError(
                    "conflicting_fields: access_vlan only on "
                    f"physical/lag interfaces, not {self.type.value}")
        if self.mode in (InterfaceMode.TRUNK, InterfaceMode.ACCESS):
            if self.type not in l2_types:
                raise ValueError(
                    f"conflicting_fields: mode {self.mode.value} only on "
                    f"physical/lag interfaces, not {self.type.value} "
                    "(SVI/management/loopback are routed)")
            if self.ipv4_addresses or self.ipv6_addresses:
                raise ValueError(
                    f"conflicting_fields: {self.mode.value} interface "
                    "cannot carry ipv4/ipv6 addresses; addresses belong "
                    "on a routed interface or the SVI "
                    "(vlans[].svi_interface_id)")
        if self.type is InterfaceType.SVI and self.mode not in (
                None, InterfaceMode.ROUTED):
            raise ValueError(
                "conflicting_fields: svi interface mode must be routed "
                "(or omitted); trunk/access belong to the physical uplink")
        return self


class Vlan(StrictModel):
    id: int = Field(ge=1, le=4094)
    name: str | None = None
    svi_interface_id: str | None = None


class LacpMode(str, Enum):
    ACTIVE = "active"
    PASSIVE = "passive"
    ON = "on"


class Lag(StrictModel):
    id: str = Field(min_length=1)
    native_name: str | None = None
    member_interface_ids: list[str] = Field(default_factory=list)
    lacp_mode: LacpMode = LacpMode.ACTIVE


class Vrf(StrictModel):
    id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    route_distinguisher: str | None = None
    description: str | None = None


class StaticRoute(StrictModel):
    id: str = Field(min_length=1)
    prefix: str
    next_hop: str | None = None
    interface_id: str | None = None
    vrf_id: str | None = None
    distance: int | None = Field(default=None, ge=1, le=255)

    @field_validator("prefix")
    @classmethod
    def _prefix(cls, value: str) -> str:
        ipaddress.ip_network(value, strict=False)
        return value

    @field_validator("next_hop")
    @classmethod
    def _next_hop(cls, value: str | None) -> str | None:
        if value is not None:
            ipaddress.ip_address(value)
        return value

    @model_validator(mode="after")
    def _needs_egress(self) -> "StaticRoute":
        if self.next_hop is None and self.interface_id is None:
            raise ValueError("static route needs next_hop or interface_id")
        return self


# --- L2 security bundle (P1, pulled forward: trunk rendering is not
# declared generated without STP/DHCP-snooping/DAI/storm-control) -----------

class StpMode(str, Enum):
    RAPID_PVST = "rapid_pvst"
    PVST = "pvst"
    MST = "mst"


class StpConfig(StrictModel):
    enabled: bool = True
    mode: StpMode | None = None
    priority: int | None = Field(default=None, ge=0, le=61440)
    priority_vlans: list[int] = Field(default_factory=list)
    portfast_default: bool | None = None
    bpdu_guard_default: bool | None = None
    bpdu_filter_default: bool | None = None

    @field_validator("priority")
    @classmethod
    def _priority_step(cls, value: int | None) -> int | None:
        if value is not None and value % 4096 != 0:
            raise ValueError("STP priority must be a multiple of 4096")
        return value

    @field_validator("priority_vlans")
    @classmethod
    def _priority_vlan_range(cls, values: list[int]) -> list[int]:
        for v in values:
            if not 1 <= v <= 4094:
                raise ValueError(f"VLAN id {v} out of range 1-4094")
        return sorted(set(values))


def _vlan_id_list(values: list[int]) -> list[int]:
    for v in values:
        if not 1 <= v <= 4094:
            raise ValueError(f"VLAN id {v} out of range 1-4094")
    return sorted(set(values))


class DhcpSnoopingConfig(StrictModel):
    enabled: bool = True
    vlans: list[int] = Field(default_factory=list)
    trusted_interface_ids: list[str] = Field(default_factory=list)

    @field_validator("vlans")
    @classmethod
    def _vlans(cls, values: list[int]) -> list[int]:
        return _vlan_id_list(values)


class DaiValidate(str, Enum):
    SRC_MAC = "src_mac"
    DST_MAC = "dst_mac"
    IP = "ip"


class ArpInspectionConfig(StrictModel):
    """Dynamic ARP Inspection."""

    enabled: bool = True
    vlans: list[int] = Field(default_factory=list)
    trusted_interface_ids: list[str] = Field(default_factory=list)
    validate_checks: list[DaiValidate] = Field(default_factory=list)

    @field_validator("vlans")
    @classmethod
    def _vlans(cls, values: list[int]) -> list[int]:
        return _vlan_id_list(values)


class CoppConfig(StrictModel):
    """Control-plane policing skeleton: attach an externally-defined
    policy-map by name. Class-map/policy-map authoring is not modeled yet;
    renderers declare this partial and refuse enabled-without-policy."""

    enabled: bool = True
    policy_name: str | None = None


# --- policy kinds: discriminated-union skeleton (full models later phases) ---

class _PolicyBase(StrictModel):
    id: str = Field(min_length=1)
    description: str | None = None


class L3L4Filter(_PolicyBase):
    kind: Literal["l3l4_filter"] = "l3l4_filter"
    default_action: Literal["permit", "deny"] = "deny"


class SecurityPolicy(_PolicyBase):
    kind: Literal["security_policy"] = "security_policy"
    zones: list[str] = Field(default_factory=list)
    default_action: Literal["permit", "deny"] = "deny"


class NatPolicy(_PolicyBase):
    kind: Literal["nat_policy"] = "nat_policy"
    nat_type: Literal["source", "destination", "twice"] = "source"


class RoutingPolicy(_PolicyBase):
    kind: Literal["routing_policy"] = "routing_policy"
    # Explicit default is mandatory: e.g. IOS-XR eBGP with no policy drops
    # everything, so "no default stated" must never be representable.
    default_action: Literal["permit", "deny"]


Policy = Annotated[
    Union[L3L4Filter, SecurityPolicy, NatPolicy, RoutingPolicy],
    Field(discriminator="kind"),
]


# --- document -----------------------------------------------------------------

_EXTENSION_KEY = re.compile(r"^[a-z0-9_-]+\.[a-z0-9_.-]+$")


class IntentDocument(StrictModel):
    intent_version: Literal["1.0"] = INTENT_SCHEMA_VERSION  # type: ignore[assignment]
    metadata: Metadata
    target: TargetProfile
    scope: ManagedScope = Field(default_factory=ManagedScope)
    external_references: list[ExternalReference] = Field(default_factory=list)
    system: SystemConfig | None = None
    interfaces: list[Interface] = Field(default_factory=list)
    vlans: list[Vlan] = Field(default_factory=list)
    lags: list[Lag] = Field(default_factory=list)
    vrfs: list[Vrf] = Field(default_factory=list)
    static_routes: list[StaticRoute] = Field(default_factory=list)
    stp: StpConfig | None = None
    dhcp_snooping: DhcpSnoopingConfig | None = None
    arp_inspection: ArpInspectionConfig | None = None
    copp: CoppConfig | None = None
    policies: list[Policy] = Field(default_factory=list)
    # Namespaced vendor extensions: never silently portable intent.
    extensions: dict[str, dict] = Field(default_factory=dict)

    @field_validator("extensions")
    @classmethod
    def _namespaced(cls, value: dict[str, dict]) -> dict[str, dict]:
        for key in value:
            if not _EXTENSION_KEY.match(key):
                raise ValueError(
                    f"extension key {key!r} must be namespaced like 'cisco.iosxe'")
        return value
