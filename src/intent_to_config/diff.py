"""M3: baseline diff + remove/rollback contracts (Plan v2 section 6).

Hand-rolled section parser for the subset this compiler generates
(IOS-XE/EOS CLI sections, Junos set-lines), evaluated against
hier_config/netutils: not adopted — a new dependency for a subset we
already model exactly would import parser assumptions we cannot audit
here, and coverage outside our generated subset must be UNKNOWN anyway,
never guessed. See docs/M3-DIFF.md for the evaluation record.

Safety invariants:
- Unparseable / incomplete / unsupported baseline => status UNKNOWN,
  no merge/removal lines. Unknown is never treated as an empty device.
- Baseline is caller-supplied, processed in memory, never persisted,
  and secret values are redacted from every output (diff, removal,
  unknown listings, errors). Secret-bearing lines are non-diffable:
  presence is compared, value equality is not claimed.
- Diff touches managed scope only. Unmanaged baseline sections/lines
  are listed (redacted) and preserved.
- ``base_config_hash`` (= ``baseline_state_hash``, algorithm versioned
  by ``hash_algorithm_version``; spec in docs/BASELINE-HASH.md) is
  computed over the UNREDACTED normalized baseline, so a secret-only
  change changes the hash. The digest itself contains no secret, but
  it is sensitive (an equality oracle over device state): this library
  never logs it, and callers must not log it or put it in URLs. It is
  a precondition the executor must recheck against a fresh capture
  before applying; it is not race protection by itself (this compiler
  never applies anything).
- Classification is three-way: known (P1 subset, comparable),
  recognized-unmanaged (real config outside the subset, preserved,
  never removed, does not make a baseline "known"), and unknown
  (listed, untouched). A baseline with non-noise lines but no known
  line is UNKNOWN with zero merge/removal — valid-but-unrecognized
  config is never treated as greenfield.
"""

from __future__ import annotations

import copy
import hashlib
import re
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from .artifact import (
    ApplyPlan,
    ArtifactType,
    ConfigurationArtifact,
    GuidanceStatus,
    Operation,
    Precondition,
    PreconditionKind,
    SafetyFinding,
    SafetySeverity,
    SafetyState,
)
from .compiler import validate_intent
from .errors import IntentValidationError, ValidationIssue
from .intent import IntentDocument, ReconciliationMode
from .render import RenderResult, compile_intent, default_registry
from .secrets import is_non_diffable_line, non_diffable_key, redact_config_line

DEFAULT_MAX_BASELINE_BYTES = 2_000_000

# Versioned baseline-hash contract (docs/BASELINE-HASH.md). Any change
# to normalization, context assignment or canonical serialization that
# can change a digest requires a new version; hashes across versions
# are incomparable and executors must refuse an unknown version.
BASELINE_HASH_ALGORITHM_VERSION = "baseline-hash/1"


class DiffStatus(str, Enum):
    OK = "ok"
    # Diff computed, but parts of the baseline are outside the parsed
    # subset; they are listed in unknown_* and were not touched.
    PARTIAL_UNKNOWN_SECTIONS = "partial_unknown_sections"
    # Baseline could not be established; no diff lines are emitted.
    UNKNOWN = "unknown"


class NonDiffableEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")
    key: str
    section: str
    line: str  # always redacted
    reason: str
    present_in_baseline: bool
    present_in_desired: bool


class DiffResult(RenderResult):
    status: DiffStatus = DiffStatus.UNKNOWN
    merge_lines: list[str] = Field(default_factory=list)
    removal_lines: list[str] = Field(default_factory=list)
    unchanged_count: int = 0
    unknown_sections: list[str] = Field(default_factory=list)
    unknown_lines: list[str] = Field(default_factory=list)
    preserved_unmanaged: list[str] = Field(default_factory=list)
    non_diffable: list[NonDiffableEntry] = Field(default_factory=list)
    # base_config_hash is the baseline_state_hash: SHA-256 over the
    # unredacted normalized baseline (docs/BASELINE-HASH.md). Sensitive:
    # return only to the authorized caller; never log or put in a URL.
    base_config_hash: str | None = None
    hash_algorithm_version: str = BASELINE_HASH_ALGORITHM_VERSION
    expected_base_config_hash: str | None = None
    hash_matches: bool | None = None
    issues: list[ValidationIssue] = Field(default_factory=list)

    @property
    def baseline_state_hash(self) -> str | None:
        """Alias for base_config_hash (the published contract name)."""
        return self.base_config_hash

    @property
    def is_empty(self) -> bool:
        return (self.status is not DiffStatus.UNKNOWN
                and not self.merge_lines and not self.removal_lines)


# --------------------------------------------------------------------------
# Normalization + parsing
# --------------------------------------------------------------------------

_NOISE_PATTERNS = [
    re.compile(r"^Building configuration\.\.\.$"),
    re.compile(r"^Current configuration\s*:\s*\d+\s*bytes$"),
    re.compile(r"^!.*(Last configuration change|NVRAM config last updated|"
               r"configuration last updated).*$", re.I),
    re.compile(r"^!.*\d{4}-\d{2}-\d{2}.*$"),          # timestamp comments
    re.compile(r"^\*\w{3}\s+\w{3}\s+\d+.*$"),          # syslog-style stamps
    re.compile(r"^end$"),
    re.compile(r"^!$"),
    re.compile(r"^#.*$"),                                   # Junos comment
    re.compile(r"^!.*$"),                                   # CLI comment/separator
]

_CLI_SECTION_HEADERS = [
    (re.compile(r"^interface\s+(\S+)$"), "interface"),
    (re.compile(r"^vlan\s+(\d+)$"), "vlan"),
    (re.compile(r"^vrf\s+(?:definition|instance)\s+(\S+)$"), "vrf"),
    (re.compile(r"^control-plane$"), "control-plane"),
]
# Section headers we recognize as real config but do not parse: listed
# as unknown sections, children consumed, never touched.
_CLI_UNKNOWN_HEADERS = re.compile(
    r"^(router\s+\S+|line\s+\S+|banner\s+\S+|class-map\b|policy-map\b|"
    r"(ip\s+)?access-list\b|crypto\b|key\s+chain\b|route-map\b|"
    r"prefix-list\b|ip\s+prefix-list\b|aaa\s+group\b|"
    r"ip\s+dhcp\s+pool\b|object-group\b|zone-pair\b|parameter-map\b)")

# Known CLI line prefixes: ONLY the P1 subset this compiler generates
# and can compare, plus close neighbours inside those domains. A line
# outside this set must never count as "known": a baseline made only of
# QoS/MPLS/BGP/OSPF/EVPN/HA config is valid-but-unrecognized and must
# return UNKNOWN with zero merge, never a greenfield full merge
# (M3-exit P0). Routing/QoS/HA lines (mpls, ospf, bgp, neighbor,
# network, redistribute, standby, vrrp, evpn, vxlan, ...) are therefore
# deliberately absent here; they classify unknown (or are consumed by
# an unknown section header such as router/policy-map/class-map).
_CLI_KNOWN_PREFIXES = (
    "description ", "switchport ", "no switchport", "ip address ",
    "ipv6 address ", "ip mtu ", "mtu ", "vrf forwarding ",
    "channel-group ", "no channel-group", "encapsulation ",
    "storm-control ", "spanning-tree ", "no spanning-tree",
    "ip dhcp snooping", "no ip dhcp snooping", "ip arp inspection",
    "no ip arp inspection", "shutdown", "no shutdown", "name ", "rd ",
    "address-family ", "exit-address-family", "hostname ",
    "ip domain name ", "dns domain ", "ip name-server ", "ntp server ",
    "logging host ", "logging ", "snmp-server ", "username ", "aaa ",
    "no aaa ", "ip routing", "ipv6 unicast-routing", "ip route ",
    "ipv6 route ", "no ip route ", "service-policy ",
    "no service-policy", "errdisable ", "default interface ",
    "no interface ", "no vlan ", "no vrf ", "ip domain-name ",
    "domain-name ", "enable secret", "enable password",
    "tacacs-server ", "radius-server ",
)

# Recognized-unmanaged CLI prefixes: real config outside the P1 subset
# that is preserved and listed, never compared or removed, and does NOT
# count toward known_line_count. Without this category every real IOS
# capture (version/service/clock/...) would report partial_unknown;
# with it, a baseline of only these lines is still UNKNOWN (no known
# line), while a mixed baseline diffs its managed scope cleanly.
_CLI_RECOGNIZED_PREFIXES = (
    "version ", "service ", "no service ", "boot ", "clock ",
    "ip ssh ", "ip http", "no ip http", "ip domain lookup",
    "no ip domain lookup", "cdp ", "no cdp", "lldp ", "no lldp",
    "vtp ", "ip default-gateway ", "management ", "transceiver ",
    "speed ", "duplex ", "negotiation ", "flowcontrol ", "lacp ",
    "port-channel ", "mac address-table ", "arp ", "ipv6 nd ",
    "ip helper-address ", "daemon ", "event-handler ",
)

_SINGLETON_KEYS_CLI = (
    "description", "switchport mode", "switchport access vlan",
    "switchport trunk allowed vlan", "switchport trunk native vlan",
    "switchport trunk encapsulation", "hostname", "ip domain name",
    "dns domain", "mtu", "ip mtu", "vrf forwarding", "channel-group",
    "encapsulation", "name", "rd", "shutdown-state", "switchport-state",
    "spanning-tree mode", "storm-control action", "ip address",
    "ipv6 address",
)
# Singleton keys where applying the new line does NOT replace the old
# on-device, so a changed value needs an explicit removal of the old.
_ADDITIVE_SINGLETON_KEYS = {"ip address", "ipv6 address"}


def _normalize_line(raw: str) -> str:
    """Whitespace only: strip + collapse runs outside double quotes.
    Meaningful content, ordering and defaults are never normalized."""
    line = raw.strip()
    parts = re.split(r'("[^"]*")', line)
    return "".join(p if p.startswith('"') else re.sub(r"\s+", " ", p)
                   for p in parts).strip()


def _is_noise(line: str) -> bool:
    return any(p.match(line) for p in _NOISE_PATTERNS)


class _Line:
    __slots__ = ("text", "key", "non_diffable", "secret_key")

    def __init__(self, text: str, key: str) -> None:
        self.text = text
        self.key = key
        self.non_diffable = is_non_diffable_line(text)
        self.secret_key = non_diffable_key(text) if self.non_diffable else ""

    @property
    def redacted(self) -> str:
        return redact_config_line(self.text)


class _Unit:
    """One section (or global category) with its attribute lines."""

    __slots__ = ("section_key", "header", "lines", "directives")

    def __init__(self, section_key: str, header: str | None) -> None:
        self.section_key = section_key
        self.header = header
        self.lines: list[_Line] = []
        self.directives: list[str] = []  # e.g. default interface / delete members


class _Parsed:
    def __init__(self) -> None:
        self.units: dict[str, _Unit] = {}
        self.unknown_sections: list[str] = []
        self.unknown_lines: list[str] = []
        # Recognized-unmanaged lines, redacted, for preserved listing.
        self.preserved_lines: list[str] = []
        self.known_line_count = 0
        self.recognized_line_count = 0
        self.unknown_line_count = 0
        self.non_noise_count = 0
        self.fatal: ValidationIssue | None = None
        # Baseline-hash input (docs/BASELINE-HASH.md): context ->
        # normalized UNREDACTED lines. Internal only; never serialized
        # or logged. Only its SHA-256 digest leaves the process, and
        # only to the authorized caller.
        self.hash_groups: dict[str, list[str]] = {}

    def unit(self, key: str, header: str | None) -> _Unit:
        if key not in self.units:
            self.units[key] = _Unit(key, header)
        return self.units[key]

    def hash_group(self, context: str) -> None:
        self.hash_groups.setdefault(context, [])

    def hash_record(self, context: str, line: str) -> None:
        self.hash_groups.setdefault(context, []).append(line)


def _cli_line_key(text: str) -> str:
    lowered = text.lower()
    if lowered in ("shutdown", "no shutdown"):
        return "shutdown-state"
    if lowered in ("switchport", "no switchport"):
        return "switchport-state"
    for prefix in _SINGLETON_KEYS_CLI:
        if lowered == prefix or lowered.startswith(prefix + " "):
            return prefix
    if lowered.startswith("ip route ") or lowered.startswith("ipv6 route "):
        tokens = lowered.split()
        # ip route [vrf X] <prefix> ... -> keyed by vrf+prefix
        idx = 2
        vrf = ""
        if len(tokens) > idx and tokens[idx] == "vrf":
            vrf = tokens[idx + 1] if len(tokens) > idx + 1 else ""
            idx += 2
        prefix = tokens[idx] if len(tokens) > idx else ""
        return f"route:{vrf}:{prefix}"
    if lowered.startswith("spanning-tree vlan ") and " priority " in lowered:
        return "spanning-tree vlan priority"
    if lowered.startswith("storm-control "):
        return " ".join(lowered.split()[:2])
    # Multi-valued lines key by full text: presence is the identity.
    return f"line:{lowered}"


def _cli_global_category(text: str) -> str:
    lowered = text.lower()
    for prefix, category in (
            ("hostname ", "global:system"), ("ip domain name ", "global:system"),
            ("dns domain ", "global:system"), ("ip name-server ", "global:system"),
            ("ntp server ", "global:system"), ("logging ", "global:system"),
            ("snmp-server ", "global:system"), ("username ", "global:system"),
            ("aaa ", "global:system"), ("no aaa ", "global:system"),
            ("enable secret", "global:system"),
            ("enable password", "global:system"),
            ("spanning-tree ", "global:stp"),
            ("no spanning-tree", "global:stp"),
            ("ip dhcp snooping", "global:dhcp_snooping"),
            ("no ip dhcp snooping", "global:dhcp_snooping"),
            ("ip arp inspection", "global:arp_inspection"),
            ("no ip arp inspection", "global:arp_inspection"),
            ("ip routing", "global:routing"),
            ("ipv6 unicast-routing", "global:routing"),
            ("errdisable ", "global:routing"),
            ("ip route ", "global:static_routes"),
            ("ipv6 route ", "global:static_routes")):
        if lowered.startswith(prefix):
            return category
    return "global:other"


def _parse_cli(text: str) -> _Parsed:
    parsed = _Parsed()
    raw_lines = text.split("\n")
    current: _Unit | None = None
    current_context: str | None = None
    in_unknown_section = False
    banner_delim: str | None = None
    banner_context: str | None = None
    last_was_header = False
    for raw in raw_lines:
        if banner_delim is not None:
            # Banner body: part of the unknown section. Recorded for
            # the baseline hash (unredacted, internal), never output.
            if banner_delim in raw:
                body = _normalize_line(raw.split(banner_delim, 1)[0])
                if body:
                    parsed.hash_record(banner_context or "unknown-section:banner",
                                       body)
                    parsed.unknown_line_count += 1
                banner_delim = None
                banner_context = None
            else:
                body = _normalize_line(raw)
                if body:
                    parsed.hash_record(banner_context or "unknown-section:banner",
                                       body)
                    parsed.unknown_line_count += 1
            continue
        line = _normalize_line(raw)
        if not line or _is_noise(line):
            if line == "!":
                current = None
                current_context = None
                in_unknown_section = False
                last_was_header = False
            continue
        parsed.non_noise_count += 1
        indented = raw[:1] in (" ", "\t")
        if line.count('"') % 2 == 1:
            parsed.fatal = ValidationIssue(
                code="baseline_incomplete", path="/baseline",
                message="baseline has an unterminated quoted string; "
                        "treating as truncated capture, not empty config")
            return parsed
        if not indented:
            banner = re.match(r"^banner\s+\S+\s+(\S)", line)
            if banner:
                delim = banner.group(1)
                rest = line[banner.end():]
                parsed.unknown_sections.append(redact_config_line(line))
                parsed.unknown_line_count += 1
                banner_context = f"unknown-section:{line}"
                parsed.hash_group(banner_context)
                if delim in rest:
                    body = _normalize_line(rest.split(delim, 1)[0])
                    if body:
                        parsed.hash_record(banner_context, body)
                    banner_context = None
                else:
                    banner_delim = delim
                current = None
                current_context = banner_context
                in_unknown_section = True
                last_was_header = False
                continue
            header_match = None
            for pattern, kind in _CLI_SECTION_HEADERS:
                header_match = pattern.match(line)
                if header_match:
                    name = header_match.group(1) if header_match.groups() else kind
                    current = parsed.unit(f"{kind}:{name}", line)
                    current_context = f"{kind}:{name}"
                    parsed.hash_group(current_context)
                    in_unknown_section = False
                    last_was_header = True
                    parsed.known_line_count += 1
                    break
            if header_match:
                continue
            if _CLI_UNKNOWN_HEADERS.match(line):
                parsed.unknown_sections.append(redact_config_line(line))
                parsed.unknown_line_count += 1
                current = None
                current_context = f"unknown-section:{line}"
                parsed.hash_group(current_context)
                in_unknown_section = True
                last_was_header = False
                continue
            # Global line.
            current = None
            current_context = None
            in_unknown_section = False
            last_was_header = False
            parsed.hash_record("global", line)
            if line.startswith("default interface "):
                name = line.split()[-1]
                parsed.unit(f"interface:{name}", f"interface {name}") \
                    .directives.append(line)
                parsed.known_line_count += 1
                continue
            if any(line.lower().startswith(p) for p in _CLI_KNOWN_PREFIXES):
                category = _cli_global_category(line)
                parsed.unit(category, None).lines.append(
                    _Line(line, _cli_line_key(line)))
                parsed.known_line_count += 1
            elif any(line.lower().startswith(p)
                     for p in _CLI_RECOGNIZED_PREFIXES):
                parsed.recognized_line_count += 1
                parsed.preserved_lines.append(
                    redact_config_line(f"global / {line}"))
            else:
                parsed.unknown_line_count += 1
                parsed.unknown_lines.append(redact_config_line(line))
            continue
        # Indented child line.
        last_was_header = False
        if in_unknown_section:
            # Consumed with its unknown section, never touched; still
            # part of device state, so it feeds the baseline hash.
            parsed.hash_record(current_context or "unknown-section:?",
                               line)
            parsed.unknown_line_count += 1
            continue
        if current is None:
            parsed.hash_record("orphan", line)
            parsed.unknown_line_count += 1
            parsed.unknown_lines.append(redact_config_line(line))
            continue
        parsed.hash_record(current_context or current.section_key, line)
        if any(line.lower().startswith(p) for p in _CLI_KNOWN_PREFIXES):
            current.lines.append(_Line(line, _cli_line_key(line)))
            parsed.known_line_count += 1
        elif any(line.lower().startswith(p)
                 for p in _CLI_RECOGNIZED_PREFIXES):
            # Preserved even under replaced/overridden scope: it is
            # not in unit.lines, so comparison can never remove it.
            parsed.recognized_line_count += 1
            parsed.preserved_lines.append(
                redact_config_line(f"{current.header} / {line}"))
        else:
            parsed.unknown_line_count += 1
            parsed.unknown_lines.append(
                redact_config_line(f"{current.header} / {line}"))
    if banner_delim is not None:
        parsed.fatal = ValidationIssue(
            code="baseline_incomplete", path="/baseline",
            message="baseline ends inside a banner block; truncated "
                    "capture, not empty config")
    elif last_was_header and raw_lines and not text.endswith(("\n", "!")):
        parsed.fatal = ValidationIssue(
            code="baseline_incomplete", path="/baseline",
            message="baseline ends at a section header with no body; "
                    "truncated capture, not empty config")
    elif "..." in [ln.strip() for ln in raw_lines]:
        parsed.fatal = ValidationIssue(
            code="baseline_incomplete", path="/baseline",
            message="baseline contains an explicit truncation marker")
    return parsed


_JUNOS_SECTION_PATTERNS = [
    (re.compile(r"^set interfaces (\S+)"), "interface"),
    (re.compile(r"^set vlans (\S+)"), "vlan-name"),
    (re.compile(r"^set routing-instances (\S+)"), "vrf"),
    (re.compile(r"^set routing-options static route (\S+)"), "route"),
    (re.compile(r"^set protocols rstp\b"), "global:stp"),
    (re.compile(r"^set protocols mstp\b"), "global:stp"),
    (re.compile(r"^set chassis aggregated-devices\b"), "global:lags"),
    (re.compile(r"^set forwarding-options storm-control-profiles (\S+)"),
     "storm-profile"),
    # Narrowed to the generated P1 system subset: a baseline of only
    # e.g. "set system services ssh" or "set protocols bgp ..." is
    # valid-but-unrecognized and must not count as known (M3-exit P0).
    (re.compile(r"^set system (host-name|domain-name|name-server|"
                r"ntp server|syslog host|authentication-order|"
                r"login user)\b"), "global:system"),
    (re.compile(r"^set snmp community\b"), "global:system"),
]


def _junos_line_key(text: str) -> str:
    tokens = text.split()
    lowered = text.lower()
    if "family ethernet-switching vlan members" in lowered:
        return "trunk-members"
    if "authentication-order" in lowered:
        return "authentication-order"  # ordered sequence, see compare
    if lowered.endswith(" disable") or " disable" in lowered:
        return f"disable:{tokens[2] if len(tokens) > 2 else ''}"
    # Singleton-ish leaf keys: drop the final value token for known leaves.
    for leaf in ("host-name", "domain-name", "description", "vlan-id",
                 "l3-interface", "interface-mode", "native-vlan-id",
                 "mtu", "instance-type", "route-distinguisher",
                 "bridge-priority", "access vlan"):
        if f" {leaf} " in lowered or lowered.endswith(f" {leaf}"):
            return "leaf:" + lowered.split(f" {leaf}")[0] + f" {leaf}"
    if "family inet address" in lowered or "family inet6 address" in lowered:
        return "address:" + lowered.rsplit(" address ", 1)[0]
    if "static route" in lowered:
        match = re.search(r"static route (\S+)", lowered)
        vrf = ""
        ri = re.match(r"set routing-instances (\S+)", lowered)
        if ri:
            vrf = ri.group(1)
        return f"route:{vrf}:{match.group(1) if match else ''}"
    return f"line:{lowered}"


def _parse_junos_set(text: str) -> _Parsed:
    parsed = _Parsed()
    for raw in text.split("\n"):
        line = _normalize_line(raw)
        if not line or _is_noise(line):
            continue
        parsed.non_noise_count += 1
        # Set-lines are fully qualified paths, so one hash context is
        # enough; ordering is normalized by sorting (BASELINE-HASH.md).
        parsed.hash_record("set", line)
        if line.count('"') % 2 == 1:
            parsed.fatal = ValidationIssue(
                code="baseline_incomplete", path="/baseline",
                message="baseline has an unterminated quoted string; "
                        "truncated capture, not empty config")
            return parsed
        if line.endswith("{") or line == "}" or line.endswith("};"):
            parsed.fatal = ValidationIssue(
                code="baseline_format_unsupported", path="/baseline",
                message="Junos hierarchical (curly-brace) baseline is "
                        "unsupported; supply set-lines "
                        "('show configuration | display set'). "
                        "Hierarchical text is UNKNOWN, never empty")
            return parsed
        if line.startswith("delete "):
            # A delete directive is not device state (display-set output
            # never contains it); record as directive on its section.
            rest = "set " + line[len("delete "):]
            placed_delete = False
            for pattern, kind in _JUNOS_SECTION_PATTERNS:
                match = pattern.match(rest)
                if match:
                    name = match.group(1) if match.groups() else kind
                    key = f"{kind}:{name}" if match.groups() else kind
                    parsed.unit(key, None).directives.append(line)
                    placed_delete = True
                    break
            if placed_delete:
                parsed.known_line_count += 1
            else:
                parsed.unknown_line_count += 1
                parsed.unknown_lines.append(redact_config_line(line))
            continue
        if not line.startswith("set "):
            parsed.unknown_line_count += 1
            parsed.unknown_lines.append(redact_config_line(line))
            continue
        placed = False
        for pattern, kind in _JUNOS_SECTION_PATTERNS:
            match = pattern.match(line)
            if match:
                name = match.group(1) if match.groups() else kind
                key = f"{kind}:{name}" if match.groups() else kind
                if kind == "route":
                    key = "global:static_routes"
                parsed.unit(key, None).lines.append(
                    _Line(line, _junos_line_key(line)))
                placed = True
                break
        if placed:
            parsed.known_line_count += 1
        else:
            parsed.unknown_line_count += 1
            parsed.unknown_lines.append(redact_config_line(line))
    if "..." in [ln.strip() for ln in text.split("\n")]:
        parsed.fatal = ValidationIssue(
            code="baseline_incomplete", path="/baseline",
            message="baseline contains an explicit truncation marker")
    return parsed


def _parse_baseline(text: str, plugin_name: str,
                    baseline_format: str) -> _Parsed:
    fmt = baseline_format.lower()
    if plugin_name == "juniper-junos":
        if fmt in ("cli_text", "cli"):
            parsed = _Parsed()
            parsed.fatal = ValidationIssue(
                code="baseline_format_unsupported", path="/baseline",
                message="Junos baseline must be set-lines, not CLI text")
            return parsed
        return _parse_junos_set(text)
    if fmt in ("junos_set", "set_lines", "cli_set_lines"):
        parsed = _Parsed()
        parsed.fatal = ValidationIssue(
            code="baseline_format_unsupported", path="/baseline",
            message=f"{plugin_name} baseline must be CLI running-config "
                    "text, not Junos set-lines")
        return parsed
    return _parse_cli(text)


def _canonical_baseline_text(parsed: _Parsed) -> str:
    """Canonical form hashed for base_config_hash (baseline-hash/1,
    docs/BASELINE-HASH.md): domain-separation prefix, then one chunk
    per context (sorted by Unicode code point), lines within a context
    sorted with duplicates retained, chunks joined by "\\n--\\n".
    Lines are normalized but UNREDACTED, so a secret-only change
    changes the digest; this text itself is never returned or logged.
    """
    chunks = [
        context + "\n" + "\n".join(sorted(lines))
        for context, lines in sorted(parsed.hash_groups.items())
    ]
    return BASELINE_HASH_ALGORITHM_VERSION + "\n" + "\n--\n".join(chunks)


def base_config_hash(baseline: str, plugin_name: str = "cisco-iosxe",
                     baseline_format: str = "auto") -> str | None:
    """baseline_state_hash of a baseline, or None if UNKNOWN.

    SHA-256 over the unredacted normalized baseline per
    docs/BASELINE-HASH.md (``BASELINE_HASH_ALGORITHM_VERSION``).
    Executors recompute this on a fresh capture and refuse to apply
    when it differs from the plan precondition, or when the plan's
    hash_algorithm_version is not one they implement. The digest is
    sensitive: do not log it or put it in a URL.
    """
    if not baseline or not baseline.strip():
        return None
    parsed = _parse_baseline(baseline, plugin_name, baseline_format)
    if parsed.fatal or (parsed.non_noise_count and not parsed.known_line_count):
        return None
    return hashlib.sha256(
        _canonical_baseline_text(parsed).encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------
# Comparison within managed scope
# --------------------------------------------------------------------------

def _negate_cli(line: str) -> str:
    lowered = line.lower()
    if lowered == "no shutdown":
        return "shutdown"
    if lowered == "shutdown":
        return "no shutdown"
    if lowered == "no switchport":
        return "switchport"
    if lowered.startswith("no "):
        return line[3:]
    return "no " + line


def _format_cli(unit: _Unit, lines: list[str]) -> list[str]:
    if not lines:
        return []
    if unit.header:
        return [unit.header] + [f" {ln}" for ln in lines]
    return list(lines)


class _CompareOutcome:
    def __init__(self) -> None:
        self.merge: list[str] = []
        self.removal: list[str] = []
        self.unchanged = 0
        self.preserved: list[str] = []
        self.non_diffable: list[NonDiffableEntry] = []


def _compare_unit(desired: _Unit | None, baseline: _Unit | None,
                  mode: ReconciliationMode, field_partial: bool,
                  plugin_name: str, out: _CompareOutcome) -> None:
    """Compare one managed section. ``desired=None`` means deleted
    resource: remove the whole baseline section."""
    junos = plugin_name == "juniper-junos"
    section = (desired or baseline).section_key  # type: ignore[union-attr]
    header_unit = desired or baseline
    assert header_unit is not None

    def fmt(lines: list[str]) -> list[str]:
        return lines if junos else _format_cli(header_unit, lines)

    if desired is None:
        assert baseline is not None
        secret = [ln for ln in baseline.lines if ln.non_diffable]
        for ln in secret:
            out.non_diffable.append(NonDiffableEntry(
                key=ln.secret_key, section=section, line=ln.redacted,
                reason="secret-bearing line in deleted scope is not "
                       "negated blind; remove it explicitly",
                present_in_baseline=True, present_in_desired=False))
        if junos:
            # Whole-section delete where the section is a deletable
            # object; global categories delete line by line.
            if section.startswith(("interface:", "vlan-name:", "vrf:")):
                kind, name = section.split(":", 1)
                root = {"interface": "interfaces", "vlan-name": "vlans",
                        "vrf": "routing-instances"}[kind]
                out.removal.append(f"delete {root} {name}")
            else:
                out.removal.extend(
                    "delete " + ln.text[4:] for ln in baseline.lines
                    if not ln.non_diffable)
        elif section.startswith(("interface:", "vlan:", "vrf:")):
            kind, name = section.split(":", 1)
            verb = {"interface": f"no interface {name}",
                    "vlan": f"no vlan {name}",
                    "vrf": f"no vrf definition {name}"
                    if plugin_name == "cisco-iosxe"
                    else f"no vrf instance {name}"}[kind]
            out.removal.append(verb)
        else:
            out.removal.extend(fmt([_negate_cli(ln.text)
                                    for ln in baseline.lines
                                    if not ln.non_diffable]))
        return

    desired_lines = list(desired.lines)
    baseline_lines = list(baseline.lines) if baseline else []

    # Junos trunk-members replace group / CLI replaced-interface reset:
    # directives in desired are only emitted when state differs.
    desired_directives = list(desired.directives)
    baseline_member_texts = {ln.text for ln in baseline_lines
                             if ln.key == "trunk-members"}
    desired_member_texts = {ln.text for ln in desired_lines
                            if ln.key == "trunk-members"}
    members_unchanged = bool(desired_member_texts) and \
        desired_member_texts == baseline_member_texts

    baseline_by_text: dict[str, list[_Line]] = {}
    for ln in baseline_lines:
        baseline_by_text.setdefault(ln.text, []).append(ln)
    baseline_secret_keys = {ln.secret_key for ln in baseline_lines
                            if ln.non_diffable}
    desired_secret_keys = {ln.secret_key for ln in desired_lines
                           if ln.non_diffable}

    merge_lines: list[str] = []
    removal_lines: list[str] = []
    matched_baseline: set[int] = set()

    # Ordered sequences (Junos authentication-order): order is meaning.
    for ordered_key in ("authentication-order",):
        desired_seq = [ln.text for ln in desired_lines if ln.key == ordered_key]
        baseline_seq = [ln.text for ln in baseline_lines
                        if ln.key == ordered_key]
        if desired_seq and desired_seq != baseline_seq:
            if baseline_seq:
                removal_lines.append(
                    "delete system authentication-order")
            merge_lines.extend(desired_seq)
            for ln in baseline_lines:
                if ln.key == ordered_key:
                    matched_baseline.add(id(ln))
            desired_lines = [ln for ln in desired_lines
                             if ln.key != ordered_key]
        elif desired_seq:
            out.unchanged += len(desired_seq)
            for ln in baseline_lines:
                if ln.key == ordered_key:
                    matched_baseline.add(id(ln))
            desired_lines = [ln for ln in desired_lines
                             if ln.key != ordered_key]

    for ln in desired_lines:
        if ln.non_diffable:
            present = ln.secret_key in baseline_secret_keys
            out.non_diffable.append(NonDiffableEntry(
                key=ln.secret_key, section=section, line=ln.redacted,
                reason="secret-bearing/write-only: presence compared, "
                       "value equality not verifiable; excluded from "
                       "diff so it cannot stay permanently dirty",
                present_in_baseline=present, present_in_desired=True))
            if present:
                out.unchanged += 1
                for bl in baseline_lines:
                    if bl.non_diffable and bl.secret_key == ln.secret_key:
                        matched_baseline.add(id(bl))
            elif "{{secret-ref:" in ln.text:
                merge_lines.append(ln.text)  # placeholder, not a secret
            # else: a real secret value (e.g. baseline restoration) is
            # never emitted; the non-diffable entry above records it
            # as unrestorable from this plan.
            continue
        if ln.key == "trunk-members" and members_unchanged:
            out.unchanged += 1
            for bl in baseline_lines:
                if bl.text == ln.text:
                    matched_baseline.add(id(bl))
            continue
        candidates = baseline_by_text.get(ln.text, [])
        hit = next((c for c in candidates if id(c) not in matched_baseline),
                   None)
        if hit is not None:
            matched_baseline.add(id(hit))
            out.unchanged += 1
            continue
        merge_lines.append(ln.text)
        # Additive singleton: old value survives unless removed.
        additive = ln.key in _ADDITIVE_SINGLETON_KEYS or \
            ln.key.startswith("address:") or ln.key.startswith("route:")
        if additive:
            for bl in baseline_lines:
                if bl.key == ln.key and id(bl) not in matched_baseline \
                        and not bl.non_diffable:
                    matched_baseline.add(id(bl))
                    removal_lines.append(
                        "delete " + bl.text[4:] if junos
                        else _negate_cli(bl.text))

    # Baseline leftovers in this managed section.
    authoritative = mode in (ReconciliationMode.REPLACED,
                             ReconciliationMode.OVERRIDDEN) \
        and not field_partial
    for bl in baseline_lines:
        if id(bl) in matched_baseline:
            continue
        if bl.non_diffable:
            if bl.secret_key not in desired_secret_keys:
                out.non_diffable.append(NonDiffableEntry(
                    key=bl.secret_key, section=section, line=bl.redacted,
                    reason="secret-bearing baseline line preserved; "
                           "never negated or echoed with its value",
                    present_in_baseline=True, present_in_desired=False))
            continue
        if bl.key == "trunk-members" and desired_member_texts \
                and not members_unchanged:
            continue  # covered by delete-members directive below
        if bl.key in {ln.key for ln in desired_lines} and not (
                bl.key.startswith(("line:", "route:", "address:"))
                or bl.key in _ADDITIVE_SINGLETON_KEYS):
            continue  # singleton: merge line replaces old value on-device
        if authoritative:
            removal_lines.append(
                "delete " + bl.text[4:] if junos else _negate_cli(bl.text))
        else:
            out.preserved.append(redact_config_line(
                f"{section} / {bl.text}"))

    # Directives: Junos delete-members / CLI default-interface reset.
    directive_lines: list[str] = []
    for directive in desired_directives:
        if "vlan members" in directive and members_unchanged:
            continue
        if directive.startswith("default interface"):
            if not merge_lines and not removal_lines:
                continue  # already in desired state; reset would churn
            directive_lines.append(directive)
        else:
            directive_lines.append(directive)

    out.merge.extend(directive_lines + fmt(merge_lines))
    out.removal.extend(fmt(removal_lines))


# --------------------------------------------------------------------------
# Scope mapping: section_key -> (resource_id, mode, field_partial)
# --------------------------------------------------------------------------

def _section_scope(doc: IntentDocument, plugin: Any) -> dict[str, tuple[str, ReconciliationMode, bool]]:
    owned = {r.resource_id: r for r in doc.scope.resources}
    mapping: dict[str, tuple[str, ReconciliationMode, bool]] = {}

    def put(key: str, resource_id: str) -> None:
        resource = owned.get(resource_id)
        if resource is not None:
            mapping[key] = (resource_id, resource.mode,
                            bool(resource.declared_fields()))

    def native(iface: Any) -> str:
        fn = getattr(plugin, "native_name", None) or \
            getattr(plugin, "_native_name")
        return fn(iface, [])

    for iface in doc.interfaces:
        name = native(iface)
        # Junos SVI native irb.<unit> renders under interfaces irb.
        section_name = name.split(".")[0] if name.startswith("irb.") else name
        put(f"interface:{section_name}", f"interfaces.{iface.id}")
    for lag in doc.lags:
        fn = getattr(plugin, "lag_native_name", None)
        if fn is not None:
            name = fn(lag.id, lag.native_name, [])
        else:
            digits = re.search(r"(\d+)$", lag.id)
            name = lag.native_name or (
                f"Port-channel{digits.group(1)}" if digits else lag.id)
        put(f"interface:{name}", f"lags.{lag.id}")
    for vlan in doc.vlans:
        put(f"vlan:{vlan.id}", f"vlans.{vlan.id}")
        put(f"vlan-name:{vlan.name or f'vlan{vlan.id}'}", f"vlans.{vlan.id}")
    for vrf in doc.vrfs:
        put(f"vrf:{vrf.name}", f"vrfs.{vrf.id}")
    if doc.static_routes:
        # Route lines live in a global category; mode from first route
        # (per-route modes all apply to the same category in practice).
        put("global:static_routes", f"static_routes.{doc.static_routes[0].id}")
    for domain in ("system", "stp", "dhcp_snooping", "arp_inspection"):
        put(f"global:{domain}", domain)
    if doc.copp:
        put("control-plane:control-plane", "copp")
        put("control-plane", "copp")
    # Routing globals / storm profiles follow interface/system ownership:
    # they are compiler-derived, diffed when any resource is owned.
    if owned:
        any_resource = next(iter(owned.values()))
        mapping.setdefault("global:routing",
                           (any_resource.resource_id, any_resource.mode, False))
        mapping.setdefault("global:lags",
                           (any_resource.resource_id, any_resource.mode, False))
    return mapping


def _strip_deleted(data: dict) -> tuple[dict, list[str]]:
    """Desired intent for diff: deleted-mode resources render as merged
    so references to them stay valid; the comparison layer treats
    deleted scope as whole-section removal and emits no merge for it.
    (Stripping the resource would break references, e.g. a trunk still
    allowing a VLAN being deleted — that cascade is warned, not hidden.)
    """
    doc = copy.deepcopy(data)
    deleted = [r["resource_id"] for r in doc.get("scope", {}).get("resources", [])
               if r.get("mode") == "deleted"]
    for resource in doc.get("scope", {}).get("resources", []):
        if resource.get("mode") == "deleted":
            resource["mode"] = "merged"
    return doc, deleted


# --------------------------------------------------------------------------
# Public diff / rollback
# --------------------------------------------------------------------------

def diff_intent(
    data: dict | str,
    baseline: str | None,
    plugin_name: str = "cisco-iosxe",
    registry: Any = None,
    baseline_format: str = "auto",
    max_baseline_bytes: int = DEFAULT_MAX_BASELINE_BYTES,
    expected_base_config_hash: str | None = None,
    allow_ignored_fields: Any = (),
    renderer_version_pin: str | None = None,
) -> DiffResult:
    """Diff desired intent against a caller-supplied baseline.

    Returns status UNKNOWN (with structured issues, no lines) when the
    baseline cannot be established. Never persists the baseline.
    """
    registry = registry or default_registry()
    plugin = registry.get(plugin_name)

    def unknown(issue: ValidationIssue,
                render: RenderResult | None = None) -> DiffResult:
        base = render or compile_intent(
            _strip_deleted(_as_dict(data))[0]
            if _has_renderable(_strip_deleted(_as_dict(data))[0]) else data,
            plugin_name=plugin_name, registry=registry,
            allow_ignored_fields=allow_ignored_fields,
            allow_overridden=True,
            renderer_version_pin=renderer_version_pin)
        plan = base.plan.model_copy(update={
            "operation": Operation.DIFF,
            "artifacts": [a.model_copy(update={"operation": Operation.DIFF})
                          for a in base.plan.artifacts]})
        return DiffResult(
            plan=plan, coverage=base.coverage,
            intent_not_fully_realized=base.intent_not_fully_realized,
            status=DiffStatus.UNKNOWN, issues=[issue],
            expected_base_config_hash=expected_base_config_hash)

    if baseline is None:
        return unknown(ValidationIssue(
            code="baseline_required", path="/baseline",
            message="diff requires a caller-supplied baseline "
                    "running-config; absence is UNKNOWN, never an "
                    "empty device",
            fix_hint="supply baseline text captured from the device"))
    if len(baseline.encode("utf-8")) > max_baseline_bytes:
        return unknown(ValidationIssue(
            code="baseline_too_large", path="/baseline",
            message=f"baseline exceeds {max_baseline_bytes} bytes; "
                    "refusing to parse (content not echoed)",
            fix_hint="supply a scoped capture or raise the limit"))
    if not baseline.strip():
        return unknown(ValidationIssue(
            code="baseline_empty", path="/baseline",
            message="baseline is empty; an empty capture is UNKNOWN, "
                    "never proof of an empty device. A noise-only "
                    "capture (headers/separators) is accepted as "
                    "greenfield",
            fix_hint="supply the actual running-config capture"))

    parsed_baseline = _parse_baseline(baseline, plugin_name, baseline_format)
    if parsed_baseline.fatal is not None:
        return unknown(parsed_baseline.fatal)
    if parsed_baseline.non_noise_count and not parsed_baseline.known_line_count:
        return unknown(ValidationIssue(
            code="baseline_unparseable", path="/baseline",
            message="no recognizable configuration in baseline for "
                    f"{plugin_name}; UNKNOWN, never empty "
                    "(content not echoed)",
            fix_hint="supply a running-config capture in the target "
                     "platform format"))

    raw = _as_dict(data)
    desired_data, deleted_ids = _strip_deleted(raw)
    # Validate original (deleted modes allowed) for scope/modes.
    declaration = plugin.capability_declaration()
    original = validate_intent(raw, capability=declaration,
                               allow_deleted_modes=True,
                               allow_overridden_modes=True)
    if original.errors:
        raise IntentValidationError(original.errors)
    doc = original.document

    if _has_renderable(desired_data):
        render = compile_intent(
            desired_data, plugin_name=plugin_name, registry=registry,
            allow_ignored_fields=allow_ignored_fields,
            allow_overridden=True,
            renderer_version_pin=renderer_version_pin)
        desired_payload = render.payload
    else:
        render = None
        desired_payload = ""
    parsed_desired = _parse_baseline(desired_payload, plugin_name,
                                     baseline_format) \
        if desired_payload else _Parsed()

    scope_map = _section_scope(doc, plugin)
    out = _CompareOutcome()
    preserved_sections: list[str] = []

    desired_keys = set(parsed_desired.units)
    baseline_keys = set(parsed_baseline.units)
    for key in sorted(desired_keys | baseline_keys):
        desired_unit = parsed_desired.units.get(key)
        baseline_unit = parsed_baseline.units.get(key)
        scope = scope_map.get(key)
        if desired_unit is not None and scope is None:
            # Compiler-derived section (e.g. storm profile): diff it
            # under merged semantics; it exists only because intent
            # asked for it.
            scope = ("derived", ReconciliationMode.MERGED, False)
        if scope is None:
            if baseline_unit is not None:
                preserved_sections.append(key)
                for ln in baseline_unit.lines:
                    out.preserved.append(redact_config_line(
                        f"{key} / {ln.text}"))
                    if ln.non_diffable:
                        out.non_diffable.append(NonDiffableEntry(
                            key=ln.secret_key, section=key,
                            line=ln.redacted,
                            reason="secret-bearing line in unmanaged "
                                   "section; preserved, value never echoed",
                            present_in_baseline=True,
                            present_in_desired=False))
            continue
        _resource_id, mode, field_partial = scope
        if mode is ReconciliationMode.DELETED:
            if baseline_unit is not None:
                _compare_unit(None, baseline_unit, mode, field_partial,
                              plugin_name, out)
            continue
        _compare_unit(desired_unit, baseline_unit, mode, field_partial,
                      plugin_name, out)

    computed_hash = hashlib.sha256(
        _canonical_baseline_text(parsed_baseline).encode("utf-8")).hexdigest()
    hash_matches = None
    issues: list[ValidationIssue] = []
    safety = list(render.plan.safety_findings) if render else \
        list(original.safety_findings)
    if expected_base_config_hash is not None:
        hash_matches = expected_base_config_hash == computed_hash
        if not hash_matches:
            issues.append(ValidationIssue(
                code="base_config_hash_mismatch", path="/baseline",
                message="baseline hash does not match the expected "
                        "precondition; the device state changed since "
                        "the plan was made. Executor must refuse to "
                        "apply and re-diff",
                fix_hint="re-capture baseline and re-run diff"))
            safety.append(SafetyFinding(
                code="base_config_hash_mismatch",
                severity=SafetySeverity.DANGER, state=SafetyState.KNOWN,
                message="base_config_hash precondition mismatch; "
                        "applying this diff could clobber concurrent "
                        "changes",
                requires_acknowledgement=True))

    unknown_sections = sorted(set(parsed_baseline.unknown_sections))
    unknown_lines = sorted(set(parsed_baseline.unknown_lines))
    status = DiffStatus.PARTIAL_UNKNOWN_SECTIONS \
        if (unknown_sections or unknown_lines) else DiffStatus.OK

    merge_text = "\n".join(out.merge) + ("\n" if out.merge else "")
    removal_text = "\n".join(out.removal) + ("\n" if out.removal else "")
    not_realized = render.intent_not_fully_realized if render else False
    provenance = render.plan.provenance if render else original.provenance
    target = doc.target
    verification = render.plan.verification if render else \
        plugin.verification(doc, Operation.DIFF)
    commit = plugin.commit_contract()
    artifact_type = ArtifactType(
        getattr(plugin, "artifact_type_value", "cli_text"))
    warnings = list(render.plan.artifacts[0].warnings) if render else []
    if status is DiffStatus.PARTIAL_UNKNOWN_SECTIONS:
        warnings.append(
            "baseline contains sections/lines outside the parsed "
            "subset; they were listed and not touched")
    preconditions = [Precondition(
        kind=PreconditionKind.BASE_CONFIG_HASH, value=computed_hash,
        description="executor must recompute base_config_hash "
                    f"({BASELINE_HASH_ALGORITHM_VERSION}, "
                    "docs/BASELINE-HASH.md) on a fresh capture and "
                    "refuse to apply on mismatch or unknown algorithm "
                    "version; hash is sensitive, do not log it; this "
                    "precondition is not race protection by itself")]
    if target.version_range:
        preconditions.append(Precondition(
            kind=PreconditionKind.PLATFORM_VERSION,
            value=target.version_range,
            description="executor must confirm device version matches"))
    artifacts = [ConfigurationArtifact(
        artifact_type=artifact_type, operation=Operation.DIFF,
        target=target, payload=merge_text,
        target_scope=sorted(r.resource_id for r in doc.scope.resources),
        prerequisites=[p.description or p.value for p in preconditions],
        commit_contract=commit, verification=verification,
        intent_not_fully_realized=not_realized, warnings=warnings,
        safety_findings=safety, provenance=provenance)]
    if out.removal:
        artifacts.append(ConfigurationArtifact(
            artifact_type=artifact_type, operation=Operation.REMOVE,
            target=target, payload=removal_text,
            target_scope=artifacts[0].target_scope,
            prerequisites=artifacts[0].prerequisites,
            commit_contract=commit, verification=verification,
            intent_not_fully_realized=not_realized,
            warnings=["removal lines are part of the diff plan; "
                      "apply ordering is executor-owned"],
            safety_findings=safety, provenance=provenance))
    plan = ApplyPlan(
        operation=Operation.DIFF, target=target, artifacts=artifacts,
        intent_not_fully_realized=not_realized,
        preconditions=preconditions, safety_findings=safety,
        verification=verification, provenance=provenance)
    return DiffResult(
        plan=plan, coverage=render.coverage if render else [],
        intent_not_fully_realized=not_realized, status=status,
        merge_lines=out.merge, removal_lines=out.removal,
        unchanged_count=out.unchanged, unknown_sections=unknown_sections,
        unknown_lines=unknown_lines,
        preserved_unmanaged=sorted(
            set(out.preserved) | set(parsed_baseline.preserved_lines)),
        non_diffable=out.non_diffable, base_config_hash=computed_hash,
        expected_base_config_hash=expected_base_config_hash,
        hash_matches=hash_matches, issues=issues)


def _as_dict(data: dict | str) -> dict:
    if isinstance(data, dict):
        return copy.deepcopy(data)
    from .compiler import parse_raw
    return parse_raw(data)


def _has_renderable(data: dict) -> bool:
    return any(data.get(key) for key in (
        "system", "interfaces", "vlans", "lags", "vrfs", "static_routes",
        "stp", "dhcp_snooping", "arp_inspection", "copp", "policies"))


# --------------------------------------------------------------------------
# Rollback plan: three distinct primitives, never conflated
# --------------------------------------------------------------------------

class RollbackPrimitiveKind(str, Enum):
    GENERATED_INVERSE = "generated_inverse"      # remove; NOT rollback
    BASELINE_RESTORATION = "baseline_restoration"  # only with baseline
    PLATFORM_NATIVE = "platform_native"          # guidance, unverified M5


class RollbackPrimitiveStatus(str, Enum):
    AVAILABLE = "available"
    CONDITIONAL = "conditional"    # prerequisites must hold first
    UNAVAILABLE = "unavailable"    # explicit, with reason


class RollbackPrimitive(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: RollbackPrimitiveKind
    status: RollbackPrimitiveStatus
    payload: str = ""
    guidance: list[str] = Field(default_factory=list)
    prerequisites: list[str] = Field(default_factory=list)
    reason: str | None = None
    guidance_status: GuidanceStatus = GuidanceStatus.UNVERIFIED_UNTIL_M5
    intent_not_fully_realized: bool = False


class RollbackResult(RenderResult):
    primitives: list[RollbackPrimitive] = Field(default_factory=list)
    # Sensitive baseline_state_hash; see DiffResult / BASELINE-HASH.md.
    base_config_hash: str | None = None
    hash_algorithm_version: str = BASELINE_HASH_ALGORITHM_VERSION
    issues: list[ValidationIssue] = Field(default_factory=list)

    @property
    def baseline_state_hash(self) -> str | None:
        """Alias for base_config_hash (the published contract name)."""
        return self.base_config_hash

    def primitive(self, kind: RollbackPrimitiveKind) -> RollbackPrimitive:
        return next(p for p in self.primitives if p.kind is kind)


def _platform_native_guidance(plugin_name: str,
                              confirm_minutes: int) -> RollbackPrimitive:
    if plugin_name == "juniper-junos":
        return RollbackPrimitive(
            kind=RollbackPrimitiveKind.PLATFORM_NATIVE,
            status=RollbackPrimitiveStatus.CONDITIONAL,
            guidance=[
                f"apply with: commit confirmed {confirm_minutes} "
                "(Junos unit is minutes); confirm with a second commit "
                "inside the window or the device auto-rolls back",
                "discard uncommitted candidate: rollback 0",
                "revert last committed change: rollback 1, then commit",
            ],
            prerequisites=[
                "candidate/commit model available on target persona",
                "executor owns confirm timing; compiler never commits"])
    if plugin_name == "arista-eos":
        return RollbackPrimitive(
            kind=RollbackPrimitiveKind.PLATFORM_NATIVE,
            status=RollbackPrimitiveStatus.CONDITIONAL,
            guidance=[
                "apply inside a named config session; abort the session "
                "to discard before commit",
                "commit timer can auto-rollback an unconfirmed session "
                "commit where supported by the EOS release",
            ],
            prerequisites=[
                "config-session support on target EOS release",
                "executor names and owns the session"])
    return RollbackPrimitive(
        kind=RollbackPrimitiveKind.PLATFORM_NATIVE,
        status=RollbackPrimitiveStatus.CONDITIONAL,
        guidance=[
            "before apply, archive the running-config "
            "(archive config) or copy it to a known location",
            "revert with: configure replace <archive-url> "
            "(conditional form reports differences first)",
            "configure revert timer can auto-revert an unconfirmed "
            "change where archive is preconfigured",
        ],
        prerequisites=[
            "archive must be preconfigured and a pre-change snapshot "
            "captured by the executor; without it this primitive is "
            "unavailable — no snapshot is invented here",
            "IOS-XE apply is immediate/non-atomic; partial failure "
            "leaves mixed state until revert runs"])


def rollback_plan(
    data: dict | str,
    baseline: str | None = None,
    plugin_name: str = "cisco-iosxe",
    registry: Any = None,
    baseline_format: str = "auto",
    max_baseline_bytes: int = DEFAULT_MAX_BASELINE_BYTES,
    allow_ignored_fields: Any = (),
    renderer_version_pin: str | None = None,
    confirm_timeout_seconds: int = 300,
) -> RollbackResult:
    """Rollback plan with three distinct primitives.

    Generated inverse (remove) is not rollback and is labelled so.
    Baseline restoration exists only when a parseable baseline was
    supplied. Platform-native guidance is unverified until M5.
    """
    registry = registry or default_registry()
    plugin = registry.get(plugin_name)
    raw = _as_dict(data)
    desired_data, _deleted = _strip_deleted(raw)
    render = compile_intent(
        desired_data, plugin_name=plugin_name, registry=registry,
        allow_ignored_fields=allow_ignored_fields, allow_overridden=True,
        renderer_version_pin=renderer_version_pin) \
        if _has_renderable(desired_data) else None
    not_realized = render.intent_not_fully_realized if render else False

    primitives: list[RollbackPrimitive] = []

    # 1. Generated inverse: remove owned scope (explicitly not rollback).
    inverse_data = copy.deepcopy(desired_data)
    for resource in inverse_data.get("scope", {}).get("resources", []):
        resource["mode"] = "deleted"
        resource.pop("fields", None)
        resource.pop("field_semantics", None)
    try:
        inverse = compile_intent(
            inverse_data, operation=Operation.REMOVE,
            plugin_name=plugin_name, registry=registry,
            allow_ignored_fields=allow_ignored_fields,
            renderer_version_pin=renderer_version_pin)
        primitives.append(RollbackPrimitive(
            kind=RollbackPrimitiveKind.GENERATED_INVERSE,
            status=RollbackPrimitiveStatus.AVAILABLE,
            payload=inverse.payload,
            guidance=["generated inverse removes owned scope only; it "
                      "does NOT restore previous values and is not "
                      "rollback"],
            prerequisites=["pre-change snapshot required before use"],
            intent_not_fully_realized=inverse.intent_not_fully_realized))
        not_realized = not_realized or inverse.intent_not_fully_realized
    except IntentValidationError as exc:
        primitives.append(RollbackPrimitive(
            kind=RollbackPrimitiveKind.GENERATED_INVERSE,
            status=RollbackPrimitiveStatus.UNAVAILABLE,
            reason="; ".join(f"{i.code}: {i.message}" for i in exc.issues),
            intent_not_fully_realized=not_realized))

    # 2. Baseline restoration: only with a parseable baseline.
    issues: list[ValidationIssue] = []
    computed_hash: str | None = None
    if baseline is None:
        primitives.append(RollbackPrimitive(
            kind=RollbackPrimitiveKind.BASELINE_RESTORATION,
            status=RollbackPrimitiveStatus.UNAVAILABLE,
            reason="no baseline supplied; restoration requires the "
                   "pre-change running-config. No snapshot is invented",
            intent_not_fully_realized=not_realized))
    else:
        diff = diff_intent(
            data, baseline, plugin_name=plugin_name, registry=registry,
            baseline_format=baseline_format,
            max_baseline_bytes=max_baseline_bytes,
            allow_ignored_fields=allow_ignored_fields,
            renderer_version_pin=renderer_version_pin)
        computed_hash = diff.base_config_hash
        if diff.status is DiffStatus.UNKNOWN:
            issues.extend(diff.issues)
            primitives.append(RollbackPrimitive(
                kind=RollbackPrimitiveKind.BASELINE_RESTORATION,
                status=RollbackPrimitiveStatus.UNAVAILABLE,
                reason="baseline is UNKNOWN (unparseable/incomplete/"
                       "unsupported); restoration cannot be computed",
                intent_not_fully_realized=not_realized))
        else:
            # Reverse compare: desired state := baseline managed units,
            # current state := rendered intent. Reuse the engine by
            # diffing baseline-as-desired is not possible (no intent),
            # so compare parsed units directly within scope.
            parsed_baseline = _parse_baseline(baseline, plugin_name,
                                              baseline_format)
            parsed_desired = _parse_baseline(
                render.payload if render else "", plugin_name,
                baseline_format)
            declaration = plugin.capability_declaration()
            doc = validate_intent(raw, capability=declaration,
                                  allow_deleted_modes=True).document
            scope_map = _section_scope(doc, plugin)
            out = _CompareOutcome()
            for key in sorted(set(parsed_baseline.units)
                              | set(parsed_desired.units)):
                scope = scope_map.get(key)
                if scope is None:
                    continue
                _compare_unit(parsed_baseline.units.get(key),
                              parsed_desired.units.get(key),
                              ReconciliationMode.REPLACED, False,
                              plugin_name, out)
            payload_lines = out.merge + out.removal
            incomplete = bool(out.non_diffable)
            primitives.append(RollbackPrimitive(
                kind=RollbackPrimitiveKind.BASELINE_RESTORATION,
                status=RollbackPrimitiveStatus.CONDITIONAL
                if incomplete else RollbackPrimitiveStatus.AVAILABLE,
                payload="\n".join(payload_lines)
                + ("\n" if payload_lines else ""),
                guidance=[
                    "restores managed-scope lines from the supplied "
                    "baseline; unmanaged sections are not touched",
                    *([f"{len(out.non_diffable)} secret-bearing line(s) "
                       "are non-diffable and cannot be restored from "
                       "this plan; restore them from the vault/snapshot"]
                      if incomplete else [])],
                prerequisites=[
                    "executor captured this baseline before the change",
                    "base_config_hash precondition rechecked"],
                intent_not_fully_realized=not_realized or incomplete))
            not_realized = not_realized or incomplete

    # 3. Platform-native guidance (unverified until M5).
    confirm_minutes = max(1, round(confirm_timeout_seconds / 60))
    primitives.append(_platform_native_guidance(plugin_name, confirm_minutes))
    for primitive in primitives:
        if primitive.kind is RollbackPrimitiveKind.PLATFORM_NATIVE:
            primitive.intent_not_fully_realized = not_realized

    base_plan = render.plan if render else None
    provenance = base_plan.provenance if base_plan else validate_intent(
        raw, capability=plugin.capability_declaration(),
        allow_deleted_modes=True).provenance
    doc_target = base_plan.target if base_plan else validate_intent(
        raw, capability=plugin.capability_declaration(),
        allow_deleted_modes=True).document.target
    safety = list(base_plan.safety_findings) if base_plan else []
    verification = base_plan.verification if base_plan else \
        plugin.verification(validate_intent(
            raw, capability=plugin.capability_declaration(),
            allow_deleted_modes=True).document, Operation.ROLLBACK_PLAN)
    preconditions = [Precondition(
        kind=PreconditionKind.SNAPSHOT_REQUIRED,
        value="pre-change running-config snapshot",
        description="rollback primitives require a snapshot/baseline "
                    "captured by the executor before apply")]
    if computed_hash:
        preconditions.append(Precondition(
            kind=PreconditionKind.BASE_CONFIG_HASH, value=computed_hash,
            description="executor must recheck before applying "
                        "restoration"))
    artifact = ConfigurationArtifact(
        artifact_type=ArtifactType(
            getattr(plugin, "artifact_type_value", "cli_text")),
        operation=Operation.ROLLBACK_PLAN, target=doc_target,
        payload=primitives[0].payload,
        target_scope=sorted(r.get("resource_id", "")
                            for r in raw.get("scope", {}).get("resources", [])),
        prerequisites=[p.description or p.value for p in preconditions],
        commit_contract=plugin.commit_contract(),
        verification=verification,
        intent_not_fully_realized=not_realized,
        warnings=["generated inverse is not rollback; see primitives"],
        safety_findings=safety, provenance=provenance)
    plan = ApplyPlan(
        operation=Operation.ROLLBACK_PLAN, target=doc_target,
        artifacts=[artifact], intent_not_fully_realized=not_realized,
        preconditions=preconditions, safety_findings=safety,
        verification=verification, provenance=provenance)
    return RollbackResult(
        plan=plan, coverage=render.coverage if render else [],
        intent_not_fully_realized=not_realized, primitives=primitives,
        base_config_hash=computed_hash, issues=issues)
