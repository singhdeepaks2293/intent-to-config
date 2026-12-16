"""Deterministic canonical serialization + intent hash (Plan v2 section 9).

Rules: mapping keys sorted; set-typed fields sorted/deduped; ordered
sequences (policy list, and future policy terms / ACL rules) keep their
order; no wall-clock, random, or UUID values are ever introduced by the
compiler. Canonical bytes depend only on the input data — not on
PYTHONHASHSEED, timezone, locale, or time of day (proven by
tests/test_determinism.py, which re-hashes in subprocesses under varied
environments).

Set vs ordered is decided by the explicit registries below, keyed by field
name wherever the field appears in the canonical model. A list field in
neither registry keeps its order (ordered is the safe default: reordering
then changes the hash, so an unregistered set field fails loudly in review
rather than silently treating an ordered sequence as a set).
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

# Fields with set semantics: membership matters, order does not.
# - Scalar membership lists (allowed_vlans, dns_servers, ...).
# - Resource collections keyed by id (vlans, interfaces, ...): each entry
#   is identified by its id, so document order carries no meaning.
#   Duplicate ids are rejected by semantic validation before hashing in
#   the compiler pipeline; dedupe here is for raw canonicalize() callers.
SET_FIELDS = frozenset({
    "allowed_vlans",
    "dns_servers",
    "ntp_servers",
    "syslog_servers",
    "member_interface_ids",
    "zones",
    "ipv4_addresses",
    "ipv6_addresses",
    "external_references",
    "resources",        # scope.resources, keyed by resource_id
    "users",            # system.users, keyed by name
    "interfaces",
    "vlans",
    "lags",
    "vrfs",
    "static_routes",
    "trusted_interface_ids",
    "priority_vlans",
    "validate_checks",  # DAI checks: membership, not order
})

# Fields with ordered-sequence semantics: order is meaning (first-match /
# evaluation order), so reordering MUST change the hash.
# - policies: attachment/evaluation order is preserved as declared.
# - terms/rules/entries: reserved for the policy-term / ACL-rule models
#   arriving in later phases; registered now so they can never be
#   accidentally added to SET_FIELDS.
ORDERED_FIELDS = frozenset({
    "policies",
    "terms",
    "rules",
    "entries",
})

assert not (SET_FIELDS & ORDERED_FIELDS), "field cannot be both set and ordered"


def canonicalize(value: Any, field_name: str | None = None) -> Any:
    if isinstance(value, dict):
        return {k: canonicalize(value[k], k) for k in sorted(value)}
    if isinstance(value, (list, tuple)):
        items = [canonicalize(v) for v in value]
        if field_name in SET_FIELDS:
            seen: list[Any] = []
            for item in sorted(items, key=lambda x: json.dumps(x, sort_keys=True)):
                if item not in seen:
                    seen.append(item)
            return seen
        # ORDERED_FIELDS and unregistered lists keep declared order.
        return items
    return value


def canonical_serialize(data: Any) -> bytes:
    """Canonical JSON bytes for a dict (e.g. IntentDocument.model_dump())."""
    return json.dumps(
        canonicalize(data), sort_keys=True, separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def intent_hash(data: Any) -> str:
    """SHA-256 hex of the canonical serialization."""
    return hashlib.sha256(canonical_serialize(data)).hexdigest()
