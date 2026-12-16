"""Plaintext-secret detector: convention alone will fail, so reject actively."""

from __future__ import annotations

import re
from typing import Any

from .errors import ValidationIssue

# Keys that must never carry a literal value in intent. A *_ref key holding a
# SecretReference object ({"ref": "vault://...", ...}) is the only legal form.
_FORBIDDEN_KEYS = {
    "password", "passwd", "secret", "community", "token", "api_key",
    "private_key", "preshared_key", "pre_shared_key", "credential",
    "credentials", "auth_key", "enable_password",
}

# Value shapes that look like already-materialized secrets/hashes.
_SECRET_VALUE_PATTERNS = [
    re.compile(r"^\$9\$"),                    # Junos $9$
    re.compile(r"^\$[156]\$"),                # crypt hashes
    re.compile(r"-----BEGIN .*PRIVATE KEY-----"),
]


def scan_for_plaintext_secrets(data: Any, path: str = "") -> list[ValidationIssue]:
    issues: list[ValidationIssue] = []
    if isinstance(data, dict):
        for key, value in data.items():
            child = f"{path}/{key}"
            if key.lower() in _FORBIDDEN_KEYS and isinstance(value, str) and value:
                issues.append(ValidationIssue(
                    code="plaintext_secret", path=child,
                    message=f"inline credential in field {key!r} is forbidden",
                    fix_hint="use a typed secret reference: "
                             '{"ref": "vault://...", "required_format": "..."}'))
            issues.extend(scan_for_plaintext_secrets(value, child))
    elif isinstance(data, list):
        for i, value in enumerate(data):
            issues.extend(scan_for_plaintext_secrets(value, f"{path}/{i}"))
    elif isinstance(data, str):
        if any(p.search(data) for p in _SECRET_VALUE_PATTERNS):
            issues.append(ValidationIssue(
                code="plaintext_secret", path=path or "/",
                message="value looks like a materialized secret/hash",
                fix_hint="reference the secret by vault path instead"))
    return issues


# --- baseline redaction / non-diffable marking (M3) -------------------------
# A caller-supplied running-config baseline legitimately contains hashes
# and communities. Those values must never be echoed into diff output,
# removal lines, logs or errors, and secret-bearing lines are
# non-diffable: presence can be noted, value equality cannot be verified
# (hashes are salted / write-only), so they must not make a diff
# permanently dirty.

_REDACTED = "<redacted>"

# (pattern, replacement) applied in order; group 1 = keep, secret dropped.
_REDACTION_RULES: list[tuple[re.Pattern[str], str]] = [
    # Junos $9$ / crypt $1$ $5$ $6$ anywhere in the line
    (re.compile(r"\$9\$\S+"), _REDACTED),
    (re.compile(r"\$[156]\$\S+"), _REDACTED),
    # IOS/EOS type 5/7/8/9 hashes: "secret 9 $9$..." / "password 7 0822..."
    (re.compile(r"\b(secret|password)\s+[05789]\s+\S+"), r"\1 " + _REDACTED),
    (re.compile(r"\benable\s+(secret|password)\b.*$"),
     r"enable \1 " + _REDACTED),
    (re.compile(r"\b(snmp-server community|snmp community)\s+\S+"),
     r"\1 " + _REDACTED),
    (re.compile(r"\b(community)\s+\S+(\s+(RO|RW|ro|rw|read-only|read-write))?"),
     r"\1 " + _REDACTED + r"\2"),
    (re.compile(r"\busername\s+(\S+).*?\b(secret|password)\b.*$"),
     r"username \1 \2 " + _REDACTED),
    (re.compile(r"\b(plain-text-password|encrypted-password)\s+\S+"),
     r"\1 " + _REDACTED),
    (re.compile(r"\b(key-string|pre-shared-key|preshared-key|shared-secret|"
                r"authentication-key)\b.*$"), r"\1 " + _REDACTED),
    (re.compile(r"\b(tacacs-server|radius-server|tacplus-server)\b.*\bkey\b.*$"),
     r"\1 key " + _REDACTED),
    (re.compile(r"\b(ntp authentication-key)\s+\S+.*$"), r"\1 " + _REDACTED),
    (re.compile(r"\b(crypto isakmp key|isakmp key)\s+\S+"), r"\1 " + _REDACTED),
    (re.compile(r"\b(neighbor\s+\S+\s+password)\s+\S+"), r"\1 " + _REDACTED),
    (re.compile(r"\b(password|secret)\s+\{\{secret-ref:[^}]+\}\}"),
     r"\1 " + _REDACTED),
]

_NON_DIFFABLE_MARKERS = (
    "snmp-server community", "snmp community", "plain-text-password",
    "encrypted-password", "enable secret", "enable password",
    "key-string", "pre-shared-key", "preshared-key", "shared-secret",
    "authentication-key", "crypto isakmp key", "$9$", "$1$", "$5$", "$6$",
)


def redact_config_line(line: str) -> str:
    """Replace secret values in one config line with ``<redacted>``.

    Secret-reference placeholders (``{{secret-ref:...}}``) are not
    secrets and are kept, except in password position where the whole
    tail is dropped for uniformity with baseline lines.
    """
    out = line
    for pattern, replacement in _REDACTION_RULES:
        out = pattern.sub(replacement, out)
    return out


def is_non_diffable_line(line: str) -> bool:
    """True for secret-bearing / write-only lines excluded from diff."""
    lowered = line.lower()
    if any(marker in lowered for marker in _NON_DIFFABLE_MARKERS):
        return True
    if re.search(r"\busername\s+\S+.*\b(secret|password)\b", lowered):
        return True
    if re.search(r"\b(secret|password)\s+[05789]\s+\S+", lowered):
        return True
    if re.search(r"\b(tacacs-server|radius-server)\b.*\bkey\b", lowered):
        return True
    return False


def non_diffable_key(line: str) -> str:
    """Identity of a non-diffable line without its value, e.g.
    ``snmp-community`` or ``username:netops``. Presence is comparable;
    the value is not."""
    lowered = line.lower()
    match = re.search(r"\busername\s+(\S+)", lowered)
    if match and ("secret" in lowered or "password" in lowered):
        return f"username:{match.group(1)}"
    match = re.search(r"set system login user\s+(\S+)", lowered)
    if match:
        return f"username:{match.group(1)}"
    if "community" in lowered:
        return "snmp-community"
    if "enable secret" in lowered or "enable password" in lowered:
        return "enable-secret"
    # Generic: first three words of the redacted line.
    return " ".join(redact_config_line(lowered).split()[:3])
