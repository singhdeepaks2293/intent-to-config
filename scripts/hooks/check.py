#!/usr/bin/env python3
"""Deterministic repo hooks for intent-to-config. No network, stdlib only.

Modes:
  --staged      Scan staged additions for credential material and
                forbidden files (.pass, .env, private keys).
  --docker-copy Every include_str!/include_bytes! file under rust/src
                must be inside the COPY set of every Dockerfile that
                copies rust/, and every COPY source must exist.
  --agents      AGENTS.md <= 200 lines; CLAUDE.md imports @AGENTS.md.
  --pretooluse  Claude Code PreToolUse hook: read hook JSON on stdin,
                block commands that echo credentials or write
                credential.helper into .git/config (exit 2).
  --all         --staged + --docker-copy + --agents.

Exit 0 = pass, 1 = check failed, 2 = blocked (pretooluse).
"""
import argparse
import json
import pathlib
import re
import subprocess
import sys

SECRET_PATTERNS = [
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
     "private key material"),
    (re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"), "GitHub token"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "GitHub token"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key id"),
    (re.compile(r"(?i)\b(password|passwd|api[_-]?key|secret|token)\s*[:=]\s*"
                r"[\"'](?!(?:<|\$\{|example|changeme|placeholder|test|"
                r"redacted|xxx|\*\*\*))[^\"'\s]{8,}[\"']"),
     "hardcoded credential assignment"),
]
FORBIDDEN_STAGED = re.compile(r"(?:^|/)(?:\.env(?:\..+)?|[^/]+\.pass|"
                              r"[^/]+\.(?:pem|key))$")
ALLOWED_STAGED = re.compile(r"(?:^|/)\.env\.example$")

PRETOOLUSE_BLOCKS = [
    (re.compile(r"\b(?:cat|head|tail|less|more|xxd|od|strings)\b[^|;&]*"
                r"\.(?:pass|pem|key)\b"),
     "reading a credential file would echo its value; use it by reference"),
    (re.compile(r"\b(?:echo|printf|printenv)\b[^|;&]*"
                r"\$\{?\w*(?:PASSWORD|PASSWD|TOKEN|SECRET|API_KEY)\w*"),
     "echoing a credential variable; refer to secrets by name only"),
    (re.compile(r"\bgit\s+config\s+(?:--\w+\s+)*credential\.helper\b"),
     "never write credential.helper into .git/config; pass it with git -c"),
    (re.compile(r"https://[^/\s:@]+:[^/\s:@]+@"),
     "credential embedded in a URL"),
]


def fail(msg):
    print(f"hook check FAILED: {msg}", file=sys.stderr)
    return 1


def check_staged(root):
    diff = subprocess.run(
        ["git", "-C", str(root), "diff", "--cached", "--unified=0",
         "--no-color"],
        capture_output=True, text=True)
    if diff.returncode != 0:
        return fail("git diff --cached failed")
    names = subprocess.run(
        ["git", "-C", str(root), "diff", "--cached", "--name-only"],
        capture_output=True, text=True).stdout.splitlines()
    rc = 0
    for name in names:
        if FORBIDDEN_STAGED.search(name) and not ALLOWED_STAGED.search(name):
            rc = fail(f"forbidden file staged: {name}")
    current = "?"
    for line in diff.stdout.splitlines():
        if line.startswith("+++ b/"):
            current = line[6:]
        elif line.startswith("+") and not line.startswith("+++"):
            for pattern, label in SECRET_PATTERNS:
                if pattern.search(line[1:]):
                    rc = fail(f"{label} in staged addition to {current}")
    return rc


def copy_sources(dockerfile):
    sources = []
    for line in dockerfile.read_text(errors="replace").splitlines():
        line = line.strip()
        if not line.upper().startswith("COPY "):
            continue
        rest = line[5:].strip()
        if rest.startswith("--from"):
            continue
        rest = re.sub(r"^--\S+\s+", "", rest)
        parts = rest.split()
        if len(parts) >= 2:
            sources.extend(parts[:-1])
    return sources


def covered(path, sources):
    for src in sources:
        src = src.rstrip("/")
        if path == src or path.startswith(src + "/"):
            return True
    return False


def check_docker_copy(root):
    embedded = set()
    for rs in (root / "rust" / "src").rglob("*.rs"):
        text = rs.read_text(errors="replace")
        for rel in re.findall(r'include_(?:str|bytes)!\("([^"]+)"\)', text):
            target = (rs.parent / rel).resolve()
            try:
                embedded.add(str(target.relative_to(root.resolve())))
            except ValueError:
                return fail(f"embedded file outside repo: {rel} in {rs}")
    rc = 0
    for dockerfile in sorted(root.glob("Dockerfile*")):
        if not dockerfile.is_file():
            continue
        sources = copy_sources(dockerfile)
        for src in sources:
            if "*" not in src and not (root / src).exists():
                rc = fail(f"{dockerfile.name}: COPY source missing: {src}")
        if not covered("rust", sources) and "rust" not in sources:
            continue
        for path in sorted(embedded):
            if not covered(path, sources):
                rc = fail(f"{dockerfile.name}: embedded file {path} "
                          f"is not in its COPY set")
    return rc


def check_agents(root):
    rc = 0
    agents = root / "AGENTS.md"
    if not agents.exists():
        return fail("AGENTS.md missing")
    lines = len(agents.read_text(errors="replace").splitlines())
    if lines > 200:
        rc = fail(f"AGENTS.md is {lines} lines (limit 200)")
    claude = root / "CLAUDE.md"
    if not claude.exists() or "@AGENTS.md" not in claude.read_text(
            errors="replace"):
        rc = fail("CLAUDE.md must import @AGENTS.md")
    return rc


def check_pretooluse():
    try:
        payload = json.load(sys.stdin)
    except (json.JSONDecodeError, ValueError):
        return 0
    command = (payload.get("tool_input") or {}).get("command", "")
    for pattern, reason in PRETOOLUSE_BLOCKS:
        if pattern.search(command):
            print(f"Blocked by repo hook: {reason}.", file=sys.stderr)
            return 2
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".")
    parser.add_argument("--staged", action="store_true")
    parser.add_argument("--docker-copy", action="store_true")
    parser.add_argument("--agents", action="store_true")
    parser.add_argument("--pretooluse", action="store_true")
    parser.add_argument("--all", action="store_true")
    args = parser.parse_args()
    if args.pretooluse:
        return check_pretooluse()
    root = pathlib.Path(args.root)
    rc = 0
    if args.all or args.staged:
        rc |= check_staged(root)
    if args.all or args.docker_copy:
        rc |= check_docker_copy(root)
    if args.all or args.agents:
        rc |= check_agents(root)
    if rc == 0:
        print("hook checks passed")
    return rc


if __name__ == "__main__":
    sys.exit(main())
