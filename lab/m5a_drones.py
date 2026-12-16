#!/usr/bin/env python3
"""M5a drone convergence harness — EMULATOR-verified, never device-verified.

Starts ISOLATED NetworkSandbox drone containers (own Rust EOS / IOS-XE /
Junos emulations, unique ``m5a-*`` names, free loopback host ports, tmp
data dirs), then per vendor:

  baseline capture -> baseline hash -> render shared intent -> apply via
  plaintext TCP CLI -> read back -> library diff (managed scope) ->
  report empty/divergent honestly -> remove attempt -> teardown always.

Evidence JSON: ``lab/evidence/m5a-<vendor>.json``. The label is
``emulator-verified`` at best; a drone is not a vendor device and this
harness must never be cited as vendor device verification (that is M5b,
real images). See docs/M5A-DRONES.md.

Drone CLI facts (NetworkSandbox source):
- EOS/IOS-XE ``router`` drones: ``daemon --tcp PORT --config PATH
  --hostname NAME --ports eth1,eth2 --no-dataplane``; plaintext telnet-
  style CLI, banner + ``@@PROMPT@@ <prompt>`` framing, no login; user
  EXEC ``host>``, ``enable`` (no secret by default) -> ``host#``,
  ``configure terminal`` -> ``host(config)#``, ``terminal length 0``
  disables paging, ``show running-config`` in priv EXEC.
- Junos drone: entrypoint prepends ``--host 0.0.0.0 --data-dir /data
  --registry-dir /lab-state`` and the binary's arg parser takes the
  FIRST occurrence, so harness passes only ``--port 2227
  --console-port 2200 --ports eth1,eth2 --no-dataplane`` (duplicating
  --host/--data-dir would be silently ignored). Unauthenticated TCP
  console, same ``@@PROMPT@@``
  framing, operational ``user@host>``, ``configure`` -> ``[edit]``
  ``user@host#``, candidate ``set``/``delete`` + ``commit``
  (``commit complete``), ``show configuration | display set``,
  ``rollback 0`` discards candidate.

Stdlib + intent_to_config only. Packet capture is an optional flag
(``--capture``): starts tcpdump on loopback if permitted; failure to
capture is recorded, never fatal, and sudo is never invoked.
"""

from __future__ import annotations

import argparse
import copy
import datetime
import json
import pathlib
import re
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "src"))

from intent_to_config import (  # noqa: E402
    BASELINE_HASH_ALGORITHM_VERSION,
    __version__ as LIB_VERSION,
    base_config_hash,
    compile_intent,
    diff_intent,
)

LABEL = "emulator-verified"
PROMPT_MARKER = "@@PROMPT@@"
ERROR_PATTERNS = [
    re.compile(p, re.I) for p in (
        r"^% ", r"\berror[: ]", r"syntax error", r"not implemented",
        r"invalid input", r"access denied", r"unknown command",
        r"incomplete command", r"ambiguous",
    )
]

# ---------------------------------------------------------------- intent

BASE_INTENT = {
    # Realizable on all three drones (source-verified): hostname,
    # physical routed interface description + IPv4 + no shutdown,
    # static route. VLAN/SVI/access intent was NOT realizable on the
    # router-persona EOS/IOS-XE drones (no vlan global command, SVI
    # rejected) — rerun 96bd829 partial/divergent; see M5A-DRONES.md.
    "intent_version": "1.0",
    "metadata": {"name": "m5a-drone-convergence"},
    "target": {"vendor": "cisco", "os_family": "ios-xe"},
    "scope": {"resources": [
        {"resource_id": "system", "mode": "merged"},
        {"resource_id": "interfaces.uplink1", "mode": "merged"},
        {"resource_id": "static_routes.lab-net", "mode": "merged"},
    ]},
    "system": {"hostname": "m5a-sw-01"},
    "interfaces": [
        # Scope id stays "uplink1"; native name must match the drone's
        # actual interfaces (GigabitEthernet0/0 and 0/1 on the IOS-XE
        # drone — 0/0/0 rendered a section read-back never contains,
        # rerun f9c5acf IOS-XE partial).
        {"id": "uplink1", "native_name": "GigabitEthernet0/0",
         "type": "physical", "mode": "routed",
         "description": "m5a-uplink", "enabled": True,
         "ipv4_addresses": ["10.0.100.1/24"]},
    ],
    "static_routes": [
        {"id": "lab-net", "prefix": "198.51.100.0/24",
         "next_hop": "10.0.100.254"},
    ],
}

VENDORS = {
    "eos": {
        "plugin": "arista-eos",
        "image": "networksandbox-router-eos:latest",
        "container_port": 2200,
        "cmd": ["daemon", "--tcp", "2200", "--config", "/data/startup-config",
                "--hostname", "m5a-eos", "--ports", "eth1,eth2",
                "--no-dataplane"],
        "target": {"vendor": "arista", "os_family": "eos"},
        "native": {"uplink1": "Ethernet1"},
        "show": "show running-config",
        "kind": "cli",
    },
    "iosxe": {
        "plugin": "cisco-iosxe",
        "image": "networksandbox-router-iosxe:latest",
        "container_port": 2200,
        "cmd": ["daemon", "--tcp", "2200", "--config", "/data/startup-config",
                "--hostname", "m5a-iosxe", "--ports", "eth1,eth2",
                "--no-dataplane"],
        # Drone is a router persona: ip routing / no switchport are
        # defaults it accepts but never shows in running-config
        # (rerun 7b3f3df IOS-XE divergent, managed merge exactly
        # those lines). persona=router makes the renderer declare
        # the same defaults; diff is not weakened.
        "target": {"vendor": "cisco", "os_family": "ios-xe",
                   "persona": "router"},
        "native": {"uplink1": "GigabitEthernet0/0"},
        "show": "show running-config",
        "kind": "cli",
    },
    "junos": {
        "plugin": "juniper-junos",
        "image": "networksandbox-drones-junos:latest",
        # Console port, NOT the SSH --port 2227: mapping 2227 gives an
        # SSH banner with no @@PROMPT@@ framing (first M5a run failure).
        "container_port": 2200,
        # Entrypoint prepends --host/--data-dir /data/--registry-dir;
        # parser is first-occurrence-wins, so do not duplicate them.
        "cmd": ["--port", "2227", "--console-port", "2200",
                "--ports", "eth1,eth2", "--no-dataplane"],
        "target": {"vendor": "juniper", "os_family": "junos",
                   "persona": "els"},
        # ge-0/0/0 = first --ports entry (eth1), positional mapping.
        "native": {"uplink1": "ge-0/0/0"},
        "show": "show configuration | display set",
        "kind": "junos",
    },
}


def intent_for(vendor: str) -> dict:
    cfg = VENDORS[vendor]
    intent = copy.deepcopy(BASE_INTENT)
    if cfg["target"]:
        intent["target"] = copy.deepcopy(cfg["target"])
    for iface in intent["interfaces"]:
        if iface["id"] in cfg["native"]:
            iface["native_name"] = cfg["native"][iface["id"]]
    return intent


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def line_errors(output: str) -> list[str]:
    return [ln for ln in output.splitlines()
            if any(p.search(ln.strip()) for p in ERROR_PATTERNS)]


# ------------------------------------------------------------------- CLI

class CliError(RuntimeError):
    pass


class DroneCli:
    """Socket client for @@PROMPT@@-framed drone consoles."""

    def __init__(self, host: str, port: int, timeout: float = 10.0,
                 sock=None, sock_factory=None):
        self.host, self.port, self.timeout = host, port, timeout
        self.sock = sock
        self._sock_factory = sock_factory or (
            lambda h, p, t: socket.create_connection((h, p), timeout=t))
        self.connect_attempts = 0
        self._buf = b""
        self.banner = ""
        self.prompt = ""

    def connect(self, retries: int = 30, delay: float = 1.0) -> str:
        # Retry CliError as well as OSError: docker's published port
        # accepts then closes/reset while the container is still
        # starting, which surfaces as "closed connection" (Junos
        # rerun 96bd829: stage=connect unknown, no retry happened
        # because only OSError was caught). Fresh socket + cleared
        # buffer per attempt, backoff capped at 3s.
        last = None
        wait = delay
        for attempt in range(retries):
            self.connect_attempts = attempt + 1
            try:
                if self.sock is None:
                    self.sock = self._sock_factory(
                        self.host, self.port, self.timeout)
                self.banner = self._read_until_prompt()
                return self.banner
            except (OSError, CliError) as exc:
                last = exc
                self.close()
                self._buf = b""
                if attempt + 1 < retries:
                    time.sleep(wait)
                    wait = min(wait * 1.5, 3.0)
        raise CliError(f"cannot connect to drone CLI {self.host}:"
                       f"{self.port} after {retries} attempts: {last}")

    def _read_until_prompt(self) -> str:
        deadline = time.monotonic() + self.timeout
        while True:
            text = self._buf.decode("utf-8", "replace")
            idx = text.rfind(PROMPT_MARKER)
            if idx >= 0 and "\n" in text[idx:]:
                head, _, tail = text.partition(PROMPT_MARKER)
                # prompt is the rest of the marker line; anything after
                # its newline belongs to the next response.
                prompt_line, _, rest = tail.partition("\n")
                # Only accept when marker starts a line (framing).
                if idx == 0 or text[idx - 1] == "\n":
                    self.prompt = prompt_line.strip()
                    self._buf = rest.encode()
                    return head.rstrip("\n")
            if time.monotonic() > deadline:
                raise CliError(
                    f"timeout waiting for prompt; got: {text[-300:]!r}")
            self.sock.settimeout(max(0.1, deadline - time.monotonic()))
            try:
                chunk = self.sock.recv(65536)
            except socket.timeout as exc:
                raise CliError("timeout waiting for prompt") from exc
            if not chunk:
                raise CliError("drone CLI closed connection")
            self._buf += chunk

    def cmd(self, line: str) -> str:
        self.sock.sendall((line + "\n").encode())
        return self._read_until_prompt()

    def close(self) -> None:
        if self.sock is not None:
            try:
                self.sock.close()
            finally:
                self.sock = None


def cli_apply_steps(payload: str) -> list[tuple[str, bool]]:
    """Payload -> (line, is_top_level) steps, NO inserted ``exit``.

    First M5a server run root cause: blindly inserting ``exit`` between
    sections walked the drone CLI out of the session. The router drone
    has no ``vlan`` global-config command and no config-vlan mode, so
    ``vlan 100``/``name users`` errored while staying in ``(config)#``;
    the inserted ``exit`` then went config -> priv EXEC, the next
    section ``exit`` priv -> user EXEC, and the next ``exit`` at user
    EXEC set ``ended`` and closed the connection (router-core cli.rs:
    config_common parent, exec_priv exit, exec_user exit). Section
    exits must therefore be prompt-driven, never blind (see
    apply_payload). Payload ``exit``/``end``/``logout`` lines are
    dropped defensively: the harness owns mode transitions.
    """
    steps = []
    for raw in payload.splitlines():
        if not raw.strip() or raw.strip() == "!":
            continue
        line = raw.strip()
        if line in ("exit", "end", "logout"):
            continue
        steps.append((line, raw[:1] not in (" ", "\t")))
    return steps


def cli_apply_lines(payload: str) -> list[str]:
    return [line for line, _ in cli_apply_steps(payload)]


def _in_submode(cli) -> bool:
    """True only when prompt proves a config submode, e.g. (config-if)#.

    ``(config)#`` itself is NOT a submode: ``exit`` there leaves config
    mode entirely, and repeated exits close the drone session.
    """
    return "(config-" in getattr(cli, "prompt", "")


def apply_payload(cli, kind: str, payload: str,
                  results: list | None = None) -> dict:
    """Apply one artifact payload; per-line results appended live.

    ``results`` may be the evidence list itself so lines are recorded
    incrementally and survive a mid-apply connection close. On
    CliError the failing line is recorded with ``closed: True`` and
    the error re-raised; caller reconnects for read-back.
    """
    if results is None:
        results = []

    def run(line: str, origin: str = "payload") -> str:
        try:
            out = cli.cmd(line)
        except CliError as exc:
            results.append({"command": line, "output": "",
                            "errors": [str(exc)], "closed": True,
                            "origin": origin})
            raise
        results.append({"command": line, "output": out,
                        "errors": line_errors(out), "origin": origin})
        return out

    if kind == "junos":
        run("configure", origin="harness")
        for raw in payload.splitlines():
            if raw.strip() and raw.strip() not in ("exit", "logout"):
                run(raw.strip())
        commit_out = run("commit", origin="harness")
        # exit only from config mode (# prompt); at operational > it
        # would log the session out. Unknown prompt (fakes): legacy.
        if not getattr(cli, "prompt", "").endswith(">"):
            run("exit", origin="harness")
        committed = "commit complete" in commit_out
    else:
        run("enable", origin="harness")
        run("terminal length 0", origin="harness")
        run("configure terminal", origin="harness")
        for line, top_level in cli_apply_steps(payload):
            if top_level:
                # Leave submode(s) only when prompt proves we are in
                # one; never exit from (config)# / priv / user EXEC.
                for _ in range(3):
                    if not _in_submode(cli):
                        break
                    run("exit", origin="harness")
            run(line)
        # end only from a config mode; at priv/user EXEC it is at
        # best invalid. Unknown prompt (fakes): legacy behaviour.
        prompt = getattr(cli, "prompt", "")
        if "(config" in prompt or not prompt:
            run("end", origin="harness")
        committed = None
    # Only payload-line errors are apply errors. Harness mode lines
    # (enable/terminal/exit/end, Junos configure/commit/exit) are
    # recorded separately: rerun f9c5acf EOS converged (managed diff
    # empty, payload clean, unknown preserved) yet classified
    # divergent, i.e. a non-payload error was counted as an apply
    # error. A harness failure that actually blocks apply still
    # shows up as non-empty managed diff / committed=False.
    errors = [r for r in results
              if r["errors"] and r.get("origin", "payload") != "harness"]
    harness_errors = [r for r in results
                      if r["errors"] and r.get("origin") == "harness"]
    return {"lines": results, "error_lines": errors,
            "harness_error_lines": harness_errors,
            "committed": committed,
            "closed": any(r.get("closed") for r in results)}


def capture_config(cli: DroneCli, cfg: dict) -> str:
    if cfg["kind"] == "cli":
        cli.cmd("enable")
        cli.cmd("terminal length 0")
    return cli.cmd(cfg["show"])


# ---------------------------------------------------------------- docker

class DockerRunner:
    """Thin docker CLI wrapper; injectable for unit tests."""

    def __init__(self, run=subprocess.run):
        self._run = run

    def _call(self, args: list[str], timeout: int = 120) -> dict:
        proc = self._run(args, capture_output=True, text=True,
                         timeout=timeout)
        return {"args": args, "returncode": proc.returncode,
                "stdout": proc.stdout, "stderr": proc.stderr}

    def start(self, name: str, image: str, host_port: int,
              container_port: int, data_dir: str, cmd: list[str]) -> dict:
        return self._call([
            "docker", "run", "-d", "--name", name,
            "-p", f"127.0.0.1:{host_port}:{container_port}",
            "-v", f"{data_dir}:/data", image, *cmd])

    def image_id(self, image: str) -> str:
        r = self._call(["docker", "image", "inspect", "-f", "{{.Id}}",
                        image], timeout=30)
        return r["stdout"].strip() if r["returncode"] == 0 else "unknown"

    def inspect_state(self, name: str) -> dict:
        r = self._call(["docker", "inspect", "-f",
                        "{{json .State}}", name], timeout=30)
        if r["returncode"] != 0:
            return {"error": (r["stderr"] or r["stdout"]).strip()}
        try:
            return json.loads(r["stdout"])
        except ValueError:
            return {"raw": r["stdout"].strip()}

    def logs(self, name: str) -> str:
        r = self._call(["docker", "logs", "--tail", "50", name],
                       timeout=30)
        return (r["stdout"] + r["stderr"]).strip()

    def stop(self, name: str) -> dict:
        return self._call(["docker", "rm", "-f", name], timeout=60)


# ----------------------------------------------------------------- vendor

VERIFIED_STATES = ("applied-verified",
                   "applied-verified-with-unknown-preserved")


def classify(apply_result: dict, diff) -> str:
    """Managed merge/removal empty is the convergence criterion.

    Library ``diff.is_empty`` is already True for
    partial_unknown_sections when merge+removal are empty: unknown
    drone-default sections/lines were preserved untouched, reported
    separately, and do not block convergence — but the state name
    stays distinct so evidence never implies the whole read-back was
    understood. Apply errors or non-empty managed diff never verify.
    """
    if diff is None or diff.status.value == "unknown":
        return "unknown"
    managed_empty = not diff.merge_lines and not diff.removal_lines
    if apply_result.get("closed"):
        # Connection lost mid-apply never verifies, even if the
        # read-back happens to converge.
        return "partial" if not managed_empty else "divergent"
    if apply_result["error_lines"]:
        return "partial" if not managed_empty else "divergent"
    if apply_result.get("committed") is False:
        return "rejected"
    if not managed_empty:
        return "divergent"
    if diff.unknown_sections or diff.unknown_lines:
        return "applied-verified-with-unknown-preserved"
    return "applied-verified"


def _payload_errors(lines: list) -> list:
    return [r for r in lines
            if r["errors"] and r.get("origin", "payload") != "harness"]


def classify_remove(remove_apply: dict,
                    restored_baseline: bool | None) -> str:
    """Remove outcome, recorded separately from the apply state.

    A failed/unverified remove must never overwrite a verified apply
    state (and vice versa): evidence carries ``state`` for apply
    convergence and ``remove_state`` for the generated-inverse
    attempt. Generated inverse is not baseline restoration, so
    applied-but-not-restored is its own honest value.
    """
    if (remove_apply.get("error_lines") or remove_apply.get("closed")
            or remove_apply.get("committed") is False):
        return "remove-failed"
    if restored_baseline:
        return "remove-verified-baseline-restored"
    return "remove-applied-baseline-not-restored"


def run_vendor(vendor: str, docker: DockerRunner | None = None,
               cli_factory=None, evidence_dir: pathlib.Path | None = None,
               capture: bool = False, keep: bool = False) -> dict:
    cfg = VENDORS[vendor]
    docker = docker or DockerRunner()
    intent = intent_for(vendor)
    name = f"m5a-{vendor}-{int(time.time())}"
    host_port = free_port()
    evidence: dict = {
        "label": LABEL,
        "claim": "emulator-verified only; NOT vendor device-verified",
        "vendor": vendor,
        "plugin": cfg["plugin"],
        "image": cfg["image"],
        "image_id": docker.image_id(cfg["image"]),
        "container": name,
        "host_port": host_port,
        "started_at": datetime.datetime.now(
            datetime.timezone.utc).isoformat(),
        "versions": {"library": LIB_VERSION,
                     "hash_algorithm": BASELINE_HASH_ALGORITHM_VERSION},
        "intent": intent,
        "state": "unknown",
        "remove_state": "not-attempted",
        "remove_error_lines": [],
        "stage": "docker-start",
    }
    capture_proc = None
    with tempfile.TemporaryDirectory(prefix=f"m5a-{vendor}-") as data_dir:
        started = docker.start(name, cfg["image"], host_port,
                               cfg["container_port"], data_dir, cfg["cmd"])
        evidence["docker_run"] = started
        cli = None

        def reconnect(reason: str):
            nonlocal cli
            if cli is not None:
                cli.close()
            cli = (cli_factory or DroneCli)("127.0.0.1", host_port)
            banner = cli.connect()
            evidence.setdefault("reconnects", []).append(
                {"reason": reason, "banner": banner})
            return cli

        def capture(stage: str) -> str:
            evidence["stage"] = stage
            try:
                return capture_config(cli, cfg)
            except CliError:
                reconnect(f"{stage}: connection closed")
                return capture_config(cli, cfg)

        try:
            if started["returncode"] != 0:
                evidence["state"] = "unknown"
                evidence["error"] = "docker run failed"
                return evidence
            if capture:
                evidence["capture"] = _start_capture(vendor, host_port)
                capture_proc = evidence["capture"].pop("_proc", None)
            evidence["stage"] = "connect"
            cli = (cli_factory or DroneCli)("127.0.0.1", host_port)
            evidence["banner"] = cli.connect()
            evidence["connect_attempts"] = getattr(
                cli, "connect_attempts", None)
            baseline = capture("baseline")
            evidence["baseline"] = baseline
            evidence["baseline_hash"] = base_config_hash(
                baseline, plugin_name=cfg["plugin"])

            evidence["stage"] = "render"
            render = compile_intent(intent, plugin_name=cfg["plugin"])
            art = render.plan.artifacts[0]
            evidence["versions"]["renderer"] = (
                f"{art.provenance.renderer_name} "
                f"{art.provenance.renderer_version}")
            evidence["versions"]["intent_schema"] = (
                art.provenance.intent_version)
            evidence["artifact"] = {
                "type": art.artifact_type.value, "payload": art.payload,
                "warnings": art.warnings,
                "commit_model": art.commit_contract.model.value}
            evidence["intent_hash"] = art.provenance.intent_hash

            evidence["stage"] = "apply"
            evidence["apply"] = {"lines": [], "error_lines": [],
                                 "committed": None, "closed": False}
            try:
                apply_result = apply_payload(
                    cli, cfg["kind"], art.payload,
                    results=evidence["apply"]["lines"])
                evidence["apply"].update(apply_result)
            except CliError as exc:
                # Lines already recorded incrementally; reconnect so
                # read-back/diff still happen and state is honest
                # (partial/divergent), not blanket unknown.
                apply_result = evidence["apply"]
                apply_result["error_lines"] = _payload_errors(
                    apply_result["lines"])
                apply_result["closed"] = True
                apply_result["error"] = f"{type(exc).__name__}: {exc}"
                reconnect("apply: connection closed")

            readback = capture("readback")
            evidence["readback"] = readback
            evidence["readback_hash"] = base_config_hash(
                readback, plugin_name=cfg["plugin"])
            evidence["stage"] = "diff"
            diff = diff_intent(intent, readback, plugin_name=cfg["plugin"])
            evidence["diff"] = {
                "status": diff.status.value,
                "merge_lines": diff.merge_lines,
                "removal_lines": diff.removal_lines,
                "unknown_sections": diff.unknown_sections,
                "unknown_lines": diff.unknown_lines,
                "preserved_unmanaged": diff.preserved_unmanaged,
                "managed_empty": not diff.merge_lines
                and not diff.removal_lines,
                "unknown_preserved": bool(
                    diff.unknown_sections or diff.unknown_lines),
                "is_empty": diff.is_empty}
            evidence["state"] = classify(apply_result, diff)
            evidence["remove_state"] = "not-attempted"

            # Remove attempt (generated inverse; NOT baseline restore).
            # Its outcome goes in remove_state only; it never
            # overwrites the apply convergence state above.
            evidence["stage"] = "remove"
            remove = compile_intent(intent, operation="remove",
                                    plugin_name=cfg["plugin"])
            evidence["remove_payload"] = remove.payload
            evidence["remove_apply"] = {"lines": [], "error_lines": [],
                                        "committed": None,
                                        "closed": False}
            try:
                evidence["remove_apply"].update(apply_payload(
                    cli, cfg["kind"], remove.payload,
                    results=evidence["remove_apply"]["lines"]))
            except CliError as exc:
                evidence["remove_apply"]["error_lines"] = (
                    _payload_errors(evidence["remove_apply"]["lines"]))
                evidence["remove_apply"]["closed"] = True
                evidence["remove_apply"]["error"] = (
                    f"{type(exc).__name__}: {exc}")
                reconnect("remove: connection closed")
            post = capture("post-remove")
            evidence["post_remove"] = post
            evidence["post_remove_hash"] = base_config_hash(
                post, plugin_name=cfg["plugin"])
            evidence["remove_restored_baseline"] = (
                evidence["post_remove_hash"] is not None
                and evidence["post_remove_hash"]
                == evidence["baseline_hash"])
            # Top-level summary so a failed remove names its lines
            # without digging through remove_apply.lines (EOS/IOS
            # rerun: `default interface ...` is valid real-device
            # CLI the drone does not implement).
            evidence["remove_error_lines"] = [
                {"command": r["command"], "errors": r["errors"],
                 "output": r["output"]}
                for r in evidence["remove_apply"].get("error_lines", [])]
            evidence["remove_state"] = classify_remove(
                evidence["remove_apply"],
                evidence["remove_restored_baseline"])
            evidence["stage"] = "done"
        except Exception as exc:  # honest unknown, teardown still runs
            # Once apply convergence is classified, a remove /
            # post-remove failure is recorded in remove_state and
            # must not overwrite the apply state.
            if "diff" in evidence and evidence.get("state") != "unknown":
                if evidence.get("stage") in ("remove", "post-remove"):
                    evidence["remove_state"] = "remove-unknown"
                evidence["post_classify_error"] = (
                    f"{type(exc).__name__}: {exc}")
            else:
                evidence["state"] = "unknown"
            evidence["failed_stage"] = evidence.get("stage")
            evidence["error"] = f"{type(exc).__name__}: {exc}"
            try:
                evidence["container_logs"] = docker.logs(name)
            except Exception:
                pass
            try:
                evidence["container_state"] = docker.inspect_state(name)
            except Exception:
                pass
        finally:
            if cli is not None:
                cli.close()
            if capture_proc is not None:
                capture_proc.terminate()
            if not keep:
                evidence["teardown"] = docker.stop(name)
    evidence["finished_at"] = datetime.datetime.now(
        datetime.timezone.utc).isoformat()
    if evidence_dir is not None:
        evidence_dir.mkdir(parents=True, exist_ok=True)
        path = evidence_dir / f"m5a-{vendor}.json"
        path.write_text(json.dumps(evidence, indent=2, default=str))
        evidence["evidence_path"] = str(path)
    return evidence


def _start_capture(vendor: str, host_port: int) -> dict:
    """Optional tcpdump on loopback; never sudo, never fatal."""
    pcap = f"/tmp/m5a-{vendor}-{host_port}.pcap"
    try:
        proc = subprocess.Popen(
            ["tcpdump", "-i", "lo", "-w", pcap, f"tcp port {host_port}"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(0.5)
        if proc.poll() is not None:
            return {"pcap": pcap, "started": False,
                    "note": "tcpdump exited (permission?); capture "
                            "skipped, harness continued"}
        return {"pcap": pcap, "started": True, "_proc": proc}
    except OSError as exc:
        return {"pcap": pcap, "started": False, "note": str(exc)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--vendor", choices=[*VENDORS, "all"], default="all")
    ap.add_argument("--evidence-dir", default=str(
        pathlib.Path(__file__).parent / "evidence"))
    ap.add_argument("--capture", action="store_true",
                    help="optional tcpdump on loopback (no sudo)")
    ap.add_argument("--keep", action="store_true",
                    help="keep containers (debug; default teardown)")
    args = ap.parse_args(argv)
    vendors = list(VENDORS) if args.vendor == "all" else [args.vendor]
    rc = 0
    for vendor in vendors:
        ev = run_vendor(vendor, evidence_dir=pathlib.Path(args.evidence_dir),
                        capture=args.capture, keep=args.keep)
        print(f"{vendor}: state={ev['state']} "
              f"remove_state={ev.get('remove_state')} label={LABEL} "
              f"diff_empty={ev.get('diff', {}).get('is_empty')} "
              f"evidence={ev.get('evidence_path')}")
        if ev["state"] not in VERIFIED_STATES:
            rc = 1
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
