"""M5a drone harness unit tests — fake socket + fake docker, no Docker.

The harness label is emulator-verified, never vendor device-verified;
these tests pin that wording plus framing, apply sequencing, honest
classification, evidence shape, and guaranteed teardown.
"""

import importlib.util
import json
import pathlib

import pytest

LAB = pathlib.Path(__file__).resolve().parent.parent / "lab" / "m5a_drones.py"
spec = importlib.util.spec_from_file_location("m5a_drones", LAB)
m5a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m5a)


class FakeSocket:
    def __init__(self, chunks):
        self.chunks = list(chunks)
        self.sent = []
        self.closed = False

    def settimeout(self, _t):
        pass

    def recv(self, _n):
        return self.chunks.pop(0) if self.chunks else b""

    def sendall(self, data):
        self.sent.append(data)

    def close(self):
        self.closed = True


def test_prompt_framing_strips_marker_and_keeps_prompt():
    sock = FakeSocket([b"banner line\n@@PROMPT@@ router>\n",
                       b"output\n@@PROMPT@@ router#\n"])
    cli = m5a.DroneCli("127.0.0.1", 1, sock=sock)
    assert cli.connect(retries=1) == "banner line"
    assert cli.prompt == "router>"
    assert cli.cmd("enable") == "output"
    assert cli.prompt == "router#"
    assert sock.sent == [b"enable\n"]


def test_prompt_framing_split_chunks_and_timeout():
    sock = FakeSocket([b"ban", b"ner\n@@PRO", b"MPT@@ host>\n"])
    cli = m5a.DroneCli("127.0.0.1", 1, sock=sock)
    assert cli.connect(retries=1) == "banner"
    cli2 = m5a.DroneCli("127.0.0.1", 1, timeout=0.2,
                        sock=FakeSocket([b"no prompt here\n"]))
    with pytest.raises(m5a.CliError):
        cli2.connect(retries=1)


def test_cli_apply_lines_inserts_exit_between_sections():
    payload = ("vlan 100\n name users\n!\ninterface Ethernet1\n"
               "   switchport mode access\n!\nhostname m5a-sw-01\n")
    assert m5a.cli_apply_lines(payload) == [
        "vlan 100", "name users", "exit", "interface Ethernet1",
        "switchport mode access", "exit", "hostname m5a-sw-01"]


def test_intent_per_vendor_native_names_and_render():
    for vendor, cfg in m5a.VENDORS.items():
        intent = m5a.intent_for(vendor)
        result = m5a.compile_intent(intent, plugin_name=cfg["plugin"])
        assert "100" in result.payload
        assert "m5a-sw-01" in result.payload


class FakeDocker(m5a.DockerRunner):
    def __init__(self, fail_start=False):
        self.calls = []
        self.fail_start = fail_start

    def start(self, name, image, host_port, container_port, data_dir, cmd):
        self.calls.append(("start", name, image, host_port))
        return {"returncode": 1 if self.fail_start else 0,
                "stdout": "cid", "stderr": ""}

    def image_id(self, image):
        return "sha256:fake"

    def logs(self, name):
        return "fake logs"

    def stop(self, name):
        self.calls.append(("stop", name))
        return {"returncode": 0, "stdout": name, "stderr": ""}


class FakeCli:
    """Stateful drone: baseline -> applied readback -> removed baseline."""

    def __init__(self, vendor, diverge=False):
        self.vendor = vendor
        self.diverge = diverge
        self.phase = "baseline"
        self.commands = []
        cfg = m5a.VENDORS[vendor]
        intent = m5a.intent_for(vendor)
        self.applied = m5a.compile_intent(
            intent, plugin_name=cfg["plugin"]).payload
        self.baseline = ("hostname m5a-base\n!\n"
                         if cfg["kind"] == "cli"
                         else "set system host-name m5a-base\n")

    def connect(self):
        return "fake banner"

    def cmd(self, line):
        self.commands.append(line)
        if line.startswith("show "):
            if self.phase == "applied":
                return ("hostname other\n" if self.diverge
                        else self.applied)
            return self.baseline
        if "m5a-sw-01" in line:
            self.phase = "applied"
        if line.startswith(("no vlan", "delete vlans")):
            self.phase = "removed"
        if line == "commit":
            return "commit complete"
        return ""

    def close(self):
        pass


@pytest.mark.parametrize("vendor", ["eos", "iosxe", "junos"])
def test_run_vendor_applied_verified_and_teardown(vendor, tmp_path):
    docker = FakeDocker()
    ev = m5a.run_vendor(
        vendor, docker=docker,
        cli_factory=lambda h, p: FakeCli(vendor),
        evidence_dir=tmp_path)
    assert ev["label"] == "emulator-verified"
    assert "NOT vendor device-verified" in ev["claim"]
    assert ev["state"] == "applied-verified"
    assert ev["diff"]["is_empty"] is True
    assert ev["baseline_hash"] and ev["readback_hash"]
    assert ev["versions"]["renderer"]
    assert [c[0] for c in docker.calls] == ["start", "stop"]
    saved = json.loads((tmp_path / f"m5a-{vendor}.json").read_text())
    assert saved["state"] == "applied-verified"


def test_run_vendor_divergent_is_honest(tmp_path):
    ev = m5a.run_vendor(
        "eos", docker=FakeDocker(),
        cli_factory=lambda h, p: FakeCli("eos", diverge=True),
        evidence_dir=tmp_path)
    assert ev["state"] in ("divergent", "unknown")
    assert ev["state"] != "applied-verified"


def test_docker_start_failure_still_tears_down(tmp_path):
    docker = FakeDocker(fail_start=True)
    ev = m5a.run_vendor("eos", docker=docker, evidence_dir=tmp_path)
    assert ev["state"] == "unknown"
    assert [c[0] for c in docker.calls] == ["start", "stop"]


def test_junos_apply_uses_configure_commit_exit():
    cli = FakeCli("junos")
    result = m5a.apply_payload(cli, "junos",
                               "set vlans users vlan-id 100\n")
    assert cli.commands == ["configure", "set vlans users vlan-id 100",
                            "commit", "exit"]
    assert result["committed"] is True
    assert result["error_lines"] == []


def test_error_detection():
    assert m5a.line_errors("% Invalid input detected")
    assert m5a.line_errors("error: not implemented")
    assert m5a.line_errors("commit complete") == []
