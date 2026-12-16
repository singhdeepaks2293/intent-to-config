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


def test_cli_apply_lines_never_inserts_blind_exit():
    # Regression (first M5a server run): blind section exits walked
    # config -> priv -> user EXEC and closed the drone session.
    payload = ("vlan 100\n name users\n!\ninterface Ethernet1\n"
               "   switchport mode access\n!\nhostname m5a-sw-01\n"
               "exit\nend\nlogout\n")
    assert m5a.cli_apply_lines(payload) == [
        "vlan 100", "name users", "interface Ethernet1",
        "switchport mode access", "hostname m5a-sw-01"]
    assert m5a.cli_apply_steps(payload)[0] == ("vlan 100", True)
    assert m5a.cli_apply_steps(payload)[1] == ("name users", False)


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
        self.prompt = "fake>"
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
        if line == "configure":
            self.prompt = "user@fake#"
        elif line == "configure terminal":
            self.prompt = "fake(config)#"
        elif line == "end":
            self.prompt = "fake#"
        elif line == "exit" and self.vendor == "junos":
            self.prompt = "user@fake>"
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


class DroneModeCli:
    """Router-drone mode semantics (router-core cli.rs): no vlan
    global command / config-vlan mode; exit config->priv, priv->user,
    user->session ended (connection closed)."""

    def __init__(self):
        self.mode = "user"
        self.prompt = "m5a-eos>"
        self.commands = []
        self.exits_from = []

    def cmd(self, line):
        self.commands.append(line)
        if line == "enable":
            self.mode, self.prompt = "priv", "m5a-eos#"
        elif line == "configure terminal":
            self.mode, self.prompt = "config", "m5a-eos(config)#"
        elif line.startswith("interface "):
            self.mode = "config-if"
            self.prompt = "m5a-eos(config-if-Et1)#"
        elif line == "exit":
            self.exits_from.append(self.mode)
            if self.mode == "config-if":
                self.mode, self.prompt = "config", "m5a-eos(config)#"
            elif self.mode == "config":
                self.mode, self.prompt = "priv", "m5a-eos#"
            elif self.mode == "priv":
                self.mode, self.prompt = "user", "m5a-eos>"
            else:
                raise m5a.CliError("drone CLI closed connection")
        elif line == "end":
            self.mode, self.prompt = "priv", "m5a-eos#"
        elif line.startswith(("vlan ", "name ")):
            return "% Invalid input detected"
        return ""


def test_apply_never_exits_from_config_or_exec_modes():
    cli = DroneModeCli()
    payload = m5a.compile_intent(
        m5a.intent_for("eos"), plugin_name="arista-eos").payload
    result = m5a.apply_payload(cli, "cli", payload)
    # exit only ever sent from a proven submode; session survives,
    # hostname (last top-level line) reached, end from config mode.
    assert cli.exits_from and set(cli.exits_from) == {"config-if"}
    assert cli.commands[-1] == "end"
    assert "hostname m5a-sw-01" in cli.commands
    assert cli.mode == "priv"
    # vlan errors recorded honestly, not hidden.
    assert any("vlan 100" == r["command"]
               for r in result["error_lines"])


def test_apply_records_lines_incrementally_on_close():
    class ClosingCli(DroneModeCli):
        def cmd(self, line):
            if line.startswith("interface "):
                raise m5a.CliError("drone CLI closed connection")
            return super().cmd(line)

    lines = []
    with pytest.raises(m5a.CliError):
        m5a.apply_payload(ClosingCli(), "cli",
                          "vlan 100\n name users\ninterface Ethernet1\n",
                          results=lines)
    assert [r["command"] for r in lines][-1] == "interface Ethernet1"
    assert lines[-1]["closed"] is True
    assert len(lines) >= 4  # enable/terminal/configure/vlan/name kept


def test_run_vendor_reconnects_for_readback_after_apply_close(tmp_path):
    made = []

    def factory(host, port):
        cli = FakeCli("eos")
        if not made:  # first connection dies mid-apply
            orig = cli.cmd

            def dying(line, _orig=orig):
                if line == "configure terminal":
                    raise m5a.CliError("drone CLI closed connection")
                return _orig(line)
            cli.cmd = dying
        else:
            cli.phase = "applied"
        made.append(cli)
        return cli

    ev = m5a.run_vendor("eos", docker=FakeDocker(),
                        cli_factory=factory, evidence_dir=tmp_path)
    assert ev["stage"] == "done"
    assert ev["apply"]["closed"] is True
    assert ev["apply"]["lines"]  # incremental evidence survived
    assert ev["reconnects"]
    assert ev["readback"] and ev["diff"]["is_empty"] is True
    assert ev["state"] in ("partial", "divergent")  # not unknown


def test_junos_maps_console_port_not_ssh_port():
    cfg = m5a.VENDORS["junos"]
    assert cfg["container_port"] == 2200
    assert cfg["cmd"][cfg["cmd"].index("--console-port") + 1] == "2200"
