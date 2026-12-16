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
    # Realizable shared intent only: hostname + routed physical IPv4
    # + description + static route. No VLAN/SVI/access (router drones
    # reject those; rerun 96bd829 partial).
    # IOS-XE drone interfaces are GigabitEthernet0/0 and 0/1;
    # 0/0/0 rendered a section read-back never contains (f9c5acf
    # partial). Scope id is unchanged by the native-name fix.
    natives = {"eos": "Ethernet1", "iosxe": "GigabitEthernet0/0",
               "junos": "ge-0/0/0"}
    for vendor, cfg in m5a.VENDORS.items():
        intent = m5a.intent_for(vendor)
        assert intent["interfaces"][0]["id"] == "uplink1"
        assert {"resource_id": "interfaces.uplink1",
                "mode": "merged"} in intent["scope"]["resources"]
        assert intent["interfaces"][0]["native_name"] == natives[vendor]
        if vendor == "iosxe":
            payload = m5a.compile_intent(
                intent, plugin_name=cfg["plugin"]).payload
            assert "interface GigabitEthernet0/0\n" in payload
            assert "GigabitEthernet0/0/0" not in payload
        assert "vlans" not in intent
        result = m5a.compile_intent(intent, plugin_name=cfg["plugin"])
        assert "m5a-sw-01" in result.payload
        assert "10.0.100.1" in result.payload
        assert "m5a-uplink" in result.payload
        assert "198.51.100.0" in result.payload
        assert "vlan" not in result.payload.lower()
        # Own render diffs empty managed scope for every vendor.
        diff = m5a.diff_intent(intent, result.payload,
                               plugin_name=cfg["plugin"])
        assert diff.is_empty and not diff.merge_lines
        assert not diff.removal_lines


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

    def inspect_state(self, name):
        return {"Status": "exited", "ExitCode": 1}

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
        if line.startswith(("no ip route", "delete routing-options")):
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
    assert "ip address 10.0.100.1/24" in cli.commands
    assert cli.mode == "priv"
    assert result["error_lines"] == []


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
    # Entrypoint prepends --host/--data-dir/--registry-dir and the
    # binary parser is first-occurrence-wins: harness must not
    # duplicate them (its /data/junos was silently ignored).
    assert "--host" not in cfg["cmd"]
    assert "--data-dir" not in cfg["cmd"]
    assert "--registry-dir" not in cfg["cmd"]


def test_connect_retries_closed_connection_with_fresh_socket():
    # Docker published port accepts then closes while container
    # starts: CliError, not OSError. Must retry (Junos 96bd829).
    made = []

    def factory(host, port, timeout):
        sock = FakeSocket(
            [b""] if not made else [b"banner\n@@PROMPT@@ admin@jun>\n"])
        made.append(sock)
        return sock

    cli = m5a.DroneCli("127.0.0.1", 1, sock_factory=factory)
    assert cli.connect(retries=3, delay=0.01) == "banner"
    assert cli.connect_attempts == 2
    assert made[0].closed is True


def test_classify_unknown_preserved_is_distinct_verified():
    class Diff:
        class status:
            value = "partial_unknown_sections"
        merge_lines = []
        removal_lines = []
        unknown_sections = ["transceiver qsfp default-mode 4x10G"]
        unknown_lines = []
        is_empty = True

    ok = {"error_lines": [], "committed": None}
    assert m5a.classify(ok, Diff()) == \
        "applied-verified-with-unknown-preserved"
    # Apply errors never verify, even with empty managed diff.
    bad = {"error_lines": [{"command": "x"}], "committed": None}
    assert m5a.classify(bad, Diff()) == "divergent"


def test_connect_failure_evidence_has_logs_and_state(tmp_path):
    class DeadCli:
        def connect(self):
            raise m5a.CliError("cannot connect after 30 attempts")

        def close(self):
            pass

    ev = m5a.run_vendor("junos", docker=FakeDocker(),
                        cli_factory=lambda h, p: DeadCli(),
                        evidence_dir=tmp_path)
    assert ev["state"] == "unknown"
    assert ev["failed_stage"] == "connect"
    assert ev["container_logs"] == "fake logs"
    assert ev["container_state"]["Status"] == "exited"


def test_eos_converged_unknown_preserved_remove_failure_separate(tmp_path):
    # Regression f9c5acf: EOS diff managed_empty/is_empty True, payload
    # apply clean, unknown preserved, yet state was divergent. Harness
    # mode-line errors are not apply errors, and a failed remove is
    # recorded in remove_state without overwriting apply state.
    class EosCli(FakeCli):
        def cmd(self, line):
            if line == "terminal length 0":
                return "% Invalid input detected"
            out = super().cmd(line)
            if line.startswith("show ") and self.phase == "applied":
                return out + "\nrouter bgp 65001\n" \
                    " neighbor 10.0.0.2 remote-as 65002\n"
            if line.startswith("no ip route"):
                return "% Invalid input detected"
            return out

    ev = m5a.run_vendor(
        "eos", docker=FakeDocker(),
        cli_factory=lambda h, p: EosCli("eos"),
        evidence_dir=tmp_path)
    assert ev["diff"]["managed_empty"] is True
    assert ev["diff"]["is_empty"] is True
    assert ev["diff"]["unknown_preserved"] is True
    assert ev["apply"]["error_lines"] == []
    assert ev["apply"]["harness_error_lines"]
    assert ev["state"] == "applied-verified-with-unknown-preserved"
    assert ev["remove_state"] == "remove-failed"
    assert ev["stage"] == "done"


def test_classify_remove_states():
    ok = {"error_lines": [], "closed": False, "committed": None}
    assert m5a.classify_remove(ok, True) == \
        "remove-verified-baseline-restored"
    assert m5a.classify_remove(ok, False) == \
        "remove-applied-baseline-not-restored"
    bad = {"error_lines": [{"command": "x"}], "closed": False,
           "committed": None}
    assert m5a.classify_remove(bad, True) == "remove-failed"
    assert m5a.classify_remove(
        {"error_lines": [], "closed": True, "committed": None},
        False) == "remove-failed"


def test_post_remove_failure_preserves_apply_state(tmp_path):
    made = []

    class PostRemoveDies(FakeCli):
        def cmd(self, line):
            if line.startswith("show ") and self.phase == "removed":
                raise m5a.CliError("drone CLI closed connection")
            return super().cmd(line)

    class DeadShow:
        prompt = "fake#"

        def connect(self):
            return "fake banner"

        def cmd(self, line):
            if line.startswith("show "):
                raise m5a.CliError("drone CLI closed connection")
            return ""

        def close(self):
            pass

    def factory(host, port):
        cli = PostRemoveDies("eos") if not made else DeadShow()
        made.append(cli)
        return cli

    ev = m5a.run_vendor("eos", docker=FakeDocker(),
                        cli_factory=factory, evidence_dir=tmp_path)
    assert ev["state"] == "applied-verified"
    assert ev["remove_state"] == "remove-unknown"
    assert ev["failed_stage"] == "post-remove"


def test_iosxe_router_persona_default_lines_not_required():
    # Rerun 7b3f3df: IOS-XE drone (router persona) accepts but never
    # shows `ip routing` / `no switchport`; managed merge was exactly
    # those lines. persona=router declares the platform defaults in
    # the render; diff itself is unchanged (no silent line ignoring).
    intent = m5a.intent_for("iosxe")
    assert intent["target"]["persona"] == "router"
    payload = m5a.compile_intent(
        intent, plugin_name="cisco-iosxe").payload
    assert "ip routing" not in payload
    assert "no switchport" not in payload
    assert "ip address 10.0.100.1 255.255.255.0" in payload
    readback = (
        "hostname m5a-sw-01\n!\n"
        "interface GigabitEthernet0/0\n"
        " description m5a-uplink\n"
        " ip address 10.0.100.1 255.255.255.0\n"
        " no shutdown\n!\n"
        "interface GigabitEthernet0/1\n no ip address\n shutdown\n!\n"
        "ip route 198.51.100.0 255.255.255.0 10.0.100.254\n")
    diff = m5a.diff_intent(intent, readback, plugin_name="cisco-iosxe")
    assert diff.merge_lines == [] and diff.removal_lines == []
    # Switch/unset persona: absence means routing off / switchport,
    # so both lines are still required (diff not weakened).
    switch = m5a.copy.deepcopy(intent)
    del switch["target"]["persona"]
    payload = m5a.compile_intent(
        switch, plugin_name="cisco-iosxe").payload
    assert "ip routing" in payload and "no switchport" in payload
    diff = m5a.diff_intent(switch, readback, plugin_name="cisco-iosxe")
    assert diff.merge_lines == [
        "ip routing", "interface GigabitEthernet0/0", " no switchport"]


def test_remove_error_lines_named_in_evidence(tmp_path):
    # EOS/IOS remove-failed: `default interface ...` is valid
    # real-device CLI the drone does not implement. Evidence must
    # name the failing remove lines at top level.
    class DefaultRejects(FakeCli):
        def cmd(self, line):
            out = super().cmd(line)
            if line.startswith("default interface"):
                return "% Invalid input detected"
            return out

    ev = m5a.run_vendor(
        "eos", docker=FakeDocker(),
        cli_factory=lambda h, p: DefaultRejects("eos"),
        evidence_dir=tmp_path)
    assert ev["state"] == "applied-verified"
    assert ev["remove_state"] == "remove-failed"
    assert [r["command"] for r in ev["remove_error_lines"]] == [
        "default interface Ethernet1"]
    saved = json.loads((tmp_path / "m5a-eos.json").read_text())
    assert saved["remove_error_lines"][0]["command"] == \
        "default interface Ethernet1"
