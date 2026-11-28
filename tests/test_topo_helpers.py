"""Unit tests for the Mininet-free parts of topo/ (no root, no Mininet needed).

Live behaviour (pingall, tc, iperf3) is checked by ``python3 -m topo.topo
--check`` as root; these pin the parsing, validation and safety invariants.
"""
import os

import pytest

from topo import evidence, impair
from topo.netconf import TRANSIT_IFACES, find_node_pids

GOOD_TRACE = """traceroute to 10.0.1.10 (10.0.1.10), 8 hops max, 60 byte packets
 1  10.0.3.1  0.415 ms  0.414 ms  0.405 ms
 2  10.0.12.1  0.428 ms  *  0.421 ms
 3  10.0.1.10  0.690 ms  0.703 ms  0.703 ms
"""


def test_check_hops_accepts_expected_path():
    assert evidence.check_hops(GOOD_TRACE) == ["10.0.3.1", "10.0.12.1", "10.0.1.10"]


@pytest.mark.parametrize("bad", [
    GOOD_TRACE.replace(" 2  10.0.12.1", " 2  10.0.12.2"),        # wrong router
    GOOD_TRACE.replace(" 2  10.0.12.1  0.428 ms  *  0.421 ms", " 2  * * *"),  # silent hop
    "\n".join(GOOD_TRACE.splitlines()[:3]),                     # destination missing
    GOOD_TRACE + " 4  10.0.1.10  0.1 ms\n",                     # extra hop
    GOOD_TRACE.replace("0.703 ms  0.703 ms", "0.703 ms 10.0.9.9  0.703 ms"),  # mixed answers
])
def test_check_hops_rejects_anything_else(bad):
    with pytest.raises(evidence.RoutingEvidenceError):
        evidence.check_hops(bad)


def test_check_routes():
    r2 = ("10.0.1.0/24 via 10.0.12.1 dev r2-eth1 \n10.0.2.0/24 via 10.0.12.1 dev r2-eth1 \n"
          "10.0.3.0/24 dev r2-eth0 proto kernel scope link src 10.0.3.1 \n")
    evidence.check_routes("r2", r2)
    with pytest.raises(evidence.RoutingEvidenceError):
        evidence.check_routes("r2", r2.splitlines()[0])


def test_traceroute_source_is_last_lan_c_leecher():
    from common.addressing import active_leechers
    assert evidence.traceroute_source(active_leechers(16)) == "p16"
    assert evidence.traceroute_source(active_leechers(8)) == "p13"
    assert evidence.traceroute_source(active_leechers(3)) == "p12"
    with pytest.raises(evidence.RoutingEvidenceError):
        evidence.traceroute_source(active_leechers(2))


def test_netem_argv_matches_spec():
    assert impair.netem_argv("r1-eth2", 50, 5) == [
        "tc", "qdisc", "replace", "dev", "r1-eth2", "root", "netem",
        "rate", "100mbit", "delay", "50ms", "loss", "5%", "limit", "10000"]
    assert impair.netem_argv("r2-eth1", 0, 0)[8:14] == ["100mbit", "delay", "0ms", "loss", "0%", "limit"]
    assert impair.netem_argv("r2-eth1", 12.5, 0.5)[10] == "12.5ms"


@pytest.mark.parametrize("delay,loss", [
    (-1, 0), (0, -1), (0, 101), (float("nan"), 0), (float("inf"), 0),
    ("5ms; reboot", 0), (0, "5 loss 50"), (None, 0),
])
def test_netem_rejects_bad_values(delay, loss):
    with pytest.raises(ValueError):
        impair.netem_argv("r1-eth2", delay, loss)


class FakeNode(object):
    def __init__(self, name, outputs):
        self.name = name
        self.outputs = outputs
        self.calls = []

    def pexec(self, argv):
        self.calls.append(list(argv))
        return self.outputs.get(argv[0], ""), "", 0


def _fake_net(qdisc_text):
    return {node: FakeNode(node, {"tc": qdisc_text}) for node, _ in TRANSIT_IFACES}


def test_netem_drops_parses_tc_stats():
    text = ("qdisc netem 8001: root refcnt 13 limit 10000 delay 10ms loss 5% rate 100Mbit\n"
            " Sent 78907394 bytes 52962 pkt (dropped 12, overlimits 0 requeues 0) \n"
            " backlog 0b 0p requeues 0\n")
    assert impair.netem_drops(_fake_net(text)) == {"r1-eth2": 12, "r2-eth1": 12}
    assert impair.netem_drops(_fake_net("qdisc noqueue 0: root refcnt 2\n")) == {
        "r1-eth2": 0, "r2-eth1": 0}


def test_apply_transit_validates_before_touching_any_interface():
    net = _fake_net("")
    with pytest.raises(ValueError):
        impair.apply_transit(net, 10, 150)
    assert all(not node.calls for node in net.values())


def test_clear_transit_only_deletes_netem():
    net = _fake_net("qdisc noqueue 0: root refcnt 2\n")
    impair.clear_transit(net)
    assert all(call[:3] != ["tc", "qdisc", "del"] for n in net.values() for call in n.calls)


def _fake_proc(tmp_path, pid, argv, uid):
    d = tmp_path / str(pid)
    d.mkdir()
    (d / "cmdline").write_bytes(b"\0".join(a.encode() for a in argv) + b"\0")
    (d / "status").write_text("Name:\tbash\nUid:\t%s\t%s\t%s\t%s\n" % ((uid,) * 4))


def test_find_node_pids_exact_names_root_only(tmp_path):
    shell = ["bash", "--norc", "--noediting", "-is"]
    _fake_proc(tmp_path, 10, shell + ["mininet:r1"], 0)
    _fake_proc(tmp_path, 11, shell + ["mininet:p12"], 0)
    _fake_proc(tmp_path, 12, shell + ["mininet:r2"], 1000)    # look-alike by a normal user
    _fake_proc(tmp_path, 13, ["python3", "mininet:p1"], 0)     # not a node shell
    (tmp_path / "self").mkdir()
    found = find_node_pids(["r1", "r2", "p1", "p12"], proc_root=str(tmp_path))
    assert found == {"r1": 10, "p12": 11}


def test_find_node_pids_refuses_two_topologies(tmp_path):
    shell = ["bash", "--norc", "--noediting", "-is", "mininet:r1"]
    _fake_proc(tmp_path, 20, shell, 0)
    _fake_proc(tmp_path, 21, shell, 0)
    with pytest.raises(RuntimeError):
        find_node_pids(["r1"], proc_root=str(tmp_path))


def test_mininet_pexec_list_argv_bypasses_shell():
    """run_checked relies on Mininet's popen passing a list argv straight to
    mnexec without a shell; pin that so a Mininet upgrade cannot quietly turn
    our argv lists into shell strings."""
    node_mod = pytest.importorskip("mininet.node")
    captured = {}

    class Probe(node_mod.Node):
        def __init__(self):  # skip namespace creation
            self.pid = 4242

        def _popen(self, cmd, **kwargs):
            captured["cmd"] = cmd
            captured["shell"] = kwargs.get("shell", False)

    Probe().popen(["tc", "qdisc", "show", "dev", "r1-eth2;id"])
    assert captured["cmd"] == ["mnexec", "-da", "4242", "tc", "qdisc", "show", "dev", "r1-eth2;id"]
    assert not captured["shell"]


def test_lua_dissector_constants_match_protocol():
    """The dissector hard-codes port, max length and type numbers; keep them
    in step with common/ (common.protocol may not exist on every branch)."""
    protocol = pytest.importorskip("common.protocol")
    from common.addressing import PEER_PORT
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, "evidence", "p2pcn.lua")) as fh:
        lua = fh.read()
    assert "local PORT = %d" % PEER_PORT in lua
    assert "local MAX_FRAME_LEN = 262144 + 16" in lua and protocol.MAX_FRAME_LEN == 262144 + 16
    for number, name in protocol.MSG_NAMES.items():
        assert '[%d] = "%s"' % (number, name) in lua
