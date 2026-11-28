"""Mininet topology for the P2P swarm experiments (spec section 4).

    LAN A 10.0.1.0/24 --s1-- r1-eth0 r1 r1-eth2 ==transit 10.0.12.0/30== r2-eth1 r2 r2-eth0 --s3-- LAN C 10.0.3.0/24
    LAN B 10.0.2.0/24 --s2-- r1-eth1

* r1, r2: LinuxRouter (net.ipv4.ip_forward=1) with static routes.
* s1, s2, s3: OVSBridge, failMode standalone, no controller.
* host <-> switch: TCLink(use_tbf=True); host side shapes the host's upload
  (tbf on the host interface limits what the host sends), switch side shapes
  its download (tbf on the switch port limits what reaches the host).
  leecher 5 / 100, seed 20 / 100, tracker 100 / 100 Mbit/s.
* router <-> switch and the transit link: plain Link, no qdisc; the transit
  qdisc belongs to topo.impair.

API
---
``build_net(n_leechers, mode)`` returns a **started** Mininet: switches up,
routes installed and verified, ready for ``topo.impair.apply_transit`` and
for starting processes on hosts.  The caller owns it and must call
``net.stop()`` (use try/finally).  ``net.swarm_leechers`` lists the leecher
names created, in LEECHER_ORDER; ``net.swarm_mode`` is the mode.

CLI (as root, from the repo root)
---------------------------------
    python3 -m topo.topo [--n 16] [--mode p2p]     # summary, then Mininet CLI
    python3 -m topo.topo --n 16 --check            # self-test, exit 1 on failure
    python3 -m topo.topo --n 16 --evidence DIR     # routing evidence, then exit
"""

import argparse
import json
import os
import re
import subprocess
import sys
import time
from typing import List

from mininet.cli import CLI
from mininet.link import Link, TCLink
from mininet.log import setLogLevel
from mininet.net import Mininet
from mininet.node import Node, OVSBridge
from mininet.topo import Topo

from common.addressing import (DOWNLOAD_MBPS, GATEWAYS, LANS, LEECHERS, SEED,
                               TRACKER, UPLOAD_MBPS, active_leechers)
from topo.netconf import (R1_LAN_A, R1_LAN_B, R1_TRANSIT, R1_TRANSIT_IP,
                          R2_LAN_C, R2_TRANSIT, R2_TRANSIT_IP,
                          TRANSIT_PREFIXLEN, CommandError, run_checked)

MODES = ("p2p", "cs")
SWITCH_OF_LAN = {"A": "s1", "B": "s2", "C": "s3"}
# LAN -> (router, interface, port number); port numbers make eth<k> match.
ROUTER_PORT_OF_LAN = {"A": ("r1", R1_LAN_A, 0), "B": ("r1", R1_LAN_B, 1),
                      "C": ("r2", R2_LAN_C, 0)}
STATIC_ROUTES = {
    "r1": [(LANS["C"], R2_TRANSIT_IP)],
    "r2": [(LANS["A"], R1_TRANSIT_IP), (LANS["B"], R1_TRANSIT_IP)],
}


def _cidr(ip, lan):
    """'10.0.1.10' + 'A' -> '10.0.1.10/24' using the LAN's prefix length."""
    return "%s/%s" % (ip, LANS[lan].split("/")[1])


class LinuxRouter(Node):
    """A namespace node that forwards IPv4 and installs its static routes.

    ``routes`` is a list of (destination CIDR, next hop) installed with
    ``ip route replace`` once the node's interfaces are configured.
    """

    def config(self, routes=None, **params):
        result = super(LinuxRouter, self).config(**params)
        run_checked(self, ["sysctl", "-q", "-w", "net.ipv4.ip_forward=1"])
        for dst, via in routes or ():
            run_checked(self, ["ip", "route", "replace", dst, "via", via])
        return result


class SwarmTopo(Topo):
    """Two routers, three LANs, tracker + seed + the first N leechers."""

    def build(self, n_leechers=16):
        leechers = active_leechers(n_leechers)
        switch = {lan: self.addSwitch(name, cls=OVSBridge, failMode="standalone")
                  for lan, name in SWITCH_OF_LAN.items()}

        for router in ("r1", "r2"):
            first_lan = "A" if router == "r1" else "C"
            self.addHost(router, cls=LinuxRouter,
                         ip=_cidr(GATEWAYS[first_lan], first_lan),
                         routes=STATIC_ROUTES[router])

        # Explicit port numbers keep defaultIntf() = eth0 on both routers
        # whatever order the links are added in.
        for lan, (router, iface, port) in sorted(ROUTER_PORT_OF_LAN.items()):
            self.addLink(router, switch[lan], port1=port, intfName1=iface,
                         params1={"ip": _cidr(GATEWAYS[lan], lan)})
        self.addLink("r1", "r2", port1=2, port2=1,
                     intfName1=R1_TRANSIT, intfName2=R2_TRANSIT,
                     params1={"ip": "%s/%d" % (R1_TRANSIT_IP, TRANSIT_PREFIXLEN)},
                     params2={"ip": "%s/%d" % (R2_TRANSIT_IP, TRANSIT_PREFIXLEN)})

        self._shaped_host(TRACKER[0], TRACKER[1], "A", UPLOAD_MBPS["tracker"], switch)
        self._shaped_host(SEED[0], SEED[1], "A", UPLOAD_MBPS["seed"], switch)
        for name in leechers:
            ip, lan = LEECHERS[name]
            self._shaped_host(name, ip, lan, UPLOAD_MBPS["leecher"], switch)

    def _shaped_host(self, name, ip, lan, upload_mbps, switch):
        self.addHost(name, ip=_cidr(ip, lan), defaultRoute="via " + GATEWAYS[lan])
        self.addLink(name, switch[lan], cls=TCLink, use_tbf=True,
                     params1={"bw": upload_mbps}, params2={"bw": DOWNLOAD_MBPS})


def expected_hosts(leechers):
    return {"r1", "r2", TRACKER[0], SEED[0]} | set(leechers)


def verify_net(net, leechers):
    """Raise RuntimeError unless the running net is exactly what spec 4.1 says."""
    hosts = {h.name for h in net.hosts}
    if hosts != expected_hosts(leechers):
        raise RuntimeError("host set mismatch: got %s" % sorted(hosts))
    if {s.name for s in net.switches} != set(SWITCH_OF_LAN.values()):
        raise RuntimeError("switch set mismatch")
    for router, routes in STATIC_ROUTES.items():
        node = net[router]
        fwd = run_checked(node, ["sysctl", "-n", "net.ipv4.ip_forward"]).strip()
        if fwd != "1":
            raise RuntimeError("%s: ip_forward=%s" % (router, fwd))
        table = run_checked(node, ["ip", "route"])
        for dst, via in routes:
            if not re.search(r"^%s via %s " % (re.escape(dst), re.escape(via)),
                             table, re.M):
                raise RuntimeError("%s: route %s via %s missing:\n%s"
                                   % (router, dst, via, table))
    for name in sorted(hosts - {"r1", "r2"}):
        node = net[name]
        lan = LEECHERS[name][1] if name in LEECHERS else "A"
        table = run_checked(node, ["ip", "route"])
        if not re.search(r"^default via %s " % re.escape(GATEWAYS[lan]), table, re.M):
            raise RuntimeError("%s: default route via %s missing:\n%s"
                               % (name, GATEWAYS[lan], table))


def build_net(n_leechers, mode="p2p"):
    """Build and START the topology with the first ``n_leechers`` leechers.

    ``mode`` ("p2p" or "cs") does not change the topology; it is recorded as
    ``net.swarm_mode`` for callers.  Returns the started Mininet (caller must
    ``net.stop()``).  On any failure the partial network is stopped and the
    exception re-raised.  Raises ValueError for a bad mode or N.
    """
    if mode not in MODES:
        raise ValueError("mode must be one of %s, got %r" % (MODES, mode))
    leechers = active_leechers(n_leechers)
    net = Mininet(topo=SwarmTopo(n_leechers=n_leechers), switch=OVSBridge,
                  controller=None, link=Link, build=False)
    try:
        net.build()
        net.start()
        verify_net(net, leechers)
    except BaseException:
        net.stop()
        raise
    net.swarm_mode = mode
    net.swarm_leechers = leechers
    return net


def host_role(name):
    if name == TRACKER[0]:
        return "tracker"
    if name == SEED[0]:
        return "seed"
    return "leecher"


def summary(net):
    """Human-readable table of the running topology."""
    rows = ["%-8s %-4s %-12s %-10s %s" % ("node", "lan", "ip", "gateway", "tbf up/down Mbit/s")]
    for name in [TRACKER[0], SEED[0]] + list(net.swarm_leechers):
        lan = LEECHERS[name][1] if name in LEECHERS else "A"
        rows.append("%-8s %-4s %-12s %-10s %s/%s" % (
            name, lan, net[name].IP(), GATEWAYS[lan],
            UPLOAD_MBPS[host_role(name)], DOWNLOAD_MBPS))
    for router in ("r1", "r2"):
        intfs = ", ".join("%s=%s" % (i.name, i.IP()) for i in net[router].intfList()
                          if i.name != "lo")
        rows.append("%-8s %s" % (router, intfs))
    rows.append("switches: %s (OVSBridge, standalone); mode=%s; N=%d"
                % (", ".join(s.name for s in net.switches), net.swarm_mode,
                   len(net.swarm_leechers)))
    return "\n".join(rows)


# ---------------------------------------------------------------- self-check

IPERF_PORT = 5201
_RATE_RE = re.compile(r"\brate (\d+(?:\.\d+)?)([KMG]?)bit\b")
_RTT_RE = re.compile(r"= ([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+) ms")
_LOSS_RE = re.compile(r"([\d.]+)% packet loss")


def _peer_intf(intf):
    link = intf.link
    return link.intf2 if link.intf1 is intf else link.intf1


def _tbf_rate_mbit(text):
    """Rate of the tbf root qdisc in ``tc qdisc show`` output, in Mbit/s."""
    for line in text.splitlines():
        if line.startswith("qdisc tbf") and " root " in line:
            m = _RATE_RE.search(line)
            if m:
                scale = {"": 1e-6, "K": 1e-3, "M": 1.0, "G": 1e3}[m.group(2)]
                return float(m.group(1)) * scale
    return None


def check_shaping(net, name, want_up, want_down):
    """Print tc -s qdisc for both ends of ``name``'s access link and check the
    tbf rates.  Returns a list of failure strings."""
    host = net[name]
    hintf = host.defaultIntf()
    sintf = _peer_intf(hintf)
    failures = []
    for node, intf, want, what in ((host, hintf, want_up, "upload"),
                                   (sintf.node, sintf, want_down, "download")):
        out = run_checked(node, ["tc", "-s", "qdisc", "show", "dev", intf.name])
        print("--- %s %s (%s %s): tc -s qdisc show dev %s\n%s"
              % (node.name, intf.name, name, what, intf.name, out.rstrip()))
        rate = _tbf_rate_mbit(out)
        if rate is None or abs(rate - want) > 0.01 * want:
            failures.append("%s %s tbf rate %s, want %s Mbit" % (name, what, rate, want))
    return failures


def iperf_mbps(net, client, reverse):
    """TCP goodput client->tracker (or tracker->client with reverse) in Mbit/s,
    from iperf3's receiver-side total, first second omitted."""
    argv = ["iperf3", "-c", TRACKER[1], "-p", str(IPERF_PORT), "-t", "6",
            "-O", "1", "-J", "--connect-timeout", "3000"]
    if reverse:
        argv.append("-R")
    out = run_checked(net[client], argv)
    report = json.loads(out)
    return report["end"]["sum_received"]["bits_per_second"] / 1e6


def ping_stats(net, src, count, interval, ok_codes=(0,)):
    """(avg RTT ms or None, loss %) for ping src -> tracker."""
    out = run_checked(net[src], ["ping", "-n", "-q", "-c", str(count), "-i",
                                 str(interval), "-W", "2", TRACKER[1]], ok_codes)
    loss = _LOSS_RE.search(out)
    rtt = _RTT_RE.search(out)
    print(out.rstrip())
    return (float(rtt.group(2)) if rtt else None,
            float(loss.group(1)) if loss else 100.0)


def _wait_listening(node, port, timeout_s=5.0):
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        out = run_checked(node, ["ss", "-Hltn", "sport = :%d" % port])
        if out.strip():
            return
        time.sleep(0.1)
    raise CommandError("%s: nothing listening on %d" % (node.name, port))


def run_iperf_checks(net, src):
    """Upload/download goodput checks.  Returns (failures, results)."""
    leecher = net.swarm_leechers[0]
    up = UPLOAD_MBPS["leecher"]
    cases = [  # (label, client, reverse, low, high)
        ("%s upload" % leecher, leecher, False, 0.85 * up, 1.02 * up),
        ("%s download" % leecher, leecher, True, 0.85 * DOWNLOAD_MBPS, 1.02 * DOWNLOAD_MBPS),
        ("seed upload", SEED[0], False, 0.85 * UPLOAD_MBPS["seed"], 1.02 * UPLOAD_MBPS["seed"]),
    ]
    if src is not None and src != leecher:
        cases[2:2] = [
            ("%s upload (across transit)" % src, src, False, 0.85 * up, 1.02 * up),
            ("%s download (across transit)" % src, src, True,
             0.85 * DOWNLOAD_MBPS, 1.02 * DOWNLOAD_MBPS),
        ]
    tracker = net[TRACKER[0]]
    failures, results = [], {}
    # Shaped 100 Mbit paths have ~30 KB of tbf queue (Mininet's default
    # latency), so a CPU-starved host shows up as low goodput; print the load
    # so a failure here can be told apart from a topology fault.
    print("load average (1/5/15 min): %.2f %.2f %.2f" % os.getloadavg())
    for label, client, reverse, low, high in cases:
        # A fresh one-shot server per test: a long-lived `iperf3 -s` closes
        # and re-opens its listening socket after every test, and a client
        # arriving in that window is refused (seen intermittently here).
        server = tracker.popen(["iperf3", "-s", "-1", "-p", str(IPERF_PORT)],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            _wait_listening(tracker, IPERF_PORT)
            mbps = iperf_mbps(net, client, reverse)
        finally:
            try:
                server.wait(5)  # -1: exits by itself once the test is over
            except subprocess.TimeoutExpired:
                server.terminate()
                server.wait(5)
        results[label] = mbps
        ok = low <= mbps <= high
        print("iperf3 %-40s %7.2f Mbit/s  (accept %.1f..%.1f) %s"
              % (label, mbps, low, high, "ok" if ok else "FAIL"))
        if not ok:
            failures.append("iperf3 %s = %.2f Mbit/s" % (label, mbps))
    return failures, results


def run_impair_checks(net, src):
    """netem on the transit: delay shows in RTT, loss shows in drop counters."""
    from topo import impair
    failures = []

    impair.apply_transit(net, 50, 0)
    print("\n*** transit delay 50 ms each way, loss 0%")
    impair.show_qdiscs(net)
    avg, _ = ping_stats(net, src, 10, 0.2)
    print("ping %s -> tracker avg RTT %s ms (expect 100 ms + small baseline)" % (src, avg))
    if avg is None or not 100.0 <= avg <= 110.0:
        failures.append("RTT under 50 ms one-way delay = %s ms" % avg)

    impair.apply_transit(net, 10, 5)
    print("\n*** transit delay 10 ms each way, loss 5%")
    before = impair.netem_drops(net)
    impair.show_qdiscs(net)
    _, loss = ping_stats(net, src, 300, 0.01, ok_codes=(0, 1))
    after = impair.netem_drops(net)
    impair.show_qdiscs(net)
    print("netem drops before %s after %s; ping loss %.1f%% (expect ~9.75%% = "
          "1-0.95^2)" % (before, after, loss))
    for iface in before:
        if after[iface] <= before[iface]:
            failures.append("%s netem drop counter did not increase" % iface)
    if not 2.0 <= loss <= 20.0:
        failures.append("ping loss %.1f%% under 5%% loss each way" % loss)

    impair.clear_transit(net)
    left = "".join(impair.qdisc_text(net).values())
    if "netem" in left:
        failures.append("clear_transit left a netem qdisc:\n" + left)
    else:
        print("clear_transit: no netem on transit interfaces")
    return failures


def run_check(net):
    """Self-test of spec step 5.  Returns a list of failure strings."""
    from topo import evidence, impair
    failures = []  # type: List[str]

    def step(title, fn):
        print("\n" + "=" * 8 + " " + title)
        try:
            failures.extend(fn() or [])
        except Exception as exc:  # report and continue with the other steps
            failures.append("%s: %s: %s" % (title, type(exc).__name__, exc))
            print("ERROR: %s" % exc)

    def pingall():
        loss = net.pingAll()
        return [] if loss == 0 else ["pingall dropped %s%%" % loss]

    try:
        src = evidence.traceroute_source(net.swarm_leechers)
    except evidence.RoutingEvidenceError:
        src = None  # N < 3: no host behind r2, nothing crosses the transit

    def traceroute():
        if src is None:
            print("no LAN C leecher at N=%d: traceroute check skipped"
                  % len(net.swarm_leechers))
            return []
        out = run_checked(net[src], evidence.TRACEROUTE_ARGV)
        print(out.rstrip())
        print("hops: %s" % " -> ".join(evidence.check_hops(out)))
        return []

    def shaping():
        fails = check_shaping(net, net.swarm_leechers[0], UPLOAD_MBPS["leecher"], DOWNLOAD_MBPS)
        fails += check_shaping(net, SEED[0], UPLOAD_MBPS["seed"], DOWNLOAD_MBPS)
        fails += check_shaping(net, TRACKER[0], UPLOAD_MBPS["tracker"], DOWNLOAD_MBPS)
        return fails

    def transit_qdisc():
        impair.apply_transit(net, 0, 0)
        text = impair.show_qdiscs(net)
        fails = []
        for block in text.split("=== ")[1:]:
            if not ("qdisc netem" in block and "rate 100Mbit" in block
                    and "limit %d" % impair.NETEM_LIMIT_PKTS in block):
                fails.append("transit netem qdisc wrong:\n" + block)
        return fails

    print(summary(net))
    step("hosts and routes", lambda: verify_net(net, net.swarm_leechers))
    step("pingall", pingall)
    step("traceroute %s -> tracker" % src, traceroute)
    step("tbf caps on access links", shaping)
    step("netem on transit (E1 condition: rate 100mbit, no delay, no loss)", transit_qdisc)
    step("iperf3 goodput", lambda: run_iperf_checks(net, src)[0])
    if src is not None:
        step("transit impairments (ping %s -> tracker)" % src,
             lambda: run_impair_checks(net, src))
    else:
        print("\nN=%d: no leecher behind r2, so no path crosses the transit; "
              "impairment check skipped" % len(net.swarm_leechers))
    return failures


def main(argv=None):
    parser = argparse.ArgumentParser(description="P2P swarm Mininet topology (run as root).")
    parser.add_argument("--n", type=int, default=16, help="number of leechers (1..16)")
    parser.add_argument("--mode", choices=MODES, default="p2p")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--check", action="store_true",
                       help="run the non-interactive self-test and exit (1 on failure)")
    group.add_argument("--evidence", metavar="DIR",
                       help="collect routing evidence into DIR and exit")
    args = parser.parse_args(argv)

    # Keep our prints in order with Mininet's log output when redirected.
    sys.stdout.reconfigure(line_buffering=True)
    setLogLevel("info")
    net = build_net(args.n, args.mode)
    try:
        if args.check:
            failures = run_check(net)
            print("\n" + "=" * 8 + " result")
            if failures:
                print("CHECK FAILED (%d):" % len(failures))
                for f in failures:
                    print("  - " + f)
                return 1
            print("CHECK PASSED")
            return 0
        if args.evidence:
            from topo import evidence
            try:
                evidence.collect_routing(net, args.evidence)
            except evidence.RoutingEvidenceError as exc:
                print("ROUTING EVIDENCE FAILED: %s" % exc, file=sys.stderr)
                return 1
            return 0
        print(summary(net))
        CLI(net)
        return 0
    finally:
        net.stop()


if __name__ == "__main__":
    sys.exit(main())
