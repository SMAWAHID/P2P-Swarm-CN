"""tc netem helpers for the r1 <-> r2 transit link (spec section 4.3).

Both directions are impaired: the same qdisc is installed as the root qdisc
of r1-eth2 (traffic towards LAN C) and of r2-eth1 (traffic towards LANs A/B),
so ``delay_ms_one_way`` adds that much to each direction and an RTT across
the transit grows by twice the value.

The transit link is a plain Mininet ``Link`` (no TCLink), so these functions
are the only thing that ever puts a qdisc on those two interfaces.
"""

import math
import re
from typing import Dict

from topo.netconf import TRANSIT_IFACES, CommandError, run_checked

TRANSIT_RATE = "100mbit"

# netem holds every packet for the configured delay, so its queue must fit a
# full bandwidth-delay product or it tail-drops on its own and adds loss that
# was never asked for.  At 100 Mbit/s and the largest delay used (100 ms one
# way) that is 1.25 MB, about 830 full-size packets; netem's default limit of
# 1000 packets leaves almost no headroom once ACKs and bursts share the queue.
# 10000 packets is ~12x the BDP and still a bounded amount of memory.
NETEM_LIMIT_PKTS = 10000

_DROPPED_RE = re.compile(r"\(dropped (\d+),")


def _num(value, name, upper=None):
    # type: (object, str, float) -> str
    """Validate a non-negative finite number and format it for tc."""
    try:
        x = float(value)
    except (TypeError, ValueError):
        raise ValueError("%s must be a number, got %r" % (name, value))
    if math.isnan(x) or math.isinf(x) or x < 0 or (upper is not None and x > upper):
        raise ValueError("%s out of range: %r" % (name, value))
    return "%g" % x


def netem_argv(iface, delay_ms_one_way, loss_pct):
    """The exact tc command line apply_transit runs on one interface."""
    delay = _num(delay_ms_one_way, "delay_ms_one_way", upper=10000)
    loss = _num(loss_pct, "loss_pct", upper=100)
    return ["tc", "qdisc", "replace", "dev", iface, "root", "netem",
            "rate", TRANSIT_RATE, "delay", delay + "ms", "loss", loss + "%",
            "limit", str(NETEM_LIMIT_PKTS)]


def apply_transit(net, delay_ms_one_way, loss_pct):
    """Install ``netem rate 100mbit delay <d>ms loss <p>%`` on both transit
    interfaces.  ``replace`` makes it idempotent; call it again to change the
    condition.  Raises ValueError for bad numbers, CommandError if tc fails.
    """
    argvs = [(node, netem_argv(iface, delay_ms_one_way, loss_pct))
             for node, iface in TRANSIT_IFACES]
    for node, argv in argvs:
        run_checked(net[node], argv)


def clear_transit(net):
    """Remove the transit root qdisc, returning both interfaces to the kernel
    default.  Succeeds if there is nothing to remove."""
    for node, iface in TRANSIT_IFACES:
        current = run_checked(net[node], ["tc", "qdisc", "show", "dev", iface])
        if "netem" not in current:
            continue
        run_checked(net[node], ["tc", "qdisc", "del", "dev", iface, "root"])


def qdisc_text(net):
    # type: (object) -> Dict[str, str]
    """``tc -s qdisc show dev <iface>`` output for each transit interface."""
    return {iface: run_checked(net[node], ["tc", "-s", "qdisc", "show", "dev", iface])
            for node, iface in TRANSIT_IFACES}


def show_qdiscs(net):
    # type: (object) -> str
    """Print and return ``tc -s qdisc`` for r1-eth2 and r2-eth1."""
    outputs = qdisc_text(net)
    text = "".join("=== %s %s: tc -s qdisc show dev %s ===\n%s\n"
                   % (node, iface, iface, outputs[iface].rstrip())
                   for node, iface in TRANSIT_IFACES)
    print(text, end="")
    return text


def netem_drops(net):
    # type: (object) -> Dict[str, int]
    """Packets dropped so far by the netem root qdisc of each transit
    interface (0 if none installed)."""
    result = {}
    for iface, text in qdisc_text(net).items():
        drops = 0
        for block in text.split("qdisc ")[1:]:
            if block.startswith("netem"):
                m = _DROPPED_RE.search(block)
                if m is None:
                    raise CommandError("cannot parse netem stats on %s:\n%s"
                                       % (iface, text))
                drops = int(m.group(1))
        result[iface] = drops
    return result
