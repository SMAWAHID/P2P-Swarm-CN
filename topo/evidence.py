"""Routing evidence (spec section 11.1).

Collects ``ip route`` and ``ip addr`` on r1 and r2 and ``traceroute -n
10.0.1.10`` from the last LAN C leecher (p16 when N = 16), prints them, saves
them under an output directory and checks them against the topology:

* r1 routes 10.0.3.0/24 via 10.0.12.2; r2 routes 10.0.1.0/24 and 10.0.2.0/24
  via 10.0.12.1;
* the traceroute hops are exactly 10.0.3.1, 10.0.12.1, 10.0.1.10.

Any mismatch raises RoutingEvidenceError (exit code 1 from the CLI).

Two ways in:

* ``collect_routing(net, outdir)`` with a live Mininet object (harness, demo,
  ``python3 -m topo.topo --evidence DIR``);
* ``python3 -m topo.evidence --outdir DIR`` (what
  ``evidence/show_routing.sh`` runs) attaches with ``mnexec -a`` to the node
  shells of a topology started by another process, e.g. one sitting in the
  Mininet CLI.  Exit code 3 means no running topology was found.
"""

import argparse
import os
import re
import sys
import time
from typing import Callable, Dict, List, Optional, Sequence

from common.addressing import LEECHERS, LEECHER_ORDER, TRACKER
from topo.netconf import (R1_TRANSIT_IP, R2_TRANSIT_IP, find_node_pids,
                          run_checked, run_in_pid)

TRACEROUTE_TARGET = TRACKER[1]
EXPECTED_HOPS = ["10.0.3.1", R1_TRANSIT_IP, TRACEROUTE_TARGET]
EXPECTED_ROUTES = {
    "r1": ["10.0.3.0/24 via %s" % R2_TRANSIT_IP],
    "r2": ["10.0.1.0/24 via %s" % R1_TRANSIT_IP,
           "10.0.2.0/24 via %s" % R1_TRANSIT_IP],
}
# -w 2: per-probe timeout, -q 3: probes per hop, -m 8: no path here is longer.
# -N 1: one probe at a time. The default sends 16 at once, so every probe with
# TTL >= 3 reaches the tracker together and Linux's per-host ICMP rate limit
# (burst 6) drops some replies; about 1 run in 30 then showed hop 3 as "* * *".
TRACEROUTE_ARGV = ["traceroute", "-n", "-N", "1", "-w", "2", "-q", "3", "-m", "8",
                   TRACEROUTE_TARGET]

_IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_HOP_RE = re.compile(r"^\s*(\d+)\s+(.*)$")

Runner = Callable[[str, Sequence[str]], str]


class RoutingEvidenceError(RuntimeError):
    """The topology's routing does not match spec section 4.1 / 11.1."""


def traceroute_source(leecher_names):
    # type: (Sequence[str]) -> str
    """The LAN C leecher latest in LEECHER_ORDER among those present.

    LAN C leechers appear in LEECHER_ORDER as p12, p13, ..., p16, so this is
    p16 at N = 16 and p13 at N = 8.  Raises RoutingEvidenceError if no LAN C
    leecher exists (N < 3), since then no host's path crosses both routers.
    """
    present = set(leecher_names)
    lan_c = [n for n in LEECHER_ORDER if n in present and LEECHERS[n][1] == "C"]
    if not lan_c:
        raise RoutingEvidenceError(
            "no LAN C leecher in this topology (need N >= 3) to traceroute from")
    return lan_c[-1]


def parse_hops(text):
    # type: (str) -> List[List[str]]
    """IP addresses that answered at each hop of ``traceroute -n`` output,
    one list per hop in order (empty list for an all-'*' hop)."""
    hops = []
    for line in text.splitlines():
        if line.startswith("traceroute to"):
            continue
        m = _HOP_RE.match(line)
        if m:
            hops.append(_IP_RE.findall(m.group(2)))
    return hops


def check_hops(text):
    # type: (str) -> List[str]
    """Return the hop list if it matches EXPECTED_HOPS, else raise."""
    hops = parse_hops(text)
    problems = []
    if len(hops) != len(EXPECTED_HOPS):
        problems.append("expected %d hops, got %d" % (len(EXPECTED_HOPS), len(hops)))
    for i, (got, want) in enumerate(zip(hops, EXPECTED_HOPS), 1):
        if not got or set(got) != {want}:
            problems.append("hop %d: expected %s, got %s" % (i, want, got or "*"))
    if problems:
        raise RoutingEvidenceError("traceroute mismatch: %s\n%s"
                                   % ("; ".join(problems), text))
    return [h[0] for h in hops]


def check_routes(router, text):
    # type: (str, str) -> None
    """Raise unless every expected static route is in ``ip route`` output."""
    present = [" ".join(line.split()[:3]) for line in text.splitlines()]
    missing = [r for r in EXPECTED_ROUTES[router] if r not in present]
    if missing:
        raise RoutingEvidenceError("%s is missing route(s) %s:\n%s"
                                   % (router, missing, text))


def collect(run, leecher_names, outdir):
    # type: (Runner, Sequence[str], str) -> Dict[str, str]
    """Gather, print, save and check the routing evidence.

    ``run(node_name, argv)`` executes argv inside that node and returns its
    stdout.  Files written to ``outdir``: r1_ip_route.txt, r2_ip_route.txt,
    r1_ip_addr.txt, r2_ip_addr.txt, traceroute_<src>_to_tracker.txt and
    routing_evidence.txt (everything, with headers).  Files are saved before
    the checks run so a failing topology still leaves its evidence behind.
    Returns {file name: content}.
    """
    src = traceroute_source(leecher_names)
    sections = []  # (file name, header, output)
    for router in ("r1", "r2"):
        sections.append(("%s_ip_route.txt" % router, "%s# ip route" % router,
                         run(router, ["ip", "route"])))
        sections.append(("%s_ip_addr.txt" % router, "%s# ip addr" % router,
                         run(router, ["ip", "addr"])))
    trace = run(src, TRACEROUTE_ARGV)
    try:
        check_hops(trace)
    except RoutingEvidenceError:
        # A lost ICMP reply shows as "*"; one retry tells that apart from a
        # real routing fault, which fails again below.
        time.sleep(1.0)
        trace = run(src, TRACEROUTE_ARGV)
    sections.append(("traceroute_%s_to_tracker.txt" % src,
                     "%s# %s" % (src, " ".join(TRACEROUTE_ARGV)), trace))

    os.makedirs(outdir, exist_ok=True)
    stamp = time.strftime("%Y-%m-%d %H:%M:%S %z")
    files = {}
    combined = ["# routing evidence collected %s (time.time()=%.3f)\n"
                % (stamp, time.time())]
    for fname, header, out in sections:
        body = "%s\n%s\n" % (header, out.rstrip())
        files[fname] = body
        combined.append("\n%s" % body)
    files["routing_evidence.txt"] = "".join(combined)
    for fname, body in files.items():
        with open(os.path.join(outdir, fname), "w") as fh:
            fh.write(body)
    print(files["routing_evidence.txt"], end="")

    check_routes("r1", sections[0][2])
    check_routes("r2", sections[2][2])
    hops = check_hops(trace)
    print("\nOK: static routes present on r1 and r2; traceroute %s -> %s "
          "hops %s" % (src, TRACEROUTE_TARGET, " -> ".join(hops)))
    print("saved to %s" % os.path.abspath(outdir))
    return files


def collect_routing(net, outdir):
    # type: (object, str) -> Dict[str, str]
    """Collect routing evidence from a running Mininet ``net``."""
    names = [h.name for h in net.hosts if h.name in LEECHERS]
    return collect(lambda node, argv: run_checked(net[node], argv), names, outdir)


def attached_runner():
    # type: () -> Optional[tuple]
    """(runner, leecher names) for a topology started by another process,
    or None if no r1/r2 node shells are running."""
    pids = find_node_pids(["r1", "r2"] + LEECHER_ORDER)
    if "r1" not in pids or "r2" not in pids:
        return None
    names = [n for n in LEECHER_ORDER if n in pids]
    return (lambda node, argv: run_in_pid(pids[node], argv)), names


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Routing evidence from a topology already running in another "
                    "process, reached with mnexec -a (run as root).")
    parser.add_argument("--outdir", default="results/evidence")
    args = parser.parse_args(argv)
    if os.geteuid() != 0:
        print("must be run as root (mnexec needs it)", file=sys.stderr)
        return 2
    found = attached_runner()
    if found is None:
        print("no running Mininet topology (no r1/r2 node shells)", file=sys.stderr)
        return 3
    run, names = found
    try:
        collect(run, names, args.outdir)
    except RoutingEvidenceError as exc:
        print("ROUTING EVIDENCE FAILED: %s" % exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
