"""Static addressing plan for the Mininet topology (spec Section 4.1).

Pure data with no Mininet import, so the topology, harness, analysis and demo
can all share one source of truth.
"""
import ipaddress
from typing import Dict, List, Optional, Tuple

TRACKER = ("tracker", "10.0.1.10")
SEED = ("seed", "10.0.1.20")

TRACKER_PORT = 8000
PEER_PORT = 6881
CS_PORT = 8080

LANS = {"A": "10.0.1.0/24", "B": "10.0.2.0/24", "C": "10.0.3.0/24"}
GATEWAYS = {"A": "10.0.1.1", "B": "10.0.2.1", "C": "10.0.3.1"}


def _block(first: int, last: int, prefix: str, lan: str) -> Dict[str, Tuple[str, str]]:
    """Leechers p<first>..p<last> numbered .101 upward inside one LAN."""
    return {
        "p%d" % n: ("%s.%d" % (prefix, 101 + i), lan)
        for i, n in enumerate(range(first, last + 1))
    }


LEECHERS = {}  # type: Dict[str, Tuple[str, str]]
LEECHERS.update(_block(1, 5, "10.0.1", "A"))
LEECHERS.update(_block(6, 11, "10.0.2", "B"))
LEECHERS.update(_block(12, 16, "10.0.3", "C"))

LEECHER_ORDER = [
    "p1", "p6", "p12", "p2", "p7", "p13", "p3", "p8",
    "p14", "p4", "p9", "p15", "p5", "p10", "p16", "p11",
]

UPLOAD_MBPS = {"leecher": 5, "seed": 20, "tracker": 100}
DOWNLOAD_MBPS = 100
TRANSIT_MBPS = 100

_NETWORKS = {lan: ipaddress.ip_network(cidr) for lan, cidr in LANS.items()}


def active_leechers(n: int) -> List[str]:
    """First n leechers in round-robin activation order."""
    if not 1 <= n <= len(LEECHER_ORDER):
        raise ValueError("n must be between 1 and %d, got %r" % (len(LEECHER_ORDER), n))
    return LEECHER_ORDER[:n]


def lan_of_ip(ip: str) -> Optional[str]:
    """LAN letter ("A"/"B"/"C") containing ip, or None if outside all LANs or unparsable."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    for lan, net in _NETWORKS.items():
        if addr in net:
            return lan
    return None
