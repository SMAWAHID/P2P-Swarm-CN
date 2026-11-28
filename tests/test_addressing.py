"""Tests for the static addressing plan in common/addressing.py (spec Section 4.1)."""
import ipaddress

import pytest

from common import addressing as a


def test_fixed_nodes_and_ports():
    assert a.TRACKER == ("tracker", "10.0.1.10")
    assert a.SEED == ("seed", "10.0.1.20")
    assert (a.TRACKER_PORT, a.PEER_PORT, a.CS_PORT) == (8000, 6881, 8080)
    assert a.LANS == {"A": "10.0.1.0/24", "B": "10.0.2.0/24", "C": "10.0.3.0/24"}
    assert a.GATEWAYS == {"A": "10.0.1.1", "B": "10.0.2.1", "C": "10.0.3.1"}
    assert a.UPLOAD_MBPS == {"leecher": 5, "seed": 20, "tracker": 100}
    assert a.DOWNLOAD_MBPS == 100 and a.TRANSIT_MBPS == 100


def test_leecher_table_matches_spec():
    expected = {}
    for n in range(1, 6):
        expected["p%d" % n] = ("10.0.1.%d" % (100 + n), "A")
    for n in range(6, 12):
        expected["p%d" % n] = ("10.0.2.%d" % (95 + n), "B")
    for n in range(12, 17):
        expected["p%d" % n] = ("10.0.3.%d" % (89 + n), "C")
    assert a.LEECHERS == expected


def test_every_address_is_unique_and_inside_its_lan():
    ips = [ip for ip, _ in a.LEECHERS.values()] + [a.TRACKER[1], a.SEED[1]] + list(a.GATEWAYS.values())
    assert len(ips) == len(set(ips))
    for name, (ip, lan) in a.LEECHERS.items():
        assert ipaddress.ip_address(ip) in ipaddress.ip_network(a.LANS[lan]), name
    for lan, gw in a.GATEWAYS.items():
        assert a.lan_of_ip(gw) == lan


def test_activation_order_is_round_robin():
    assert a.LEECHER_ORDER == ["p1", "p6", "p12", "p2", "p7", "p13", "p3", "p8",
                               "p14", "p4", "p9", "p15", "p5", "p10", "p16", "p11"]
    assert sorted(a.LEECHER_ORDER) == sorted(a.LEECHERS)
    for n in range(3, 17):
        assert {a.LEECHERS[p][1] for p in a.active_leechers(n)} == {"A", "B", "C"}


@pytest.mark.parametrize("n", [1, 2, 4, 8, 16])
def test_active_leechers_prefix(n):
    assert a.active_leechers(n) == a.LEECHER_ORDER[:n]


@pytest.mark.parametrize("n", [0, -1, 17])
def test_active_leechers_rejects_out_of_range(n):
    with pytest.raises(ValueError):
        a.active_leechers(n)


@pytest.mark.parametrize("ip, lan", [
    ("10.0.1.10", "A"), ("10.0.1.20", "A"), ("10.0.1.105", "A"), ("10.0.2.106", "B"),
    ("10.0.3.101", "C"), ("10.0.12.1", None), ("10.0.12.2", None), ("127.0.0.1", None),
    ("not-an-ip", None), ("", None), (None, None),
])
def test_lan_of_ip(ip, lan):
    assert a.lan_of_ip(ip) == lan
