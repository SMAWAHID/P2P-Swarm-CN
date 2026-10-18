#!/usr/bin/env python3
"""Render the architecture / addressing-plan and message-flow diagrams.

Usage (from the repo root, Python 3.8+ with matplotlib):

    python3 docs/make_diagrams.py [--out-dir docs]

Writes architecture.svg/.png and message_flow.svg/.png (PNG at 200 dpi, page
size A4 landscape).  Every IP address, port, interface name, link cap and the
leecher activation order is read from common.addressing, topo.netconf and
common.protocol, and the peer's request-depth, endgame and CLI defaults from
peer.peer and peer.picker, so the drawings cannot drift from the code.  The
file size and the tracker's interval / peer-list size are the named constants
below (the tracker module imports Flask, which this script does not need).
"""
import argparse
import math
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import matplotlib  # noqa: E402

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.lines import Line2D  # noqa: E402
from matplotlib.patches import Circle, FancyBboxPatch, Rectangle  # noqa: E402

from common.addressing import (CS_PORT, DOWNLOAD_MBPS, GATEWAYS, LANS,  # noqa: E402
                               LEECHER_ORDER, LEECHERS, PEER_PORT, SEED,
                               TRACKER, TRACKER_PORT, TRANSIT_MBPS,
                               UPLOAD_MBPS)
from common.manifest import DEFAULT_PIECE_SIZE  # noqa: E402
from common.protocol import (BITFIELD, HANDSHAKE, HANDSHAKE_PAYLOAD_LEN,  # noqa: E402
                             HAVE, INDEX_LEN, INFO_HASH_LEN, MAX_FRAME_LEN,
                             MSG_NAMES, PEER_ID_LEN, PIECE, PROTOCOL_TAG,
                             REQUEST)
from peer.peer import QUEUE_TIME, parse_args  # noqa: E402
from peer.picker import ENDGAME_MAX_COPIES  # noqa: E402
from topo.netconf import (R1_LAN_A, R1_LAN_B, R1_TRANSIT, R1_TRANSIT_IP,  # noqa: E402
                          R2_LAN_C, R2_TRANSIT, R2_TRANSIT_IP, TRANSIT_PREFIX)

FILE_SIZE = 52428800          # spec 5.1 / scripts/make_testfile.sh: 50 MiB
ANNOUNCE_INTERVAL_S = 10      # tracker.py --interval default
TRACKER_MAX_PEERS = 30        # tracker.py max_peers default

# Peer CLI defaults, read from the real parser (dummy required arguments).
PEER_DEFAULTS = parse_args(["--manifest", "m.json", "--tracker", "http://t",
                            "--seed", "--file", "f"])
PIPELINE = PEER_DEFAULTS.pipeline
MAX_CONNS = PEER_DEFAULTS.max_conns
LINGER = PEER_DEFAULTS.linger

NUM_PIECES = -(-FILE_SIZE // DEFAULT_PIECE_SIZE)
BITFIELD_BYTES = -(-NUM_PIECES // 8)

# Routing, derived from the addressing plan exactly as topo.topo.STATIC_ROUTES
# builds it (topo.topo itself imports Mininet, so it is not imported here).
ROUTER_TABLES = {
    "r1": [(LANS["A"], "dev " + R1_LAN_A, "connected"),
           (LANS["B"], "dev " + R1_LAN_B, "connected"),
           (TRANSIT_PREFIX, "dev " + R1_TRANSIT, "connected"),
           (LANS["C"], "via " + R2_TRANSIT_IP, "static")],
    "r2": [(LANS["C"], "dev " + R2_LAN_C, "connected"),
           (TRANSIT_PREFIX, "dev " + R2_TRANSIT, "connected"),
           (LANS["A"], "via " + R1_TRANSIT_IP, "static"),
           (LANS["B"], "via " + R1_TRANSIT_IP, "static")],
}
GW_IFACE = {"A": R1_LAN_A, "B": R1_LAN_B, "C": R2_LAN_C}
GW_ROUTER = {"A": "r1", "B": "r1", "C": "r2"}
SWITCH = {"A": "s1", "B": "s2", "C": "s3"}

# Page: A4 landscape; the axes use 100 x 70.7 data units with equal aspect,
# so 1 unit = 0.1169 in = 8.4 pt.
PAGE_IN = (11.69, 8.27)
W, H = 100.0, 100.0 * PAGE_IN[1] / PAGE_IN[0]
DPI = 200

SANS = "DejaVu Sans"
MONO = "DejaVu Sans Mono"
INK = "#1f2328"
MUTED = "#57606a"
LINK = "#8c959f"
LAN_FILL = {"A": "#eaf2fb", "B": "#eaf6ec", "C": "#fbf0e4"}
LAN_EDGE = {"A": "#4a7fb5", "B": "#4c9a5b", "C": "#c27a2c"}
DEVICE = "#2d3640"

# Okabe-Ito colours (colour-blind safe) plus a distinct line style each.
FLOW = {
    "announce": dict(color="#0072B2", ls="-", lw=2.0),
    "peer": dict(color="#D55E00", ls=(0, (5, 2.2)), lw=2.0),
    "http": dict(color="#009E73", ls=(0, (6, 2, 1.4, 2)), lw=2.0),
    "trace": dict(color="#9B4F96", ls=(0, (1.2, 1.6)), lw=2.2),
}


# ---------------------------------------------------------------- helpers
def new_page():
    fig = plt.figure(figsize=PAGE_IN, dpi=DPI)
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, W)
    ax.set_ylim(0, H)
    ax.set_aspect("equal")
    ax.axis("off")
    fig.patch.set_facecolor("white")
    return fig, ax


def rbox(ax, x, y, w, h, fc, ec, lw=1.0, r=0.5, z=3, ls="-"):
    p = FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0,rounding_size=%g" % r,
                       fc=fc, ec=ec, lw=lw, zorder=z, ls=ls)
    ax.add_patch(p)
    return p


def txt(ax, x, y, s, size=7.5, ha="left", va="center", weight="normal",
        color=INK, family=SANS, z=6, **kw):
    return ax.text(x, y, s, fontsize=size, ha=ha, va=va, fontweight=weight,
                   color=color, family=family, zorder=z, **kw)


def line(ax, pts, color=LINK, lw=1.2, ls="-", z=1, cap="butt"):
    xs, ys = zip(*pts)
    ax.add_line(Line2D(xs, ys, color=color, lw=lw, ls=ls, zorder=z,
                       solid_capstyle=cap, dash_capstyle=cap,
                       solid_joinstyle="miter"))


def arrowhead(ax, tail, tip, color, z=4, scale=11):
    """Solid arrowhead at ``tip`` pointing away from ``tail``."""
    ax.annotate("", xy=tip, xytext=tail, zorder=z,
                arrowprops=dict(arrowstyle="-|>", color=color, lw=0.01,
                                mutation_scale=scale, shrinkA=0, shrinkB=0))


def offset_polyline(pts, d):
    """Offset a polyline by d to the left of its direction (mitred corners)."""
    def normal(a, b):
        dx, dy = b[0] - a[0], b[1] - a[1]
        n = math.hypot(dx, dy)
        return -dy / n, dx / n

    out = []
    for i, p in enumerate(pts):
        if i == 0:
            nx, ny = normal(pts[0], pts[1])
        elif i == len(pts) - 1:
            nx, ny = normal(pts[-2], pts[-1])
        else:
            n1, n2 = normal(pts[i - 1], p), normal(p, pts[i + 1])
            k = 1.0 + n1[0] * n2[0] + n1[1] * n2[1]
            nx, ny = (n1[0] + n2[0]) / k, (n1[1] + n2[1]) / k
        out.append((p[0] + d * nx, p[1] + d * ny))
    return out


def save(fig, out_dir, stem):
    paths = []
    for ext in ("svg", "png"):
        path = os.path.join(out_dir, "%s.%s" % (stem, ext))
        kw = {"metadata": {"Date": None}} if ext == "svg" else {}
        fig.savefig(path, dpi=DPI, facecolor="white", **kw)
        paths.append(path)
    plt.close(fig)
    return paths


# ----------------------------------------------------------- architecture
LAN_Y0, LAN_Y1 = 36.6, 65.4
LAN_X = {"A": (1.0, 34.0), "B": (35.2, 66.4), "C": (67.6, 99.0)}
HOST_W = 17.2
HOST_X = {"A": 2.2, "B": 48.0, "C": 80.6}      # left edge of each host column
SW_X = {"A": 28.0, "B": 40.0, "C": 72.6}        # switch centre x
SW_W, SW_H = 5.4, 3.4
R1 = (34.0, 27.0, 20.0, 6.4)                    # centre x, centre y, w, h
R2 = (SW_X["C"], 27.0, 12.0, 6.4)
LEECH_H, BIG_H, GAP = 2.05, 3.55, 0.62


def hosts_of(lan):
    rows = []
    if lan == "A":
        rows.append(("tracker", TRACKER[1], BIG_H))
        rows.append(("seed", SEED[1], BIG_H))
    for name in sorted(LEECHERS, key=lambda n: int(n[1:])):
        ip, l = LEECHERS[name]
        if l == lan:
            rows.append((name, ip, LEECH_H))
    return rows


def draw_architecture(out_dir):
    fig, ax = new_page()
    txt(ax, 1.0, 69.0, "P2P swarm on Mininet: architecture and addressing plan",
        size=13, weight="bold")
    txt(ax, 1.0, 67.0,
        "3 LANs, 2 Linux routers, %d hosts.  Every host's default route is its LAN "
        "gateway; peer IPs seen by the tracker are request.remote_addr."
        % (2 + len(LEECHERS)), size=8, color=MUTED)

    anchors = {}   # host name -> (x, y) of the edge facing its switch
    sw_c = {}
    for lan in ("A", "B", "C"):
        x0, x1 = LAN_X[lan]
        rbox(ax, x0, LAN_Y0, x1 - x0, LAN_Y1 - LAN_Y0, LAN_FILL[lan], LAN_EDGE[lan],
             lw=1.4, r=0.9, z=0)
        txt(ax, x0 + 1.0, LAN_Y1 - 1.25, "LAN %s   %s" % (lan, LANS[lan]),
            size=10, weight="bold", color=LAN_EDGE[lan])
        txt(ax, x0 + 1.0, LAN_Y1 - 3.05,
            "gateway %s on %s  ·  switch %s (OVSBridge)"
            % (GATEWAYS[lan], GW_IFACE[lan], SWITCH[lan]), size=7.5, color=INK)
        # left in LAN A (switch on the right), right-aligned in B and C
        fx, fha = (x0 + 1.0, "left") if lan == "A" else (x1 - 1.0, "right")
        txt(ax, fx, LAN_Y0 + 1.1, "leecher links: TCLink, tc tbf up %d / down %d Mbps"
            % (UPLOAD_MBPS["leecher"], DOWNLOAD_MBPS), size=7, color=MUTED, ha=fha)

        rows = hosts_of(lan)
        total = sum(h for _, _, h in rows) + GAP * (len(rows) - 1)
        top = (LAN_Y1 - 4.4 + LAN_Y0 + 2.4) / 2.0 + total / 2.0
        mid = (LAN_Y1 - 4.4 + LAN_Y0 + 2.4) / 2.0
        sw_c[lan] = (SW_X[lan], mid)
        hx = HOST_X[lan]
        faces_right = lan == "A"
        for name, ip, h in rows:
            y = top - h
            top = y - GAP
            draw_host(ax, lan, name, ip, hx, y, h)
            ay = y + h / 2.0
            ax_ = hx + HOST_W if faces_right else hx
            anchors[name] = (ax_, ay)
            sx = SW_X[lan] - SW_W / 2.0 if faces_right else SW_X[lan] + SW_W / 2.0
            line(ax, [(ax_, ay), (sx, mid)], color=LINK, lw=1.0, z=1)
        draw_switch(ax, lan, SW_X[lan], mid)

    # router <-> switch and transit physical links
    r1x, r1y, r1w, r1h = R1
    r2x, r2y, r2w, r2h = R2
    for lan in ("A", "B", "C"):
        sx, sy = sw_c[lan]
        ry = (r1y if GW_ROUTER[lan] == "r1" else r2y) + r1h / 2.0
        line(ax, [(sx, sy - SW_H / 2.0), (sx, ry)], color=DEVICE, lw=1.3, z=1)
    line(ax, [(r1x + r1w / 2.0, r1y), (r2x - r2w / 2.0, r2y)], color=DEVICE, lw=3.2, z=1)

    draw_router(ax, "r1", R1)
    draw_router(ax, "r2", R2)

    # interface labels
    y_if = r1y + r1h / 2.0 + 2.2
    iface_label(ax, SW_X["A"] - 2.0, y_if, R1_LAN_A, GATEWAYS["A"], "right")
    iface_label(ax, SW_X["B"] - 2.2, y_if, R1_LAN_B, GATEWAYS["B"], "right")
    iface_label(ax, SW_X["C"] + 2.0, y_if, R2_LAN_C, GATEWAYS["C"], "left")
    iface_label(ax, r1x + r1w / 2.0 + 0.6, r1y - 2.6, R1_TRANSIT, R1_TRANSIT_IP, "left")
    iface_label(ax, r2x - r2w / 2.0 - 0.6, r2y - 2.6, R2_TRANSIT, R2_TRANSIT_IP, "right")
    tx = (r1x + r1w / 2.0 + r2x - r2w / 2.0) / 2.0
    txt(ax, tx, r1y + 6.1, "Transit %s (point-to-point)" % TRANSIT_PREFIX,
        size=7.8, ha="center", weight="bold")
    txt(ax, tx, r1y + 4.4, "netem: rate %dmbit," % TRANSIT_MBPS, size=7.4, ha="center")
    txt(ax, tx, r1y + 3.0, "delay/loss per experiment", size=7.4, ha="center")

    draw_flows(ax, anchors, sw_c)

    # routing tables
    route_box(ax, "r1", r1x - 11.5, 12.6)
    route_box(ax, "r2", r2x - 11.5, 12.6)
    draw_traceroute_box(ax, 86.0, 12.6)
    draw_caps_box(ax, 1.0, 12.6)
    draw_legend(ax, 1.0, 1.0)
    draw_activation(ax, 59.0, 1.0)
    return save(fig, out_dir, "architecture")


def draw_host(ax, lan, name, ip, x, y, h):
    big = h > LEECH_H
    ec = DEVICE if big else LAN_EDGE[lan]
    rbox(ax, x, y, HOST_W, h, "white", ec, lw=1.3 if big else 0.9, r=0.35, z=3)
    if not big:
        cy = y + h / 2.0
        txt(ax, x + 0.6, cy, name, size=7.8, weight="bold")
        txt(ax, x + 3.6, cy, ip, size=7.6, family=MONO)
        txt(ax, x + 9.9, cy, "TCP :%d" % PEER_PORT, size=7.2, family=MONO, color=MUTED)
        rank = LEECHER_ORDER.index(name) + 1
        txt(ax, x + HOST_W - 0.5, cy, "#%d" % rank, size=7, ha="right",
            color=LAN_EDGE[lan], weight="bold")
        return
    if name == "tracker":
        ports = "TCP :%d HTTP announce/scrape" % TRACKER_PORT
        caps = "tbf up %d / down %d Mbps" % (UPLOAD_MBPS["tracker"], DOWNLOAD_MBPS)
    else:
        ports = "TCP :%d peer wire, :%d HTTP" % (PEER_PORT, CS_PORT)
        caps = "tbf up %d / down %d Mbps (full copy)" % (UPLOAD_MBPS["seed"], DOWNLOAD_MBPS)
    txt(ax, x + 0.6, y + h - 0.85, name, size=8.2, weight="bold")
    txt(ax, x + 5.0, y + h - 0.85, ip, size=7.8, family=MONO, weight="bold")
    txt(ax, x + 0.6, y + h / 2.0 - 0.1, ports, size=7.0, family=MONO)
    txt(ax, x + 0.6, y + 0.75, caps, size=7.0, color=MUTED)


def draw_switch(ax, lan, cx, cy):
    rbox(ax, cx - SW_W / 2.0, cy - SW_H / 2.0, SW_W, SW_H, DEVICE, DEVICE, r=0.4, z=4)
    txt(ax, cx, cy + 0.55, SWITCH[lan], size=8.5, ha="center", weight="bold",
        color="white", z=7)
    txt(ax, cx, cy - 0.8, "OVSBridge", size=6.6, ha="center", color="#d0d7de", z=7)


def draw_router(ax, name, geom):
    cx, cy, w, h = geom
    rbox(ax, cx - w / 2.0, cy - h / 2.0, w, h, DEVICE, DEVICE, r=1.0, z=4)
    txt(ax, cx, cy + 1.0, name, size=10, ha="center", weight="bold", color="white", z=7)
    txt(ax, cx, cy - 1.1, "LinuxRouter, ip_forward=1", size=7, ha="center",
        color="#d0d7de", z=7)


def iface_label(ax, x, y, iface, ip, ha):
    txt(ax, x, y + 0.65, iface, size=7.2, ha=ha, family=MONO, weight="bold")
    txt(ax, x, y - 0.75, ip, size=7.2, ha=ha, family=MONO)


def draw_flows(ax, anchors, sw_c):
    r1x, r1y = R1[0], R1[1]
    r2x, r2y = R2[0], R2[1]
    sA, sB, sC = sw_c["A"], sw_c["B"], sw_c["C"]
    # Orthogonal backbones from switch centre to switch centre; routers sit on top.
    b_to_a = [sB, (sB[0], r1y), (sA[0], r1y), sA]
    c_to_b = [sC, (sC[0], r2y), (sB[0], r1y), sB]
    c_to_a = [sC, (sC[0], r2y), (sA[0], r1y), sA]
    seed_p1 = [(SW_X["A"] - SW_W / 2.0 + 0.3, sA[1])]

    def flow(kind, src, backbone, d, dst, dy_src=0.0, dy_dst=0.0, both=False):
        st = FLOW[kind]
        a = (anchors[src][0], anchors[src][1] + dy_src)
        b = (anchors[dst][0], anchors[dst][1] + dy_dst)
        pts = [a] + (offset_polyline(backbone, d) if d is not None else backbone) + [b]
        line(ax, pts, color=st["color"], lw=st["lw"], ls=st["ls"], z=2)
        arrowhead(ax, pts[-2], pts[-1], st["color"])
        if both:
            arrowhead(ax, pts[1], pts[0], st["color"])
        return pts

    flow("announce", "p6", b_to_a, 1.1, "tracker", dy_dst=0.55)
    flow("peer", "p12", c_to_b, 1.1, "p7", both=True)
    flow("peer", "p1", seed_p1, None, "seed", dy_dst=-0.6, both=True)
    flow("http", "p13", c_to_a, -0.8, "seed", dy_dst=0.6)
    tr = flow("trace", "p16", c_to_a, -1.8, "tracker", dy_dst=-0.55)

    # traceroute hop markers: on r2-eth0 drop, after r1-eth2, at the tracker
    hops = [(tr[1][0], R2[1] + R2[3] / 2.0 + 3.6),
            (R1[0] + R1[2] / 2.0 + 2.2, tr[3][1]),
            ((tr[-2][0] + tr[-1][0]) / 2.0, (tr[-2][1] + tr[-1][1]) / 2.0)]
    for i, (hx, hy) in enumerate(hops, 1):
        ax.add_patch(Circle((hx, hy), 0.95, fc="white", ec=FLOW["trace"]["color"],
                            lw=1.6, zorder=8))
        txt(ax, hx, hy - 0.03, str(i), size=7.5, ha="center", weight="bold",
            color=FLOW["trace"]["color"], z=9)


def route_box(ax, router, x, y):
    w, h = 23.0, 8.6
    rbox(ax, x, y, w, h, "#f6f8fa", "#afb8c1", lw=0.9, r=0.5, z=3)
    txt(ax, x + 0.8, y + h - 1.1, "%s routing table" % router, size=8, weight="bold")
    for i, (dst, how, kind) in enumerate(ROUTER_TABLES[router]):
        yy = y + h - 2.75 - i * 1.5
        bold = kind == "static"
        txt(ax, x + 0.8, yy, "%-13s %s" % (dst, how), size=7.2, family=MONO,
            weight="bold" if bold else "normal")
        txt(ax, x + w - 0.8, yy, kind, size=7, ha="right",
            color=INK if bold else MUTED, weight="bold" if bold else "normal")


def draw_traceroute_box(ax, x, y):
    w, h = 13.0, 13.0
    c = FLOW["trace"]["color"]
    rbox(ax, x, y, w, h, "white", c, lw=1.1, r=0.5, z=3)
    txt(ax, x + 0.7, y + h - 1.1, "traceroute from p16", size=8, weight="bold", color=c)
    txt(ax, x + 0.7, y + h - 2.6, "traceroute -n %s" % TRACKER[1], size=6.6,
        family=MONO, color=MUTED)
    hops = [(GATEWAYS["C"], "r2 (%s)" % R2_LAN_C), (R1_TRANSIT_IP, "r1 (%s)" % R1_TRANSIT),
            (TRACKER[1], "tracker")]
    for i, (ip, what) in enumerate(hops, 1):
        yy = y + h - 4.6 - (i - 1) * 2.9
        ax.add_patch(Circle((x + 1.5, yy - 0.5), 0.8, fc="white", ec=c, lw=1.4, zorder=8))
        txt(ax, x + 1.5, yy - 0.53, str(i), size=7, ha="center", weight="bold", color=c, z=9)
        txt(ax, x + 2.9, yy, ip, size=7.4, family=MONO, weight="bold")
        txt(ax, x + 2.9, yy - 1.2, what, size=6.8, color=MUTED)


def draw_caps_box(ax, x, y):
    w, h = 20.0, 13.0
    rbox(ax, x, y, w, h, "#f6f8fa", "#afb8c1", lw=0.9, r=0.5, z=3)
    txt(ax, x + 0.8, y + h - 1.1, "Link capacities", size=8, weight="bold")
    rows = [
        ("leecher", "tbf up %d / down %d Mbps" % (UPLOAD_MBPS["leecher"], DOWNLOAD_MBPS)),
        ("seed", "tbf up %d / down %d Mbps" % (UPLOAD_MBPS["seed"], DOWNLOAD_MBPS)),
        ("tracker", "tbf up %d / down %d Mbps" % (UPLOAD_MBPS["tracker"], DOWNLOAD_MBPS)),
        ("transit", "netem rate %d Mbit/s" % TRANSIT_MBPS),
    ]
    for i, (k, v) in enumerate(rows):
        yy = y + h - 2.8 - i * 1.5
        txt(ax, x + 0.8, yy, k, size=7.2, weight="bold")
        txt(ax, x + 5.6, yy, v, size=7.2)
    notes = ("host ↔ switch: TCLink(use_tbf=True), upload\n= host side, "
             "download = switch side.\nRouter links + transit: plain Link; impair.py\n"
             "sets netem on %s and %s." % (R1_TRANSIT, R2_TRANSIT))
    txt(ax, x + 0.8, y + 2.85, notes, size=6.7, color=MUTED, linespacing=1.3)


def draw_legend(ax, x, y):
    w, h = 56.6, 10.6
    rbox(ax, x, y, w, h, "white", "#afb8c1", lw=0.9, r=0.5, z=3)
    txt(ax, x + 0.8, y + h - 1.1, "Flows and links", size=8, weight="bold")
    items = [
        ("announce", True, False,
         "HTTP /announce (every peer, seed included) and /scrape, TCP %d → "
         "tracker (shown: p6 via r1)" % TRACKER_PORT),
        ("peer", True, True,
         "Peer wire P2PCN1, TCP %d: one connection per peer pair, pieces both ways "
         "(shown: p12 ↔ p7, p1 ↔ seed)" % PEER_PORT),
        ("http", True, False,
         "HTTP file download baseline (cs mode), TCP %d: leecher → seed "
         "(shown: p13 → seed)" % CS_PORT),
        ("trace", True, False,
         "traceroute path p16 → %s → %s → tracker (hops 1-3)"
         % (GATEWAYS["C"], R1_TRANSIT_IP)),
        ("phys", False, False,
         "physical link (thin: host ↔ switch, dark: router ↔ switch, "
         "thick: transit)"),
    ]
    for i, (kind, head, both, label) in enumerate(items):
        yy = y + h - 2.75 - i * 1.62
        x0, x1 = x + 1.0, x + 6.2
        if kind == "phys":
            line(ax, [(x0, yy + 0.35), (x1, yy + 0.35)], color=LINK, lw=1.0, z=4)
            line(ax, [(x0, yy), (x1, yy)], color=DEVICE, lw=1.3, z=4)
            line(ax, [(x0, yy - 0.4), (x1, yy - 0.4)], color=DEVICE, lw=3.0, z=4)
        else:
            st = FLOW[kind]
            line(ax, [(x0, yy), (x1, yy)], color=st["color"], lw=st["lw"], ls=st["ls"], z=4)
            arrowhead(ax, (x1 - 0.5, yy), (x1, yy), st["color"], z=5)
            if both:
                arrowhead(ax, (x0 + 0.5, yy), (x0, yy), st["color"], z=5)
        txt(ax, x + 7.0, yy, label, size=7.2)


def draw_activation(ax, x, y):
    w, h = 40.0, 10.6
    rbox(ax, x, y, w, h, "white", "#afb8c1", lw=0.9, r=0.5, z=3)
    txt(ax, x + 0.8, y + h - 1.1, "Leecher activation order (#k in each host box)",
        size=8, weight="bold")
    txt(ax, x + 0.8, y + h - 2.6,
        "A run with N leechers starts the first N; round-robin across LANs,",
        size=7, color=MUTED)
    txt(ax, x + 0.8, y + h - 3.75, "so every N ≥ 3 spans all three subnets.",
        size=7, color=MUTED)
    per_row = 8
    cw = (w - 1.6) / per_row
    for i, name in enumerate(LEECHER_ORDER):
        lan = LEECHERS[name][1]
        col, row = i % per_row, i // per_row
        cx = x + 0.8 + col * cw
        cy = y + h - 6.2 - row * 2.6
        rbox(ax, cx, cy - 1.0, cw - 0.5, 2.0, LAN_FILL[lan], LAN_EDGE[lan], lw=0.9,
             r=0.3, z=4)
        txt(ax, cx + 0.4, cy, "%d" % (i + 1), size=6.8, color=MUTED, z=7)
        txt(ax, cx + cw - 0.9, cy, name, size=7.6, ha="right", weight="bold",
            color=LAN_EDGE[lan], z=7)


# ------------------------------------------------------------ message flow
MF_LINE = 1.15 / 8.42   # height of 1 pt of font size at linespacing 1.15, in units


def draw_message_flow(out_dir):
    fig, ax = new_page()
    leech_name, other_name = "p6", "p12"
    leech_ip, other_ip = LEECHERS[leech_name][0], LEECHERS[other_name][0]
    hs_len = 1 + HANDSHAKE_PAYLOAD_LEN
    bf_len = 1 + BITFIELD_BYTES
    rq_len = 1 + INDEX_LEN
    pc_len = 1 + INDEX_LEN + DEFAULT_PIECE_SIZE
    tag = PROTOCOL_TAG.decode("ascii")

    txt(ax, 1.0, 69.0, "Message flow: one leecher joins, downloads and leaves",
        size=13, weight="bold")
    txt(ax, 1.0, 67.0,
        "Leecher %s (LAN B) gets a peer list from the tracker, downloads from the seed and "
        "uploads to other peers over %s; %s stands for any other connected peer."
        % (leech_name, tag, other_name), size=8, color=MUTED)

    lanes = [
        ("Tracker", "%s:%d" % (TRACKER[1], TRACKER_PORT), 11.0, "A", 11.6),
        ("Leecher %s" % leech_name, "%s:%d" % (leech_ip, PEER_PORT), 31.0, "B", 11.6),
        ("Seed / peer", "%s:%d" % (SEED[1], PEER_PORT), 51.0, "A", 11.6),
        ("Other peer %s" % other_name, "%s:%d" % (other_ip, PEER_PORT), 63.6, "C", 10.4),
    ]
    head_y = 62.0
    for name, addr, x, lan, bw in lanes:
        rbox(ax, x - bw / 2.0, head_y, bw, 3.6, LAN_FILL[lan], LAN_EDGE[lan], lw=1.2,
             r=0.4, z=4)
        txt(ax, x, head_y + 2.4, name, size=8.3, ha="center", weight="bold")
        txt(ax, x, head_y + 0.95, addr, size=7.0, ha="center", family=MONO)
    xt, xl, xs, xo = (l[2] for l in lanes)
    band_x0, band_x1 = 1.0, 69.0

    state = {"y": head_y - 0.6}

    def label(x, y, s, size=7.2, mono=True, va="bottom", color=INK, ha="center"):
        txt(ax, x, y, s, size=size, ha=ha, va=va, family=MONO if mono else SANS,
            color=color, linespacing=1.15, z=6)

    def msg(a, b, text=None, kind="peer", below=None, size=7.2, mono=True, gap=0.46,
            lx=None, extra_heads=(), below_x=None):
        """Advance the cursor and draw one arrow a -> b with its label above."""
        n = text.count("\n") + 1 if text else 0
        state["y"] -= 0.3 + n * size * MF_LINE if text else 0.5
        y = state["y"]
        st = FLOW[kind]
        line(ax, [(a, y), (b, y)], color=st["color"], lw=1.5, ls=st["ls"], z=3)
        arrowhead(ax, (b - 0.01 * (b - a), y), (b, y), st["color"], z=4, scale=9)
        for hx in extra_heads:
            arrowhead(ax, (hx - 0.01 * (b - a), y), (hx, y), st["color"], z=4, scale=9)
        mid = lx if lx is not None else (a + b) / 2.0
        if text:
            label(mid, y + 0.25, text, size=size, mono=mono)
        if below:
            label(mid if below_x is None else below_x, y - 0.3, below, size=6.6, mono=False,
                  va="top", color=MUTED)
            state["y"] -= 1.1
        state["y"] -= gap
        return y

    def note(s, w=14.0):
        state["y"] -= 1.3
        y = state["y"]
        rbox(ax, xl - 0.8, y - 0.95, w, 1.9, "#fff8c5", "#d4a72c", lw=0.8, r=0.3, z=5)
        txt(ax, xl - 0.8 + w / 2.0, y, s, size=6.9, ha="center", z=7)
        state["y"] -= 1.3
        return y

    def phase(y0, y1, title, color):
        ax.add_patch(Rectangle((band_x0, y1), band_x1 - band_x0, y0 - y1, fc=color,
                               ec="none", zorder=0))
        txt(ax, band_x0 + 1.3, (y0 + y1) / 2.0, title, size=7.8, weight="bold",
            color=MUTED, ha="center", rotation=90, z=6)

    # 1. announce over a fresh TCP connection
    p1_top = state["y"]
    state["y"] -= 0.3
    msg(xl, xt, "SYN", "announce", size=6.8, gap=0.3)
    msg(xt, xl, "SYN-ACK", "announce", size=6.8, gap=0.3)
    msg(xl, xt, "ACK", "announce", size=6.8)
    msg(xl, xt, "GET /announce?info_hash=<hex64>\n&peer_id=<hex40>&port=%d\n"
        "&uploaded=0&downloaded=0\n&left=%d&event=started" % (PEER_PORT, FILE_SIZE),
        "announce", size=6.8)
    msg(xt, xl, "200 OK  application/json\n{\"interval\": %d, \"peers\": [\n"
        " {\"ip\": \"%s\", \"port\": %d, ...}]}" % (ANNOUNCE_INTERVAL_S, SEED[1], PEER_PORT),
        "announce", size=6.8,
        below="up to %d random peers, requester excluded" % TRACKER_MAX_PEERS)
    p1_bot = state["y"] - 0.2
    phase(p1_top, p1_bot, "1  announce \u00b7 HTTP :%d" % TRACKER_PORT, "#f2f7fc")

    # 2. peer wire session with the seed
    state["y"] = p1_bot - 0.4
    p2_top = state["y"]
    state["y"] -= 0.3
    msg(xl, xs, "SYN", size=6.8, gap=0.3)
    msg(xs, xl, "SYN-ACK", size=6.8, gap=0.3)
    msg(xl, xs, "ACK", size=6.8)
    hs = "HANDSHAKE len=%d type %d" % (hs_len, HANDSHAKE)
    msg(xl, xs, hs, below="\"%s\" + info_hash(%d) + peer_id(%d)"
        % (tag, INFO_HASH_LEN, PEER_ID_LEN))
    msg(xs, xl, hs, below="tag and info_hash must match, else close")
    msg(xl, xs, "BITFIELD len=%d (1+%d) type %d" % (bf_len, BITFIELD_BYTES, BITFIELD),
        below="%d bits, all 0: leecher holds nothing" % NUM_PIECES)
    msg(xs, xl, "BITFIELD len=%d type %d" % (bf_len, BITFIELD),
        below="all %d bits set: seed holds every piece" % NUM_PIECES)
    loop_top = state["y"] - 0.1
    state["y"] -= 1.1
    req_label_y = state["y"]
    msg(xl, xs, "REQUEST(idx) len=%d type %d  ×k" % (rq_len, REQUEST), gap=0.0)
    first_req = state["y"]
    for _ in range(2):   # k arrows drawn as three: the depth varies per connection
        state["y"] -= 0.55
        line(ax, [(xl, state["y"]), (xs, state["y"])], color=FLOW["peer"]["color"],
             lw=1.5, ls=FLOW["peer"]["ls"], z=3)
        arrowhead(ax, (xs - 0.1, state["y"]), (xs, state["y"]), FLOW["peer"]["color"],
                  z=4, scale=9)
    label(xs + 0.8, (first_req + state["y"]) / 2.0 + 0.2,
          "k = 1..%d, adaptive:\n≈%g s of this conn's\nmeasured rate, capped\nby --pipeline %d"
          % (PIPELINE, QUEUE_TIME, PIPELINE), size=6.5, mono=False, va="center",
          color=MUTED, ha="left")
    state["y"] -= 0.9
    msg(xs, xl, "PIECE(idx, %d KiB) len=%d type %d"
        % (DEFAULT_PIECE_SIZE // 1024, pc_len, PIECE),
        below="uint32 idx + %d piece bytes" % DEFAULT_PIECE_SIZE)
    note("SHA-256 ok → pwrite, mark held")
    msg(xl, xo, "HAVE(idx) len=%d type %d" % (rq_len, HAVE), lx=(xs + xo) / 2.0 + 0.4,
        below="to every connected peer", extra_heads=(xs,))
    msg(xl, xs, "REQUEST(next idx): keep k outstanding", size=7.0)
    # the same connection type carries data the other way once p6 holds pieces
    rev_x = (xs + xo) / 2.0 + 0.4
    msg(xo, xl, "REQUEST(j)", lx=rev_x, size=7.0, gap=0.3)
    msg(xl, xo, "PIECE(j, %d KiB)" % (DEFAULT_PIECE_SIZE // 1024), lx=rev_x, size=7.0,
        below="%s uploads to %s on their one connection" % (leech_name, other_name),
        below_x=(xl + xs) / 2.0)
    state["y"] -= 0.5 + 2 * 6.8 * MF_LINE
    loop_bot = state["y"]
    ax.add_patch(Rectangle((xl - 2.2, loop_bot), band_x1 - 0.6 - (xl - 2.2),
                           loop_top - loop_bot, fc="none", ec=MUTED, lw=0.9, zorder=2))
    txt(ax, xl - 1.9, loop_bot + 0.35,
        "loop until %d/%d pieces (random first, then rarest-first)\n"
        "endgame: ≤ %d copies of a piece in flight, duplicates only on idle connections"
        % (NUM_PIECES, NUM_PIECES, ENDGAME_MAX_COPIES), size=6.8, color=MUTED,
        weight="bold", va="bottom", linespacing=1.15)
    note("file SHA-256 == file_sha256")
    p2_bot = state["y"] - 0.3
    phase(p2_top, p2_bot, "2  peer wire · TCP :%d" % PEER_PORT, "#fdf4ee")

    # connection rules, in the free tracker-leecher column above the periodic announce
    rules = ("\n"
             "• one TCP connection per peer pair\n"
             "• data flows both ways: either side\n"
             "   REQUESTs pieces the other holds\n"
             "• complete peers (seed, finished\n"
             "   leechers) dial out too, to peers\n"
             "   still downloading\n"
             "• closed once both sides are\n"
             "   complete (reason both_complete)")
    rx0, rx1 = xt + 1.0, xl - 1.2
    r_top = p2_top - 0.8
    r_h = (rules.count("\n") + 1) * 6.7 * MF_LINE + 1.0
    rbox(ax, rx0, r_top - r_h, rx1 - rx0, r_h, "white", "#d0a58a", lw=0.8, r=0.4, z=4)
    txt(ax, rx0 + 0.6, r_top - 0.5, rules, size=6.7, va="top", linespacing=1.15, z=7)
    txt(ax, rx0 + 0.6, r_top - 0.5, "Peer wire connections", size=6.7, va="top",
        weight="bold", z=7)
    if r_top - r_h < req_label_y + 4 * 6.8 * MF_LINE + 0.8:
        raise RuntimeError("connection-rules box overlaps the periodic announce")

    # periodic announce runs concurrently with the piece loop (left column)
    saved = state["y"]
    state["y"] = req_label_y
    msg(xl, xt, "every %d s, concurrently:\nGET /announce?...\n&uploaded=U&downloaded=D\n"
        "&left=L&event=" % ANNOUNCE_INTERVAL_S, "announce", size=6.8)
    msg(xt, xl, "200 OK  fresh peer list", "announce", size=6.8, mono=False,
        below="free slots (--max-conns %d)\nfilled from the list" % MAX_CONNS)
    state["y"] = saved

    # 3. lifecycle announces
    state["y"] = p2_bot - 0.4
    p3_top = state["y"]
    state["y"] -= 0.2
    msg(xl, xt, "GET /announce?...&left=0&event=completed", "announce", size=6.8, gap=0.3)
    msg(xt, xl, None, "announce", gap=0.2)   # 200 OK
    msg(xl, xt, "GET /announce?...&event=stopped", "announce", size=6.8, gap=0.3)
    msg(xt, xl, None, "announce", gap=0.2)   # 200 OK, peer removed
    label(xt - 0.8, p3_top - 0.4, "replies:\n200 OK", size=6.5, mono=False, va="top",
          color=MUTED, ha="right")
    p3_bot = state["y"] - 0.1
    phase(p3_top, p3_bot, "3  leave", "#f2f7fc")
    linger = ("until killed" if LINGER == 0 else "for %g s" % LINGER)
    label((xl + xs) / 2.0, (p3_top + p3_bot) / 2.0,
          "after completing, %s keeps seeding\n(--linger %g: %s) and dials\n"
          "peers still downloading; stopped on exit" % (leech_name, LINGER, linger),
          size=6.6, mono=False, va="center", color=MUTED)
    if p3_bot < 0.5:
        raise RuntimeError("message flow overflows the page (bottom at %.2f)" % p3_bot)
    for x in (xt, xl, xs, xo):
        line(ax, [(x, head_y), (x, p3_bot)], color="#afb8c1", lw=1.0, ls=(0, (3, 2)), z=1)

    draw_frame_panel(ax, 70.4, hs_len, bf_len, rq_len, pc_len)
    return save(fig, out_dir, "message_flow")


def draw_frame_panel(ax, x, hs_len, bf_len, rq_len, pc_len):
    w = W - x - 1.0
    ytop = 64.6
    txt(ax, x, ytop, "Peer wire frame (common/protocol.py)", size=9, weight="bold")
    # layout bar
    y = ytop - 5.4
    segs = [("uint32 length", "4 B, big-endian", 9.0, "#ddf4ff"),
            ("uint8 type", "1 B", 6.4, "#fff1e5"),
            ("payload", "length − 1 B", w - 15.4, "#f6f8fa")]
    cx = x
    for title, sub, sw, fc in segs:
        ax.add_patch(Rectangle((cx, y), sw, 3.4, fc=fc, ec=INK, lw=1.0, zorder=3))
        txt(ax, cx + sw / 2.0, y + 2.2, title, size=7.8, ha="center", weight="bold",
            family=MONO)
        txt(ax, cx + sw / 2.0, y + 0.9, sub, size=6.8, ha="center", color=MUTED)
        cx += sw
    txt(ax, x, y - 1.3,
        "length counts type byte + payload.  length 0 = KEEPALIVE\n"
        "(no type byte).  length > %d is rejected and the\nconnection closed."
        % MAX_FRAME_LEN, size=6.9, va="top", color=INK, linespacing=1.3)

    # handshake byte map
    y2 = y - 10.2
    txt(ax, x, y2 + 4.3, "HANDSHAKE on the wire (%d bytes)" % (4 + hs_len), size=7.6,
        weight="bold")
    parts = [("00 00 00 %02X" % hs_len, 4), ("00", 1), (PROTOCOL_TAG.decode("ascii"), 6),
             ("info_hash", INFO_HASH_LEN), ("peer_id", PEER_ID_LEN)]
    minw = [6.0, 2.4, 4.6, 0, 0]
    rest = w - sum(minw[:3])
    cx = x
    for (label, n), mw in zip(parts, minw):
        sw = mw if mw else rest * n / float(INFO_HASH_LEN + PEER_ID_LEN)
        ax.add_patch(Rectangle((cx, y2), sw, 2.6, fc="white", ec=INK, lw=0.9, zorder=3))
        txt(ax, cx + sw / 2.0, y2 + 1.3, label, size=6.9, ha="center", family=MONO)
        txt(ax, cx + sw / 2.0, y2 - 0.75, "%d B" % n, size=6.5, ha="center", color=MUTED)
        cx += sw

    # message table
    y3 = y2 - 3.6
    txt(ax, x, y3, "Message types", size=9, weight="bold")
    cols = [("type", 0.0), ("name", 2.8), ("payload", 10.0), ("length", w - 0.4)]
    yh = y3 - 2.2
    for name, cxo in cols:
        txt(ax, x + cxo + (0.4 if name != "length" else 0.0), yh, name, size=7.2,
            weight="bold", color=MUTED, ha="right" if name == "length" else "left")
    line(ax, [(x, yh - 0.9), (x + w, yh - 0.9)], color=INK, lw=0.9, z=3)
    rows = [
        (str(HANDSHAKE), MSG_NAMES[HANDSHAKE],
         "\"%s\" tag (6) + info_hash (%d)\n+ peer_id (%d)" % (
             PROTOCOL_TAG.decode("ascii"), INFO_HASH_LEN, PEER_ID_LEN), str(hs_len)),
        (str(BITFIELD), MSG_NAMES[BITFIELD],
         "ceil(%d/8) = %d bytes; piece 0 =\nMSB of byte 0, spare bits 0" % (
             NUM_PIECES, BITFIELD_BYTES), str(bf_len)),
        (str(REQUEST), MSG_NAMES[REQUEST], "uint32 piece index\n(whole piece, no blocks)",
         str(rq_len)),
        (str(PIECE), MSG_NAMES[PIECE],
         "uint32 piece index +\npiece bytes (%d KiB)" % (DEFAULT_PIECE_SIZE // 1024),
         str(pc_len)),
        (str(HAVE), MSG_NAMES[HAVE], "uint32 piece index\n(sent to all connected peers)",
         str(rq_len)),
        ("–", "KEEPALIVE", "none (no type byte)", "0"),
    ]
    rh = 3.05
    for i, (t, name, payload, ln) in enumerate(rows):
        cy = yh - 0.9 - rh * (i + 0.5)
        if i % 2 == 0:
            ax.add_patch(Rectangle((x, cy - rh / 2.0), w, rh, fc="#f6f8fa", ec="none",
                                   zorder=1))
        txt(ax, x + 0.4, cy, t, size=7.4, family=MONO, weight="bold")
        txt(ax, x + 3.2, cy, name, size=7.2, family=MONO, weight="bold")
        txt(ax, x + 10.4, cy, payload, size=6.8, linespacing=1.2)
        txt(ax, x + w - 0.4, cy, ln, size=7.2, family=MONO, ha="right")
    yt = yh - 0.9 - rh * len(rows)
    line(ax, [(x, yt), (x + w, yt)], color=INK, lw=0.9, z=3)
    txt(ax, x, yt - 0.8,
        "file: %d B = %d pieces of %d B.  First message in both\ndirections is "
        "HANDSHAKE, then BITFIELD from both sides." % (FILE_SIZE, NUM_PIECES,
                                                        DEFAULT_PIECE_SIZE),
        size=6.7, va="top", color=MUTED, linespacing=1.3)

    # tracker API summary
    y4 = yt - 5.4
    txt(ax, x, y4, "Tracker HTTP API (TCP :%d)" % TRACKER_PORT, size=9, weight="bold")
    api = ("GET /announce  info_hash, peer_id, port, uploaded,\n"
           "               downloaded, left, event\n"
           "  event: started | completed | stopped | (empty)\n"
           "GET /scrape?info_hash=<hex>\n"
           "  -> {complete, incomplete, downloaded}\n"
           "bad params -> 400 {\"error\": ...}")
    txt(ax, x, y4 - 1.0, api, size=6.7, va="top", family=MONO, linespacing=1.3)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out-dir", default=os.path.join(ROOT, "docs"))
    args = ap.parse_args(argv)
    os.makedirs(args.out_dir, exist_ok=True)
    matplotlib.rcParams["svg.hashsalt"] = "p2p-swarm-diagrams"
    for path in draw_architecture(args.out_dir) + draw_message_flow(args.out_dir):
        print(path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
