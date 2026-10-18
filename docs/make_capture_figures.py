#!/usr/bin/env python3
"""Annotated packet-capture figures rendered from the saved pcaps.

Usage (from the repo root, as a normal user: tshark refuses Lua plugins as root):

    python3 docs/make_capture_figures.py [--tshark /usr/bin/tshark]

Writes docs/screenshots/01_announce_request.png ... 05_transit_retransmissions.png
(A4 landscape width, 170 dpi).  Each figure imitates Wireshark's three panes:
a packet list, a packet-details tree and (figure 3) a hex pane, plus numbered
callouts that explain the marked rows and fields.

Nothing is typed in by hand.  Every frame number, time, address, port, flag,
field and count comes from tshark output parsed while the script runs:

* one ``-T fields`` pass per capture for the packet list and the statistics;
* one ``-T pdml`` pass per capture, limited to the frames whose details are
  drawn, for the protocol tree (PDML ``showname`` is the text Wireshark shows).

Which frames are highlighted is decided from that output too (the first
announce from LAN C, the first pipelined REQUEST, the first fast
retransmission, ...).  If a capture does not contain what a figure needs the
script stops with an error instead of drawing something else.

tshark always runs with ``-n`` (no name resolution) and a list of arguments,
never through a shell.  The peer-wire figures load evidence/p2pcn.lua.  The
transit capture is cut at 96 bytes per packet, so payload dissectors would
only decode garbage there; its figure runs TCP analysis with the BitTorrent
heuristic disabled and without the Lua dissector, and its title says so.
"""
import argparse
import os
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections import OrderedDict
from typing import Callable, Dict, List, Optional, Sequence, Tuple

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import matplotlib  # noqa: E402

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.font_manager import FontProperties  # noqa: E402
from matplotlib.patches import Circle, Rectangle  # noqa: E402
from matplotlib.textpath import TextToPath  # noqa: E402

from common.addressing import SEED, TRACKER, lan_of_ip  # noqa: E402
from topo.netconf import R1_TRANSIT  # noqa: E402

PCAP_DIR = os.path.join(ROOT, "pcaps")
OUT_DIR = os.path.join(ROOT, "docs", "screenshots")
LUA_REL = "evidence/p2pcn.lua"
LUA = os.path.join(ROOT, *LUA_REL.split("/"))

DPI = 170
PAGE_W = 841.89            # A4 landscape width in points; all layout is in points
MARGIN = 12.0
GAP = 8.0
MONO = "DejaVu Sans Mono"  # bundled with matplotlib, so metrics are known
SANS = "DejaVu Sans"
MONO_ADV = 1233.0 / 2048.0  # DejaVu Sans Mono advance width per point of size

C_INK = "#1b1b1b"
C_MUTED = "#6b6b6b"
C_PANE = "#ffffff"
C_EDGE = "#9a9a9a"
C_HEAD = "#e9e9e9"
C_SELECT = "#2f6fd6"
C_BADGE = "#d1342f"
C_HL = "#fff1a8"
C_TITLE_WARN = "#9b1c1c"
# Wireshark's default colouring rules.
ROW_STYLES = {
    "bad": ("#121212", "#f78787"),     # Bad TCP
    "synfin": ("#a0a0a0", "#121212"),  # TCP SYN/FIN
    "http": ("#e4ffc7", "#121212"),    # HTTP
    "tcp": ("#e7e6ff", "#121212"),     # TCP
    "other": ("#ffffff", "#121212"),
}

_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


class FigureError(RuntimeError):
    """A capture does not contain what a figure needs, or tshark failed."""


def clean(text) -> str:
    """Printable single-line text: packet-derived strings never carry control
    characters into the figure (matplotlib maths parsing is off separately)."""
    return _CTRL.sub(".", str(text)).replace("\n", " ").replace("\t", " ")


def clip(text: str, n: int) -> str:
    text = clean(text)
    if n <= 0:
        return ""
    return text if len(text) <= n else text[:max(n - 1, 0)] + "…"


def as_int(value, default=None):
    try:
        return int(str(value).split(",")[0], 0)
    except (TypeError, ValueError):
        return default


def as_float(value, default=None):
    try:
        return float(str(value).split(",")[0])
    except (TypeError, ValueError):
        return default


def fmt_bytes(n: float) -> str:
    if n >= 1e6:
        return "%.2f MB" % (n / 1e6)
    if n >= 1e3:
        return "%.1f kB" % (n / 1e3)
    return "%d B" % n


# --------------------------------------------------------------------------- tshark

class Tshark:
    """Runs tshark with an argument list (never a shell) and parses its output."""

    def __init__(self, binary: str):
        self.binary = binary

    def run(self, pcap: str, args: Sequence[str], lua: bool, disable: Sequence[str] = ()) -> str:
        argv = [self.binary, "-n", "-r", pcap]
        if lua:
            argv += ["-X", "lua_script:" + LUA]
        for proto in disable:
            argv += ["--disable-protocol", proto]
        argv += list(args)
        proc = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if proc.returncode != 0:
            raise FigureError("tshark failed (%d) on %s: %s" % (
                proc.returncode, os.path.basename(pcap),
                clean(proc.stderr.decode("utf-8", "replace"))[:400]))
        return proc.stdout.decode("utf-8", "replace")

    def fields(self, pcap: str, fields: Sequence[str], lua: bool,
               disable: Sequence[str] = ()) -> List[Dict[str, str]]:
        """One row per frame; multi-occurrence fields joined with ','."""
        args = ["-T", "fields", "-E", "separator=/t", "-E", "occurrence=a",
                "-E", "aggregator=,", "-E", "quote=n"]
        for name in fields:
            args += ["-e", name]
        return parse_fields(self.run(pcap, args, lua, disable), fields)

    def pdml(self, pcap: str, frames: Sequence[int], lua: bool,
             disable: Sequence[str] = ()) -> Tuple[str, Dict[int, List["Node"]]]:
        """(tshark version, {frame number: top-level protocol nodes}) for frames."""
        flt = " || ".join("frame.number == %d" % int(f) for f in sorted(set(frames)))
        return parse_pdml(self.run(pcap, ["-Y", flt, "-T", "pdml"], lua, disable))


def parse_fields(text: str, fields: Sequence[str]) -> List[Dict[str, str]]:
    rows = []
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) != len(fields):
            raise FigureError("tshark -T fields: expected %d columns, got %d: %r"
                              % (len(fields), len(parts), clean(line)[:120]))
        rows.append(dict(zip(fields, parts)))
    return rows


class Node:
    """One <proto> or <field> element of PDML."""
    __slots__ = ("name", "showname", "show", "value", "pos", "size", "hidden",
                 "children", "parent")

    def __init__(self, elem, parent):
        self.name = elem.get("name", "")
        self.showname = elem.get("showname")
        self.show = elem.get("show", "")
        self.value = elem.get("unmaskedvalue") or elem.get("value") or ""
        self.pos = as_int(elem.get("pos"), 0)
        self.size = as_int(elem.get("size"), 0)
        self.hidden = elem.get("hide") == "yes"
        self.parent = parent
        self.children = [Node(c, self) for c in elem if c.tag in ("proto", "field")]

    @property
    def text(self) -> str:
        text = clean((self.showname if self.showname else self.show or self.name).strip())
        return text.replace("[truncated]", "[truncated] ", 1) if text.startswith("[truncated]") else text

    def find(self, name: str) -> Optional["Node"]:
        for child in self.children:
            if child.name == name:
                return child
            hit = child.find(name)
            if hit is not None:
                return hit
        return None

    def find_all(self, name: str) -> List["Node"]:
        out = []
        for child in self.children:
            if child.name == name:
                out.append(child)
            out.extend(child.find_all(name))
        return out


def parse_pdml(text: str) -> Tuple[str, Dict[int, List[Node]]]:
    root = ET.fromstring(text.encode("utf-8"))
    creator = root.get("creator", "")
    version = creator.split("/", 1)[1] if "/" in creator else creator
    packets = {}
    for pkt in root.iter("packet"):
        protos = [Node(p, None) for p in pkt if p.tag == "proto"]
        num = None
        for proto in protos:
            if proto.name == "geninfo":
                n = proto.find("num")
                num = as_int(n.show) if n is not None else None
        if num is not None:
            packets[num] = protos
    return version, packets


def proto(protos: List[Node], name: str, index: int = 0) -> Optional[Node]:
    hits = [p for p in protos if p.name == name]
    return hits[index] if len(hits) > index else None


def field(protos: List[Node], name: str) -> Optional[Node]:
    for p in protos:
        if p.name == name:
            return p
        hit = p.find(name)
        if hit is not None:
            return hit
    return None


def field_show(protos: List[Node], name: str, default: str = "") -> str:
    node = field(protos, name)
    return node.show if node is not None else default


def frame_bytes(protos: List[Node], frame_len: int) -> Dict[int, int]:
    """Frame bytes recovered from PDML field values (only in-frame protocols)."""
    data = {}  # type: Dict[int, int]

    def visit(node):
        if node.value and node.size and len(node.value) == 2 * node.size \
                and 0 <= node.pos and node.pos + node.size <= frame_len \
                and node.name not in ("tcp.pdu.size",):
            try:
                raw = bytes.fromhex(node.value)
            except ValueError:
                raw = b""
            for i, b in enumerate(raw):
                old = data.setdefault(node.pos + i, b)
                if old != b:
                    raise FigureError("PDML byte conflict at offset %d (%s)"
                                      % (node.pos + i, node.name))
        for c in node.children:
            visit(c)

    for p in protos:
        if p.name in ("eth", "ip", "tcp", "p2pcn"):
            visit(p)
    return data


# --------------------------------------------------------------------------- tree

class Line:
    __slots__ = ("depth", "marker", "text", "badge", "style")

    def __init__(self, depth, marker, text, badge=None, style="normal"):
        self.depth, self.marker, self.text = depth, marker, text
        self.badge, self.style = badge, style


class Rules:
    """How one details pane prunes and marks a PDML tree."""

    def __init__(self, expand: Callable[[Node], bool] = None,
                 keep: Callable[[Node], bool] = None,
                 badge: Callable[[Node], Optional[int]] = None,
                 quiet: Callable[[Node], bool] = None):
        self.expand = expand or (lambda n: False)
        self.keep = keep or (lambda n: True)
        self.badge = badge or (lambda n: None)
        self.quiet = quiet or (lambda n: False)


def names(*wanted):
    s = set(wanted)
    return lambda n: n.name in s


def badge_map(pairs):
    """[(predicate, number), ...] -> first matching number."""
    def get(node):
        for pred, num in pairs:
            if pred(node):
                return num
        return None
    return get


def tree_lines(nodes: List[Node], rules: Rules, depth: int = 0) -> List[Line]:
    out = []  # type: List[Line]
    pruned = [False]

    def visit(node, d):
        kids = [c for c in node.children if not c.hidden]
        kept = [c for c in kids if rules.keep(c)]
        expanded = bool(kids) and rules.expand(node)
        marker = "▾" if expanded else ("▸" if kids else " ")
        b = rules.badge(node)
        out.append(Line(d, marker, node.text, b, "hl" if b is not None else "normal"))
        if expanded:
            for c in kept:
                visit(c, d + 1)
            hidden = len(kids) - len(kept)
            if hidden and not rules.quiet(node):
                pruned[0] = True
                out.append(Line(d + 1, " ", "⋯ %d more field%s not shown"
                                % (hidden, "" if hidden == 1 else "s"), None, "dim"))

    for n in nodes:
        if n.name == "geninfo":
            continue
        if n.name == "fake-field-wrapper":
            for c in n.children:
                if not c.hidden and rules.keep(c):
                    visit(c, depth)
            continue
        visit(n, depth)
    return out


# --------------------------------------------------------------------------- drawing

_T2P = TextToPath()
_WCACHE = {}  # type: Dict[Tuple[str, float, str], float]


def sans_width(text: str, size: float, weight: str = "normal") -> float:
    key = (text, size, weight)
    if key not in _WCACHE:
        prop = FontProperties(family=SANS, size=size, weight=weight)
        _WCACHE[key] = _T2P.get_text_width_height_descent(text, prop, ismath=False)[0]
    return _WCACHE[key]


def wrap(text: str, width: float, size: float, weight: str = "normal") -> List[str]:
    """Greedy word wrap measured with the real font; long tokens are split."""
    lines = []  # type: List[str]
    for para in clean(text).split("¶"):
        cur = ""
        for word in para.split(" "):
            cand = word if not cur else cur + " " + word
            if sans_width(cand, size, weight) <= width:
                cur = cand
                continue
            if cur:
                lines.append(cur)
                cur = ""
            while sans_width(word, size, weight) > width:
                k = len(word)
                while k > 1 and sans_width(word[:k], size, weight) > width:
                    k -= 1
                lines.append(word[:k])
                word = word[k:]
            cur = word
        lines.append(cur)
    return lines


class Page:
    def __init__(self, height: float):
        self.h = height
        self.fig = plt.figure(figsize=(PAGE_W / 72.0, height / 72.0), dpi=DPI)
        self.ax = self.fig.add_axes([0, 0, 1, 1])
        self.ax.set_xlim(0, PAGE_W)
        self.ax.set_ylim(height, 0)
        self.ax.axis("off")
        self.fig.patch.set_facecolor("#f6f6f4")

    def text(self, x, y, s, size, family=MONO, color=C_INK, weight="normal",
             style="normal", ha="left", va="baseline", zorder=5):
        self.ax.text(x, y, clean(s), fontsize=size, family=family, color=color,
                     weight=weight, style=style, ha=ha, va=va, zorder=zorder,
                     parse_math=False)

    def rect(self, x, y, w, h, fc, ec="none", lw=0.6, ls="-", zorder=1):
        self.ax.add_patch(Rectangle((x, y), w, h, facecolor=fc, edgecolor=ec,
                                    linewidth=lw, linestyle=ls, zorder=zorder))

    def badge(self, cx, cy, n, r=5.0):
        self.ax.add_patch(Circle((cx, cy), r, facecolor=C_BADGE, edgecolor="white",
                                 linewidth=0.8, zorder=8))
        self.text(cx, cy, str(n), 5.6 if n < 10 else 4.9, family=SANS, color="white",
                  weight="bold", ha="center", va="center_baseline", zorder=9)

    def save(self, path):
        self.fig.savefig(path, dpi=DPI, facecolor=self.fig.get_facecolor(),
                         metadata={"Software": None})
        plt.close(self.fig)


class Component:
    def height(self, width: float) -> float:
        raise NotImplementedError

    def draw(self, page: Page, x: float, y: float, width: float):
        raise NotImplementedError


class Title(Component):
    def __init__(self, heading, source, detail):
        self.heading, self.source, self.detail = heading, source, detail

    def _src(self, width):
        return wrap(self.source, width - 4, 8.4)

    def height(self, width):
        return 33.0 + 11.0 * len(self._src(width))

    def draw(self, page, x, y, width):
        page.text(x, y + 14, self.heading, 12.5, family=SANS, weight="bold")
        yy = y + 27
        for ln in self._src(width):
            page.text(x, yy, ln, 8.4, family=SANS, color=C_TITLE_WARN, style="italic")
            yy += 11.0
        page.text(x, yy, clip(self.detail, 200), 6.8, family=SANS, color=C_MUTED)


class FilterBar(Component):
    def __init__(self, flt, status):
        self.flt, self.status = flt, status

    def height(self, width):
        return 15.0

    def draw(self, page, x, y, width):
        page.rect(x, y, width, 13, "#d9f5c9", ec="#7fb36a", lw=0.7)
        page.text(x + 4, y + 9.3, "Display filter:", 6.4, family=SANS, color=C_MUTED)
        page.text(x + 54, y + 9.3, clip(self.flt, 120), 6.6, weight="bold")
        page.text(x + width - 4, y + 9.3, self.status, 6.2, family=SANS, color=C_MUTED, ha="right")


GUTTER = 13.0  # left of a pane: room for callout badges


class PacketList(Component):
    """Wireshark-style packet list.  rows: dicts with the column keys plus
    'style'; a row {'gap': text} is drawn as a thin note line."""
    SIZE = 6.0
    ROW = 9.2

    def __init__(self, columns, rows, selected=(), badges=None, title="Packet list"):
        self.columns = columns          # [(title, key, chars, align)] last one takes the rest
        self.rows = rows
        self.selected = set(selected)
        self.badges = badges or {}
        self.title = title

    def height(self, width):
        return 11.0 + self.ROW * (len(self.rows) + 1) + 3

    def draw(self, page, x, y, width):
        cw = self.SIZE * MONO_ADV
        px, pw = x + GUTTER, width - GUTTER
        page.text(px, y + 7.5, self.title, 6.6, family=SANS, weight="bold", color=C_MUTED)
        top = y + 11.0
        body_h = self.ROW * (len(self.rows) + 1)
        page.rect(px, top, pw, body_h, C_PANE, ec=C_EDGE, lw=0.7, zorder=1)
        page.rect(px, top, pw, self.ROW, C_HEAD, ec=C_EDGE, lw=0.5, zorder=2)
        total = int((pw - 6) / cw)
        fixed = sum(c[2] + 1 for c in self.columns[:-1])
        widths = [c[2] for c in self.columns[:-1]] + [max(total - fixed, 8)]
        xs, cx = [], px + 3
        for w in widths:
            xs.append(cx)
            cx += (w + 1) * cw
        for (title, _key, _n, align), x0, w in zip(self.columns, xs, widths):
            tx = x0 + w * cw if align == "right" else x0
            page.text(tx, top + self.ROW - 2.6, title, self.SIZE, weight="bold",
                      ha="right" if align == "right" else "left", zorder=3)
        for i, row in enumerate(self.rows):
            ry = top + self.ROW * (i + 1)
            if "gap" in row:
                page.rect(px, ry, pw, self.ROW, "#f4f4f4", zorder=2)
                page.text(px + pw / 2, ry + self.ROW - 2.6, row["gap"], self.SIZE - 0.4,
                          family=SANS, color=C_MUTED, style="italic", ha="center", zorder=3)
                continue
            no = row["no"]
            bg, fg = ROW_STYLES[row.get("style", "other")]
            if no in self.selected:
                bg, fg = C_SELECT, "#ffffff"
            page.rect(px, ry, pw, self.ROW, bg, zorder=2)
            if no in self.badges:
                page.rect(px, ry, pw, self.ROW, "none", ec=C_BADGE, lw=1.0, zorder=4)
                page.badge(x + GUTTER / 2 - 0.5, ry + self.ROW / 2, self.badges[no], r=4.4)
            for (_t, key, _n, align), x0, w in zip(self.columns, xs, widths):
                val = clip(row.get(key, ""), w)
                tx = x0 + w * cw if align == "right" else x0
                page.text(tx, ry + self.ROW - 2.6, val, self.SIZE, color=fg,
                          ha="right" if align == "right" else "left", zorder=3)


class TreePane(Component):
    SIZE = 5.9
    LINE = 8.3

    def __init__(self, title, lines, footer=None):
        self.title, self.lines, self.footer = title, lines, footer

    def height(self, width):
        extra = self.LINE if self.footer else 0
        return 11.0 + self.LINE * len(self.lines) + 6 + extra

    def draw(self, page, x, y, width):
        cw = self.SIZE * MONO_ADV
        px, pw = x + GUTTER, width - GUTTER
        page.text(px, y + 7.5, self.title, 6.6, family=SANS, weight="bold", color=C_MUTED)
        top = y + 11.0
        page.rect(px, top, pw, self.height(width) - 11.0, C_PANE, ec=C_EDGE, lw=0.7)
        chars = int((pw - 6) / cw)
        for i, ln in enumerate(self.lines):
            ly = top + 3 + self.LINE * i
            indent = "  " * ln.depth
            s = clip(indent + ln.marker + " " + ln.text, chars)
            color, weight, style = C_INK, "normal", "normal"
            if ln.style == "dim":
                color, style = C_MUTED, "italic"
            elif ln.style == "head":
                weight = "bold"
            if ln.style == "hl" or ln.badge is not None:
                hx = px + 3 + len(indent) * cw - 1
                page.rect(hx, ly + 0.4, min(len(s) - len(indent), chars) * cw + 2,
                          self.LINE - 0.6, C_HL, zorder=2)
            if ln.badge is not None:
                page.badge(x + GUTTER / 2 - 0.5, ly + self.LINE / 2, ln.badge, r=4.2)
            page.text(px + 3, ly + self.LINE - 2.0, s, self.SIZE, color=color,
                      weight=weight, style=style, zorder=3)
        if self.footer:
            ly = top + 3 + self.LINE * len(self.lines) + 2
            page.text(px + 3, ly + self.LINE - 2.0, clip(self.footer, chars + 20),
                      self.SIZE - 0.6, family=SANS, color=C_MUTED, style="italic", zorder=3)


class HexPane(Component):
    SIZE = 6.0
    LINE = 8.6

    def __init__(self, title, data, length, spans, first_payload=None):
        self.title, self.data, self.length = title, data, length
        self.spans = spans              # [(start, size, colour, label, badge)]
        self.first_payload = first_payload

    def height(self, width):
        rows = (self.length + 15) // 16
        return 11.0 + self.LINE * rows + 8 + 12 * ((len(self.spans) + 3) // 4)

    def draw(self, page, x, y, width):
        cw = self.SIZE * MONO_ADV
        px, pw = x + GUTTER, width - GUTTER
        page.text(px, y + 7.5, self.title, 6.6, family=SANS, weight="bold", color=C_MUTED)
        top = y + 11.0
        rows = (self.length + 15) // 16
        page.rect(px, top, pw, self.LINE * rows + 6, C_PANE, ec=C_EDGE, lw=0.7)
        colour = {}
        for start, size, col, _label, _b in self.spans:
            for off in range(start, start + size):
                colour[off] = col
        for r in range(rows):
            ly = top + 3 + self.LINE * r
            base = px + 4
            page.text(base, ly + self.LINE - 2.2, "%04x" % (r * 16), self.SIZE, color=C_MUTED)
            for i in range(16):
                off = r * 16 + i
                if off >= self.length:
                    break
                b = self.data.get(off)
                hx = base + (6 + 3 * i + (1 if i >= 8 else 0)) * cw
                ax_ = base + (6 + 3 * 16 + 2 + i) * cw
                col = colour.get(off)
                if col:
                    page.rect(hx - 0.6, ly + 0.5, 2 * cw + 1.2, self.LINE - 0.8, col, zorder=2)
                    page.rect(ax_, ly + 0.5, cw, self.LINE - 0.8, col, zorder=2)
                ink = C_INK if col else C_MUTED
                page.text(hx, ly + self.LINE - 2.2, "%02x" % b if b is not None else "??",
                          self.SIZE, color=ink, zorder=3)
                ch = chr(b) if b is not None and 32 <= b < 127 else "."
                page.text(ax_, ly + self.LINE - 2.2, ch, self.SIZE, color=ink, zorder=3)
        ly = top + self.LINE * rows + 10
        colw = (pw - 8) / 4.0
        for k, (_s, size, col, label, b) in enumerate(self.spans):
            lx = px + 4 + (k % 4) * colw
            yy = ly + 12 * (k // 4)
            page.rect(lx, yy, 9, 7, col, ec=C_EDGE, lw=0.4)
            if b is not None:
                page.badge(lx + 15, yy + 3.5, b, r=3.9)
            page.text(lx + 22, yy + 6.2, clip("%s (%d B)" % (label, size), 40), 6.0,
                      family=SANS, color=C_INK)


class Notes(Component):
    HEAD = 7.0
    BODY = 6.6
    LEAD = 8.4

    def __init__(self, entries, title="Callouts"):
        self.entries = entries          # [(badge or None, heading, body)]
        self.title = title

    def _layout(self, width):
        tw = width - GUTTER - 10
        out = []
        for b, head, body in self.entries:
            hl = wrap(head, tw, self.HEAD, "bold") if head else []
            bl = wrap(body, tw, self.BODY) if body else []
            out.append((b, hl, bl))
        return out

    def height(self, width):
        h = 13.0
        for _b, hl, bl in self._layout(width):
            h += self.LEAD * (len(hl) + len(bl)) + 4.5
        return h + 4

    def draw(self, page, x, y, width):
        page.rect(x, y, width, self.height(width), "#fbfbf8", ec="#c9c9c0", lw=0.6)
        page.text(x + 6, y + 9.5, self.title, 7.2, family=SANS, weight="bold", color=C_MUTED)
        yy = y + 13.0
        for b, hl, bl in self._layout(width):
            if b is not None:
                page.badge(x + GUTTER / 2 + 1.5, yy + 4.6, b, r=4.6)
            for ln in hl:
                page.text(x + GUTTER + 4, yy + 6.6, ln, self.HEAD, family=SANS, weight="bold")
                yy += self.LEAD
            for ln in bl:
                page.text(x + GUTTER + 4, yy + 6.4, ln, self.BODY, family=SANS)
                yy += self.LEAD
            yy += 4.5


class Table(Component):
    SIZE = 6.0
    LINE = 8.6

    def __init__(self, title, header, rows, widths, badge=None):
        self.title, self.header, self.rows, self.widths = title, header, rows, widths
        self.badge_no = badge

    def height(self, width):
        return 12.0 + self.LINE * (len(self.rows) + 1) + 6

    def draw(self, page, x, y, width):
        cw = self.SIZE * MONO_ADV
        px, pw = x + GUTTER, width - GUTTER
        if self.badge_no is not None:
            page.badge(x + GUTTER / 2 - 0.5, y + 5.5, self.badge_no, r=4.4)
        page.text(px, y + 8, self.title, 6.6, family=SANS, weight="bold", color=C_MUTED)
        top = y + 12.0
        page.rect(px, top, pw, self.LINE * (len(self.rows) + 1) + 4, C_PANE, ec=C_EDGE, lw=0.6)
        page.rect(px, top, pw, self.LINE + 1, C_HEAD, zorder=2)
        for r, row in enumerate([self.header] + self.rows):
            cx = px + 4
            for val, w in zip(row, self.widths):
                page.text(cx, top + self.LINE * (r + 1) - 1.6, clip(val, w), self.SIZE,
                          weight="bold" if r == 0 else "normal", zorder=3)
                cx += (w + 1) * cw


class Stack(Component):
    def __init__(self, parts, gap=GAP):
        self.parts, self.gap = parts, gap

    def height(self, width):
        return sum(p.height(width) for p in self.parts) + self.gap * (len(self.parts) - 1)

    def draw(self, page, x, y, width):
        for p in self.parts:
            p.draw(page, x, y, width)
            y += p.height(width) + self.gap


class Chart(Component):
    def __init__(self, h, plot):
        self.h, self.plot = h, plot

    def height(self, width):
        return self.h

    def draw(self, page, x, y, width):
        self.plot(page, x, y, width, self.h)


def render(path: str, rows: List[List[Tuple[Component, float]]]):
    """rows: list of [(component, width), ...]; widths <= 1 are fractions of the
    usable width.  Heights are measured first so nothing overlaps or clips."""
    usable = PAGE_W - 2 * MARGIN
    plan, total = [], MARGIN
    for row in rows:
        widths = []
        n = len(row)
        for _c, w in row:
            widths.append(w * (usable - GAP * (n - 1)) if w <= 1 else w)
        h = max(c.height(w) for (c, _), w in zip(row, widths))
        plan.append((row, widths, total))
        total += h + GAP
    total += MARGIN - GAP
    page = Page(total)
    for row, widths, top in plan:
        x = MARGIN
        for (c, _), w in zip(row, widths):
            c.draw(page, x, top, w)
            x += w + GAP
    page.save(path)
    return path


# --------------------------------------------------------------------------- packet rows

LIST_FIELDS = ["frame.number", "frame.time_relative", "_ws.col.Source", "_ws.col.Destination",
               "_ws.col.Protocol", "frame.len", "_ws.col.Info", "tcp.stream", "tcp.srcport",
               "tcp.dstport", "tcp.flags", "tcp.flags.str", "tcp.len", "tcp.seq", "tcp.ack",
               "tcp.analysis.flags", "tcp.analysis.window_update", "ip.src", "ip.dst", "ip.ttl"]

COLUMNS = [("No.", "no", 5, "right"), ("Time", "time", 9, "right"), ("Source", "src", 11, "left"),
           ("Destination", "dst", 11, "left"), ("Protocol", "proto", 9, "left"),
           ("Length", "len", 6, "right"), ("Info", "info", 0, "left")]


def to_row(r: Dict[str, str]) -> Dict:
    """A tshark fields row -> packet-list row with Wireshark's colouring rule."""
    flags = as_int(r.get("tcp.flags", ""), 0) or 0
    has_tcp = bool(r.get("tcp.stream", ""))
    proto_col = r.get("_ws.col.Protocol", "")
    if r.get("tcp.analysis.flags") and not r.get("tcp.analysis.window_update"):
        style = "bad"
    elif has_tcp and flags & 0x03:
        style = "synfin"
    elif proto_col.startswith("HTTP"):
        style = "http"
    elif has_tcp:
        style = "tcp"
    else:
        style = "other"
    row = {
        "no": as_int(r["frame.number"]),
        "time": "%.6f" % (as_float(r["frame.time_relative"], 0.0)),
        "src": r.get("_ws.col.Source", ""), "dst": r.get("_ws.col.Destination", ""),
        "proto": proto_col, "len": r.get("frame.len", ""), "info": r.get("_ws.col.Info", "").strip(),
        "flagstr": r.get("tcp.flags.str", ""), "style": style, "raw": r,
        "stream": as_int(r.get("tcp.stream", ""), None), "tcp_flags": flags,
        "tcp_len": as_int(r.get("tcp.len", ""), 0) or 0,
        "sport": as_int(r.get("tcp.srcport", "")), "dport": as_int(r.get("tcp.dstport", "")),
        "ip_src": r.get("ip.src", "").split(",")[0], "ip_dst": r.get("ip.dst", "").split(",")[0],
    }
    return row


def with_gaps(rows: List[Dict], explain: Callable[[int, int], str] = None) -> List[Dict]:
    """Insert a note row wherever the display filter hides frames."""
    out = []
    for prev, cur in zip([None] + rows[:-1], rows):
        if prev is not None and cur["no"] - prev["no"] > 1:
            hidden = cur["no"] - prev["no"] - 1
            text = "⋯ %d frame%s hidden by the display filter ⋯" % (
                hidden, "" if hidden == 1 else "s")
            if explain:
                text = explain(prev["no"], cur["no"]) or text
            out.append({"gap": text})
        out.append(cur)
    return out


def lan_label(ip: str) -> str:
    if ip == TRACKER[1]:
        return "tracker, LAN A"
    if ip == SEED[1]:
        return "seed, LAN A"
    lan = lan_of_ip(ip)
    return "LAN %s" % lan if lan else "outside the LANs"


def source_line(pcap_name: str, version: str, lua: bool, extra: str = "") -> str:
    s = "Rendered from pcaps/%s with tshark %s%s" % (pcap_name, version,
                                                     " + " + LUA_REL if lua else "")
    s += extra
    return s + " — drawn from tshark output, not a Wireshark GUI screenshot"


def parse_query(uri: str) -> "OrderedDict[str, str]":
    q = OrderedDict()  # type: OrderedDict
    if "?" in uri:
        for part in uri.split("?", 1)[1].split("&"):
            k, _, v = part.partition("=")
            q[k] = v
    return q


# --------------------------------------------------------------------------- figures 1, 2

ANNOUNCE_FIELDS = LIST_FIELDS + ["http.request", "http.request.uri", "http.response.code",
                                 "http.request_in", "json.member_with_value"]


def peer_count(row) -> Optional[int]:
    vals = row["raw"].get("json.member_with_value", "")
    if not vals:
        return None
    return sum(1 for v in vals.split(",") if v.startswith("ip:"))


def figures_announce(ts: Tshark, ctx: Dict) -> List[str]:
    pcap = os.path.join(PCAP_DIR, "announce.pcapng")
    rows = [to_row(r) for r in ts.fields(pcap, ANNOUNCE_FIELDS, lua=True)]
    by_no = {r["no"]: r for r in rows}
    gets = [r for r in rows if r["raw"].get("http.request") and "/announce" in r["raw"].get("http.request.uri", "")]
    if not gets:
        raise FigureError("announce.pcapng: no GET /announce")
    # A packet-limited capture can cut a connection short, so only consider an
    # announce whose SYN, SYN-ACK, ACK and HTTP reply are all in the capture.
    # Prefer one from LAN C (it crosses both routers), then a reply that lists
    # at least one peer, then the earliest.
    replies = {}
    for r in rows:
        req_in = as_int(r["raw"].get("http.request_in"), None)
        if req_in is not None and r["raw"].get("http.response.code"):
            replies.setdefault(req_in, r)
    choices = []
    for g in gets:
        srows_ = [r for r in rows if r["stream"] == g["stream"]]
        syn_ = next((r for r in srows_ if r["tcp_flags"] & 0x12 == 0x02), None)
        synack_ = next((r for r in srows_ if r["tcp_flags"] & 0x12 == 0x12), None)
        ack_ = next((r for r in srows_ if synack_ is not None and r["no"] > synack_["no"]
                     and r["tcp_flags"] == 0x10 and syn_ is not None
                     and r["ip_src"] == syn_["ip_src"] and r["tcp_len"] == 0), None)
        resp_ = replies.get(g["no"])
        if None in (syn_, synack_, ack_, resp_):
            continue
        choices.append(((lan_of_ip(g["ip_src"]) != "C", not peer_count(resp_), g["no"]),
                        g, srows_, syn_, synack_, ack_, resp_))
    if not choices:
        raise FigureError("announce.pcapng: no GET /announce with its TCP handshake and reply "
                          "inside the capture")
    _key, get, srows, syn, synack, ack, resp = min(choices, key=lambda c: c[0])
    stream = get["stream"]
    version, pk = ts.pdml(pcap, [syn["no"], synack["no"], ack["no"], get["no"], resp["no"]], lua=True)
    ctx["version"] = version
    for f in (syn, synack, ack, get, resp):
        if f["no"] not in pk:
            raise FigureError("announce.pcapng: PDML lacks frame %d" % f["no"])
    total = len(rows)
    ctx["announce"] = {"gets": gets, "rows": by_no}

    # ---- figure 1
    g = pk[get["no"]]
    uri = field_show(g, "http.request.uri")
    q = parse_query(uri)
    ttl = as_int(field_show(g, "ip.ttl"), None)
    for need in ("info_hash", "peer_id", "port", "uploaded", "downloaded", "left", "event"):
        if need not in q:
            raise FigureError("announce frame %d: query lacks %s" % (get["no"], need))
    pnum = {"info_hash": 6, "peer_id": 7, "port": 8, "uploaded": 9, "downloaded": 9,
            "left": 9, "event": 10}

    def param_badge(n):
        if n.name == "http.request.uri.query.parameter":
            return pnum.get(n.show.split("=", 1)[0])
        return None
    req_line = [c for c in proto(g, "http").children if c.text.startswith("GET ")]
    rules = Rules(
        expand=lambda n: n.name in ("ip", "http", "http.request.uri", "http.request.uri.query")
        or n in req_line,
        keep=lambda n: (n.parent is None or n.parent.name != "ip"
                        or n.name in ("ip.ttl", "ip.src", "ip.dst"))
        and n.name != "_ws.expert",
        badge=badge_map([(names("ip", "ip.src", "ip.dst", "tcp"), 4), (names("ip.ttl"), 5),
                         (names("http.response_in"), 11)]),
        quiet=lambda n: n in req_line)
    base_badge = rules.badge
    rules.badge = lambda n: param_badge(n) or base_badge(n)
    details = TreePane("Packet details · frame %d (selected)" % get["no"], tree_lines(g, rules),
                       footer="Pruned for space; full tree: tshark -n -V -r pcaps/announce.pcapng "
                              "-Y \"frame.number == %d\"" % get["no"])

    flag_panes = []
    for k, f in ((1, syn), (2, synack), (3, ack)):
        p = pk[f["no"]]
        tcp = proto(p, "tcp")
        head = Line(0, " ", "Frame %d  %s:%s → %s:%s" % (
            f["no"], f["ip_src"], f["sport"], f["ip_dst"], f["dport"]), k, "head")
        sub = [n for n in tcp.children if n.name in ("tcp.seq", "tcp.ack", "tcp.flags")]
        fr = Rules(expand=names("tcp.flags"),
                   keep=lambda n: n.name in ("tcp.flags.ack", "tcp.flags.push", "tcp.flags.reset",
                                             "tcp.flags.syn", "tcp.flags.fin", "tcp.flags.str"),
                   badge=badge_map([(names("tcp.flags"), k)]), quiet=lambda n: True)
        flag_panes.append(TreePane("TCP flags · frame %d" % f["no"], [head] + tree_lines(sub, fr)))

    cols = COLUMNS[:6] + [("TCP flags", "flagstr", 12, "left"), COLUMNS[6]]
    plist = PacketList(cols, srows, selected=[get["no"]],
                       badges={syn["no"]: 1, synack["no"]: 2, ack["no"]: 3, get["no"]: 4, resp["no"]: 11})
    client = "%s:%s" % (get["ip_src"], get["sport"])
    server = "%s:%s" % (get["ip_dst"], get["dport"])
    syn_mss = re.search(r"MSS=(\d+)", syn["info"])
    hops = 64 - ttl if ttl is not None and ttl <= 64 else None
    notes = [
        (1, "SYN · frame %d · t=%s s" % (syn["no"], syn["time"]),
         "%s → %s. Only the SYN bit is set (flags %s = %s); Seq=0 (relative)%s." % (
             client, server, "0x%03x" % syn["tcp_flags"], syn["flagstr"],
             ", MSS option %s" % syn_mss.group(1) if syn_mss else "")),
        (2, "SYN-ACK · frame %d" % synack["no"],
         "The tracker answers from port %s with SYN and ACK set (0x%03x = %s), Ack=1." % (
             synack["sport"], synack["tcp_flags"], synack["flagstr"])),
        (3, "ACK · frame %d" % ack["no"],
         "ACK only (0x%03x): the 3-way handshake is complete; data can flow." % ack["tcp_flags"]),
        (4, "HTTP GET · frame %d" % get["no"],
         "%s (%s) → %s (tracker), TCP stream %s, %s-byte frame." % (
             client, lan_label(get["ip_src"]), server, stream, get["len"])),
        (5, "IP TTL = %s" % ttl,
         ("Linux sends with TTL 64, so the request crossed %d routers (LAN C → r2 → r1 "
          "→ LAN A)." % hops) if hops and lan_of_ip(get["ip_src"]) == "C"
         else "TTL as received by the tracker."),
        (6, "info_hash", "%s (64 hex = SHA-256 of the manifest) identifies the swarm." % q["info_hash"]),
        (7, "peer_id", "%s (20 random bytes, hex)." % q["peer_id"]),
        (8, "port = %s" % q["port"], "The TCP port this peer accepts peer-wire connections on."),
        (9, "uploaded / downloaded / left",
         "%s / %s / %s bytes: a fresh leecher still missing the whole file." % (
             q["uploaded"], q["downloaded"], q["left"])
         if q["downloaded"] == "0" and q["left"] not in ("", "0")
         else "%s / %s / %s bytes." % (q["uploaded"], q["downloaded"], q["left"])),
        (10, "event = %s" % q["event"], "First announce of this peer; later ones are periodic."),
        (11, "Reply · frame %d" % resp["no"],
         "%s %s → %s, see figure 2." % (resp["proto"], server, client)),
    ]
    out1 = render(os.path.join(OUT_DIR, "01_announce_request.png"), [
        [(Title("Figure 1. Tracker announce: TCP 3-way handshake and HTTP GET /announce",
                source_line("announce.pcapng", version, True),
                "Capture on the tracker host, tcp port 8000 · %d frames · the packet list "
                "shows TCP stream %d only" % (total, stream)), 1)],
        [(FilterBar("tcp.stream eq %d" % stream, "Displayed: %d of %d" % (len(srows), total)), 1)],
        [(plist, 1)],
        [(details, 0.58), (Notes(notes), 0.42)],
        [(flag_panes[0], 1 / 3.0), (flag_panes[1], 1 / 3.0), (flag_panes[2], 1 / 3.0)],
    ])

    ctx.setdefault("readme", []).append({
        "png": "01_announce_request.png", "pcap": "announce.pcapng",
        "filter": "tcp.stream eq %d" % stream,
        "select": "%d, %d, %d (TCP flags), %d (GET)" % (syn["no"], synack["no"], ack["no"], get["no"]),
        "what": "SYN, SYN-ACK and ACK with their flag bits; GET /announce from %s to %s with every "
                "query parameter (info_hash, peer_id, port, uploaded, downloaded, left, event=%s), "
                "addresses, ports and IP TTL %s" % (client, server, q["event"], ttl)})

    # ---- figure 2
    rp = pk[resp["no"]]
    js = proto(rp, "json")
    if js is None:
        raise FigureError("announce frame %d: no JSON body" % resp["no"])
    members = {}
    for m in js.children[0].children if js.children else []:
        if m.name == "json.member":
            members[m.show] = m
    for need in ("interval", "peers"):
        if need not in members:
            raise FigureError("announce frame %d: JSON lacks %s" % (resp["no"], need))

    def member_value(m):
        v = [c for c in m.children if c.name.startswith("json.value")]
        return v[0].show if v else ""
    arr = members["peers"].find("json.array")
    objs = [c for c in arr.children if c.name == "json.object"] if arr is not None else []
    peers = []
    for o in objs:
        d = {}
        for m in o.children:
            if m.name == "json.member":
                d[m.show] = member_value(m)
        peers.append(d)
    expand_objs = set(id(o) for o in objs[:2])
    http_first = [c for c in proto(rp, "http").children if c.text.startswith("HTTP/1.1")]
    segs = field(rp, "tcp.segments")
    rules2 = Rules(
        expand=lambda n: n.name in ("http", "json", "json.array") or n in http_first
        or (n.name == "json.object" and (n.parent is not None and n.parent.name == "json"
                                         or id(n) in expand_objs))
        or (n.name == "json.member" and (n.parent is not None and n.parent.name == "json.object")
            and (n.parent.parent is not None and n.parent.parent.name == "json"
                 or id(n.parent) in expand_objs) and n.show != "peer_id"),
        keep=lambda n: n.name not in ("_ws.expert", "tcp.segment", "tcp.reassembled.data")
        and not (n.parent is not None and n.parent.name == "json.member"
                 and not (n.name.startswith("json.value") or n.name in ("json.array", "json.object"))),
        badge=badge_map([(names("tcp.segments", "tcp.segment.count"), 3),
                         (names("http.response.code"), 2),
                         (names("http.content_type", "http.content_length_header"), 2),
                         (names("http.request_in"), 1),
                         (lambda n: n.name == "json.member" and n.show == "interval", 4),
                         (lambda n: n.name == "json.member" and n.show in ("complete", "incomplete"), 5),
                         (lambda n: n.name == "json.member" and n.show == "peers", 6)]),
        quiet=lambda n: n.name in ("json.member", "tcp.segments") or n in http_first)
    details2 = TreePane("Packet details · frame %d (selected)" % resp["no"], tree_lines(rp, rules2),
                        footer="Pruned for space: JSON key/path helper fields hidden, peers 3..%d "
                               "collapsed (all listed in the table)" % len(objs))
    https = [r for r in rows if r["proto"].startswith("HTTP")]
    replies = [r for r in https if r["raw"].get("http.response.code")]
    counts = [peer_count(r) for r in replies]
    first_reply = replies[0] if replies else None
    badges2 = {get["no"]: 1, resp["no"]: 2}
    if first_reply is not None and first_reply["no"] != resp["no"]:
        badges2[first_reply["no"]] = 7
    plist2 = PacketList(COLUMNS, https, selected=[resp["no"]], badges=badges2)
    content_len = field_show(rp, "http.content_length")
    seg_count = field_show(rp, "tcp.segment.count")
    requester_listed = any(p.get("ip") == get["ip_src"] for p in peers)
    complete = member_value(members["complete"]) if "complete" in members else "?"
    incomplete = member_value(members["incomplete"]) if "incomplete" in members else "?"
    notes2 = [
        (1, "Request · frame %d" % get["no"], "The GET /announce of figure 1 from %s." % client),
        (2, "HTTP/1.1 %s %s · frame %d" % (field_show(rp, "http.response.code"),
                                             field_show(rp, "http.response.phrase"), resp["no"]),
         "%s → %s, Content-Type %s, Content-Length %s bytes, answered %.1f ms after the request." % (
             server, client, field_show(rp, "http.content_type"), content_len,
             1000 * as_float(field_show(rp, "http.time"), 0.0))),
        (3, "Reassembled from %s TCP segments" % seg_count,
         clean(segs.text) if segs is not None else "Headers and body in one segment."),
        (4, "interval = %s" % member_value(members["interval"]),
         "Seconds until the peer must announce again (the tracker expires silent peers)."),
        (5, "complete = %s, incomplete = %s" % (complete, incomplete),
         "Seeders and leechers the tracker knows in this swarm."),
        (6, "peers[]: %d entries" % len(peers),
         "Each is {ip, peer_id, port}; listed in the table below. The requester itself is %s." % (
             "listed" if requester_listed else "not in the list")),
    ]
    if first_reply is not None and counts:
        notes2.append((7, "Peer-list size per reply",
                       "Peers per reply in capture order: %s. The first reply (frame %d, to %s) "
                       "has an empty list." % (", ".join(str(c) for c in counts), first_reply["no"],
                                               first_reply["dst"])
                       if counts[0] == 0 else
                       "Peers per reply in capture order: %s." % ", ".join(str(c) for c in counts)))
    ptable = Table("peers[] of frame %d (from the JSON fields)" % resp["no"],
                   ["#", "ip", "port", "peer_id", "where"],
                   [[str(i + 1), p.get("ip", ""), p.get("port", ""), p.get("peer_id", ""),
                     lan_label(p.get("ip", ""))] for i, p in enumerate(peers)],
                   [2, 11, 5, 40, 14], badge=6)
    out2 = render(os.path.join(OUT_DIR, "02_announce_response.png"), [
        [(Title("Figure 2. Tracker response: HTTP 200 with the JSON peer list",
                source_line("announce.pcapng", version, True),
                "Capture on the tracker host, tcp port 8000 · all %d HTTP messages listed, the "
                "reply to figure 1's request is selected" % len(https)), 1)],
        [(FilterBar("http", "Displayed: %d of %d" % (len(https), total)), 1)],
        [(plist2, 1)],
        [(details2, 0.58), (Stack([Notes(notes2), ptable]), 0.42)],
    ])
    ctx["readme"].append({
        "png": "02_announce_response.png", "pcap": "announce.pcapng", "filter": "http",
        "select": str(resp["no"]),
        "what": "HTTP/1.1 %s reply in frame %d (%s TCP segment%s) and its JSON body: interval %s, "
                "complete %s, incomplete %s, peers[] with %d ip/port/peer_id entries" % (
                    field_show(rp, "http.response.code"), resp["no"], seg_count or "1",
                    "" if seg_count in ("", "1") else "s", member_value(members["interval"]),
                    complete, incomplete, len(peers))})
    return [out1, out2]


# --------------------------------------------------------------------------- figures 3, 4

PEER_FIELDS = LIST_FIELDS + ["p2pcn.type", "p2pcn.index"]


def p2_types(row) -> List[int]:
    return [as_int(t) for t in row["raw"].get("p2pcn.type", "").split(",") if t != ""]


def p2_indexes(row) -> List[int]:
    return [as_int(t) for t in row["raw"].get("p2pcn.index", "").split(",") if t != ""]


def pdus(row) -> List[Tuple[int, int]]:
    """(type, index) of each REQUEST/PIECE/HAVE in a frame (only those carry an index)."""
    return list(zip([t for t in p2_types(row) if t in (2, 3, 4)], p2_indexes(row)))


def p2pcn_pdu(protos: List[Node], mtype: int, index: Optional[int] = None) -> Optional[Node]:
    for p in protos:
        if p.name != "p2pcn":
            continue
        t = p.find("p2pcn.type")
        if t is None or t.show != str(mtype):
            continue
        if index is not None:
            i = p.find("p2pcn.index")
            if i is None or i.show != str(index):
                continue
        return p
    return None


def figures_peerwire(ts: Tshark, ctx: Dict) -> List[str]:
    pcap = os.path.join(PCAP_DIR, "peerwire.pcapng")
    rows = [to_row(r) for r in ts.fields(pcap, PEER_FIELDS, lua=True)]
    total = len(rows)
    p2rows = [r for r in rows if p2_types(r)]
    if not p2rows:
        raise FigureError("peerwire.pcapng: no P2PCN messages")
    # The capture host is the one address present in every P2PCN frame.
    common = set.intersection(*({r["ip_src"], r["ip_dst"]} for r in p2rows))
    host = sorted(common)[0] if len(common) == 1 else None
    # Who opened each TCP connection (the SYN without ACK).
    opener = {}  # type: Dict[int, str]
    for r in rows:
        if r["stream"] is not None and r["tcp_flags"] & 0x12 == 0x02:
            opener.setdefault(r["stream"], r["ip_src"])

    def same_dir(a, b):
        return a["stream"] == b["stream"] and a["ip_src"] == b["ip_src"] and a["sport"] == b["sport"]

    def reverse_dir(a, b):
        return a["stream"] == b["stream"] and a["ip_src"] == b["ip_dst"] and a["sport"] == b["dport"]

    # ---- figure 3 selections: the first HANDSHAKE, the reply on the same
    # connection, and each side's BITFIELD (same frame or a later one).
    hs_rows = [r for r in rows if any(t in (0, 1) for t in p2_types(r))]
    hs = [r for r in hs_rows if 0 in p2_types(r)]
    if not hs:
        raise FigureError("peerwire.pcapng: no HANDSHAKE")
    def bitfield_frame(h):
        if 1 in p2_types(h):
            return h
        return next((r for r in hs_rows if r["no"] > h["no"] and same_dir(r, h)
                     and 1 in p2_types(r)), None)

    # The capture is packet-limited, so take the first HANDSHAKE whose reply and
    # both BITFIELDs are all inside it.
    pair = None
    for a in hs:
        b = next((r for r in hs if r["no"] > a["no"] and reverse_dir(r, a)), None) or \
            next((r for r in hs if reverse_dir(r, a)), None)
        if b is None:
            continue
        fa, fb = bitfield_frame(a), bitfield_frame(b)
        if fa is not None and fb is not None:
            pair = (a, b, fa, fb)
            break
    if pair is None:
        raise FigureError("peerwire.pcapng: no connection with HANDSHAKE and BITFIELD "
                          "in both directions")
    a, b, fa, fb = pair
    hs_a, hs_b, bf_a, bf_b = (a, b, fa, fb) if a["no"] < b["no"] else (b, a, fb, fa)

    # ---- figure 4 selections.  A REQUEST late in a packet-limited capture may
    # have no PIECE inside it, so look at every frame that carries REQUESTs and
    # pair it with the first PIECE, on the same connection in the opposite
    # direction, for one of the indexes that frame requested.  Prefer a frame
    # with several (pipelined) REQUESTs, then one whose piece is followed by a
    # HAVE inside the capture, then the earliest.
    def answer(rq):
        idx = [i for t, i in pdus(rq) if t == 2]
        for r in p2rows:
            if r["no"] > rq["no"] and reverse_dir(r, rq):
                got = [i for t, i in pdus(r) if t == 3 and i in idx]
                if got:
                    return r, got[0]
        return None, None

    def follow_up(rq, pc, pidx):
        getter_ = rq["ip_src"]
        after_ = [r for r in p2rows if r["no"] > pc["no"]
                  and any(t in (2, 3, 4) for t in p2_types(r))]
        cand_ = after_[:40]
        refill_k_ = next((k for k, r in enumerate(cand_) if same_dir(r, rq)
                          and any(t == 2 for t, _ in pdus(r))), None)
        # Rows that belong to this piece: the HAVEs for it, REQUESTs for it sent
        # to the getter, and the next REQUEST on the connection.  The window ends
        # at the last such row of the burst right after the PIECE (more than 3
        # unrelated rows in a row end the burst), so a much later REQUEST for
        # the same piece does not drag unrelated rows into the list.
        last = None
        for k, r in enumerate(cand_):
            if (r["ip_src"] == getter_ and (4, pidx) in pdus(r)) \
                    or (r["ip_dst"] == getter_ and (2, pidx) in pdus(r)) or k == refill_k_:
                last = k
            elif k - (last if last is not None else -1) > 3:
                break
        window_ = cand_[:min(last + 1, 18)] if last is not None else cand_[:6]
        haves_ = [r for r in window_ if r["ip_src"] == getter_ and (4, pidx) in pdus(r)]
        asks_ = [r for r in window_ if r["ip_dst"] == getter_ and (2, pidx) in pdus(r)]
        refill_ = next((r for r in window_ if same_dir(r, rq)
                        and any(t == 2 for t, _ in pdus(r))), None)
        return window_, haves_, asks_, refill_

    choices = []
    for rq in (r for r in p2rows if 2 in p2_types(r)):
        pc, pidx = answer(rq)
        if pc is None:
            continue
        fu = follow_up(rq, pc, pidx)
        choices.append(((p2_types(rq).count(2) < 2, not fu[1], rq["no"]), rq, pc, pidx, fu))
    if not choices:
        raise FigureError("peerwire.pcapng: no REQUEST with its PIECE inside the capture")
    _key, req, piece, piece_idx, (window, haves, asks, refill) = min(choices, key=lambda c: c[0])
    req_idx = [i for t, i in pdus(req) if t == 2]
    getter = req["ip_src"]
    reupload = next((r for r in p2rows if r["no"] > piece["no"] and r["ip_src"] == getter
                     and (3, piece_idx) in pdus(r)), None)

    wanted = [hs_a, hs_b, bf_a, bf_b, req, piece]
    version, pk = ts.pdml(pcap, [f["no"] for f in wanted], lua=True)
    for f in wanted:
        if f["no"] not in pk:
            raise FigureError("peerwire.pcapng: PDML lacks frame %d" % f["no"])

    # ---- figure 3
    ann = ctx.get("announce", {})
    id_owner = {}
    for g in ann.get("gets", []):
        qq = parse_query(g["raw"].get("http.request.uri", ""))
        id_owner.setdefault(qq.get("peer_id", ""), (g["ip_src"], g["no"]))
    ann_hashes = set(parse_query(g["raw"].get("http.request.uri", "")).get("info_hash", "")
                     for g in ann.get("gets", []))

    def hs_badge(n):
        if n.name == "p2pcn.length":
            t = n.parent.find("p2pcn.type") if n.parent is not None else None
            return 3 if t is not None and t.show == "0" else 8
        return {"p2pcn.type": 4, "p2pcn.tag": 5, "p2pcn.info_hash": 6, "p2pcn.peer_id": 7,
                "p2pcn.bitfield": 8, "p2pcn.bitfield_set": 9}.get(n.name)

    panes = []
    info = {}
    for k, h, bf in ((1, hs_a, bf_a), (2, hs_b, bf_b)):
        p = pk[h["no"]]
        hsp = p2pcn_pdu(p, 0)
        bfp = p2pcn_pdu(pk[bf["no"]], 1)
        if hsp is None or bfp is None:
            raise FigureError("peerwire frames %d/%d: HANDSHAKE or BITFIELD not dissected"
                              % (h["no"], bf["no"]))
        r = Rules(expand=names("p2pcn"), badge=lambda n, k=k: k if n.name == "tcp" else hs_badge(n))
        lines = tree_lines(p, r)
        title = "Packet details · frame %d (selected)" % h["no"]
        if bf is not h:  # BITFIELD sent in a later segment: show it under its own frame
            lines.append(Line(0, " ", "Frame %d (BITFIELD, same direction)" % bf["no"], None, "head"))
            lines += tree_lines([bfp], r, depth=0)
            title = "Packet details · frames %d and %d (selected)" % (h["no"], bf["no"])
        panes.append(TreePane(title, lines))
        info[k] = {
            "len": hsp.find("p2pcn.length").show, "tag": hsp.find("p2pcn.tag").show,
            "hash": hsp.find("p2pcn.info_hash").value, "pid": hsp.find("p2pcn.peer_id").value,
            "bf_len": bfp.find("p2pcn.length").show,
            "bf_bytes": bfp.find("p2pcn.bitfield").size if bfp.find("p2pcn.bitfield") else 0,
            "set": field_show([bfp], "p2pcn.bitfield_set", "0"),
            "sizes": [hsp.find(nm).size for nm in ("p2pcn.type", "p2pcn.tag", "p2pcn.info_hash",
                                                   "p2pcn.peer_id")],
            "tcp_len": field_show(p, "tcp.len"),
        }
    pa = pk[hs_a["no"]]
    flen = as_int(field_show(pa, "frame.len"), 0)
    data = frame_bytes(pa, flen)
    spans = []
    palette = ["#ffd8a8", "#ffc9c9", "#d0ebff", "#c3fae8", "#e5dbff", "#ffd8a8", "#ffc9c9", "#fff3bf"]
    labels = [("p2pcn.length", "length", 3), ("p2pcn.type", "type", 4), ("p2pcn.tag", "tag", 5),
              ("p2pcn.info_hash", "info_hash", 6), ("p2pcn.peer_id", "peer_id", 7)]
    hsp = p2pcn_pdu(pa, 0)
    for (nm, label, b), col in zip(labels, palette):
        n = hsp.find(nm)
        spans.append((n.pos, n.size, col, "HANDSHAKE " + label, b))
    if bf_a is hs_a:
        bfp = p2pcn_pdu(pa, 1)
        for (nm, label, b), col in zip([("p2pcn.length", "length", 8), ("p2pcn.type", "type", 4),
                                        ("p2pcn.bitfield", "bitfield", 9)], palette[5:]):
            n = bfp.find(nm)
            if n is not None:
                spans.append((n.pos, n.size, col, "BITFIELD " + label, b))
    hexpane = HexPane("Packet bytes · frame %d (P2PCN bytes coloured)" % hs_a["no"], data, flen, spans)
    s = info[1]["sizes"]
    same_hash = info[1]["hash"] == info[2]["hash"]
    in_announce = info[1]["hash"] in ann_hashes

    def owner(pid):
        o = id_owner.get(pid)
        return (" — the peer_id %s announced to the tracker (announce.pcapng frame %d)" % o) if o else ""

    def who(ip):
        tag = lan_label(ip)
        return "%s, capture host" % tag if ip == host else tag

    conn_by = opener.get(hs_a["stream"])
    if conn_by is None:
        opened = "The capture does not include this connection's SYN."
    else:
        opened = "%s opened this TCP connection%s." % (
            conn_by, "" if conn_by == hs_a["ip_src"] else "; the accepting side sends its HANDSHAKE first")
    together = ("HANDSHAKE and BITFIELD travel in one %s-byte TCP segment." % info[1]["tcp_len"]
                if bf_a is hs_a else "Its BITFIELD follows in frame %d." % bf_a["no"])
    notes3 = [
        (1, "Frame %d · %s:%s → %s:%s" % (hs_a["no"], hs_a["ip_src"], hs_a["sport"],
                                                  hs_a["ip_dst"], hs_a["dport"]),
         "First HANDSHAKE of the capture, from %s. %s %s" % (who(hs_a["ip_src"]), opened, together)),
        (2, "Frame %d · the reply, %s → %s" % (hs_b["no"], hs_b["ip_src"], hs_b["ip_dst"]),
         "Same TCP stream %s, opposite direction (%s)%s." % (
             hs_b["stream"], who(hs_b["ip_src"]),
             "" if bf_b is hs_b else "; BITFIELD in frame %d" % bf_b["no"])),
        (3, "length = %s" % info[1]["len"],
         "Bytes after the 4-byte length field: type %d + tag %d + info_hash %d + peer_id %d = %d." % (
             s[0], s[1], s[2], s[3], sum(s))),
        (4, "type = 0 HANDSHAKE, then type = 1 BITFIELD", "One byte after the length field."),
        (5, "tag = %s" % info[1]["tag"], "Protocol identifier; anything else closes the connection."),
        (6, "info_hash" + (" identical in both directions" if same_hash else " differs!"),
         "%s%s." % (info[1]["hash"], ", the same value the peers sent to the tracker"
                    if in_announce else "")),
        (7, "peer_id", "Frame %d: %s%s. Frame %d: %s%s." % (
            hs_a["no"], info[1]["pid"], owner(info[1]["pid"]),
            hs_b["no"], info[2]["pid"], owner(info[2]["pid"]))),
        (8, "BITFIELD length = %s" % info[1]["bf_len"],
         "%d type byte + %d bitfield bytes = %d bits, one per piece (piece 0 = MSB of byte 0)." % (
             info[1]["sizes"][0], info[1]["bf_bytes"], 8 * info[1]["bf_bytes"])),
        (9, "bits set: %s vs %s" % (info[1]["set"], info[2]["set"]),
         "%s holds %s pieces; %s holds %s." % (
             hs_a["ip_src"] + " (" + who(hs_a["ip_src"]) + ")", info[1]["set"],
             hs_b["ip_src"] + " (" + who(hs_b["ip_src"]) + ")", info[2]["set"])),
    ]
    sel3 = sorted({hs_a["no"], hs_b["no"], bf_a["no"], bf_b["no"]})
    plist3 = PacketList(COLUMNS, hs_rows, selected=sel3,
                        badges={hs_a["no"]: 1, hs_b["no"]: 2})
    where = "leecher %s" % host if host else "one leecher"
    out3 = render(os.path.join(OUT_DIR, "03_peer_handshake_bitfield.png"), [
        [(Title("Figure 3. Peer wire: HANDSHAKE and BITFIELD in both directions",
                source_line("peerwire.pcapng", version, True),
                "Capture on %s, tcp port 6881 · %d frames · every handshake of the "
                "capture listed" % (where, total)), 1)],
        [(FilterBar("p2pcn.type == 0 || p2pcn.type == 1", "Displayed: %d of %d" % (len(hs_rows), total)), 1)],
        [(plist3, 1)],
        [(panes[0], 0.5), (panes[1], 0.5)],
        [(hexpane, 0.56), (Notes(notes3), 0.44)],
    ])
    ctx.setdefault("readme", []).append({
        "png": "03_peer_handshake_bitfield.png", "pcap": "peerwire.pcapng",
        "filter": "p2pcn.type == 0 || p2pcn.type == 1",
        "select": ", ".join(str(n) for n in sel3),
        "what": "HANDSHAKE in both directions (length %s, type 0, tag %s, info_hash, peer_id) and "
                "BITFIELD (length %s, %s vs %s bits set), plus the coloured bytes of frame %d" % (
                    info[1]["len"], info[1]["tag"], info[1]["bf_len"], info[1]["set"],
                    info[2]["set"], hs_a["no"])})

    # ---- figure 4
    pr = pk[req["no"]]
    pp = pk[piece["no"]]
    piece_node = p2pcn_pdu(pp, 3, piece_idx)
    if piece_node is None:
        raise FigureError("peerwire frame %d: PIECE idx=%d not dissected" % (piece["no"], piece_idx))
    seg_node = field(pp, "tcp.segments")
    seg_count = field_show(pp, "tcp.segment.count")
    reasm_len = field_show(pp, "tcp.reassembled.length")
    seg_nodes = [n for n in seg_node.children if n.name == "tcp.segment"] if seg_node else []
    seg_frames = [as_int(n.show) for n in seg_nodes]
    seg_sizes = [n.size for n in seg_nodes]
    keep_segs = set(id(n) for n in (seg_nodes[:3] + seg_nodes[-1:] if len(seg_nodes) > 4 else seg_nodes))
    r_req = Rules(expand=names("p2pcn"),
                  badge=badge_map([(lambda n: (n.name == "p2pcn" and n.find("p2pcn.type") is not None
                                               and n.find("p2pcn.type").show == "2")
                                    or (n.name == "p2pcn.index" and n.parent is not None
                                        and n.parent.find("p2pcn.type").show == "2"), 1)]))
    r_piece = Rules(expand=lambda n: n is piece_node or n.name == "tcp.segments",
                    keep=lambda n: n.name != "tcp.reassembled.data"
                    and (n.name != "tcp.segment" or id(n) in keep_segs),
                    badge=badge_map([(names("tcp.segments", "tcp.segment.count",
                                            "tcp.reassembled.length"), 3),
                                     (lambda n: n is piece_node or (n.parent is piece_node and n.name in (
                                         "p2pcn.index", "p2pcn.piece_len")), 2)]),
                    quiet=names("tcp.segments"))
    lines_piece = tree_lines(pp, r_piece)
    if len(seg_nodes) > 4:  # say where the segment list was cut, in place
        cut = next(i for i, ln in enumerate(lines_piece) if ln.text == seg_nodes[2].text) + 1
        lines_piece.insert(cut, Line(lines_piece[cut - 1].depth, " ", "⋯ %d more segments "
                                     "not shown" % (len(seg_nodes) - 4), None, "dim"))
    d_req = TreePane("Packet details · frame %d (selected)" % req["no"], tree_lines(pr, r_req))
    d_piece = TreePane("Packet details · frame %d (selected)" % piece["no"], lines_piece,
                       footer="Segment list pruned to the first three and the last; reassembled "
                              "data bytes not shown" if seg_nodes else None)
    req_pdu = p2pcn_pdu(pr, 2)
    p_type = piece_node.find("p2pcn.type").size
    p_index = piece_node.find("p2pcn.index").size
    list_rows = [req, piece] + window

    def explain(a, b):
        if a == req["no"] and b == piece["no"] and seg_frames:
            inside = [f for f in seg_frames if a < f < b]
            return "⋯ %d frames hidden by the filter, %d of them TCP segments of the PIECE " \
                   "below (#%d … #%d) ⋯" % (b - a - 1, len(inside), seg_frames[0], seg_frames[-1])
        return None
    badges4 = {req["no"]: 1, piece["no"]: 2}
    for h in haves:
        badges4[h["no"]] = 4
    if refill is not None:
        badges4[refill["no"]] = 5
    for a in asks:
        badges4[a["no"]] = 6
    plist4 = PacketList(COLUMNS, with_gaps(list_rows, explain), selected=[req["no"], piece["no"]],
                        badges=badges4)
    t_req = as_float(req["raw"]["frame.time_relative"], 0.0)
    t_piece = as_float(piece["raw"]["frame.time_relative"], 0.0)
    plen = piece_node.find("p2pcn.length").show
    pdata = piece_node.find("p2pcn.piece_len").show
    many = len(req_idx) >= 2
    req_segs = field_show(pr, "tcp.segment.count")
    carried = ("in one %d-byte TCP segment" % req["tcp_len"] if not req_segs
               else "completed by this %d-byte segment (reassembled from %s TCP segments)"
               % (req["tcp_len"], req_segs))
    notes4a = [
        (1, "%s · frame %d" % ("Pipelined REQUESTs" if many else "REQUEST", req["no"]),
         "%s → %s %s (idx %s) %s: each REQUEST is a %d-byte message: "
         "length field = %s, type 2, a 4-byte index." % (
             req["ip_src"], req["ip_dst"],
             "asks for %d pieces at once" % len(req_idx) if many else "asks for one piece",
             ", ".join(str(i) for i in req_idx), carried, req_pdu.size,
             req_pdu.find("p2pcn.length").show)),
        (2, "PIECE idx=%d · frame %d · %.1f ms later" % (piece_idx, piece["no"],
                                                                   1000 * (t_piece - t_req)),
         "%s → %s on the same TCP connection. length %s = type %d + index %d + %s data "
         "bytes.%s" % (piece["ip_src"], piece["ip_dst"], plen, p_type, p_index, pdata,
                       " The frame that completes the message is listed; the bytes came in the "
                       "earlier segments." if seg_frames else "")),
        (3, "Reassembled across %s TCP segments" % seg_count if seg_frames else "One TCP segment",
         "Frames #%d … #%d, %s bytes = %d-byte length field + %s. Segment sizes %d–%d "
         "bytes: the capture sees the virtual interface's offload-coalesced segments, not "
         "MSS-sized wire packets." % (seg_frames[0], seg_frames[-1], reasm_len,
                                     piece_node.find("p2pcn.length").size, plen, min(seg_sizes),
                                     max(seg_sizes)) if seg_frames else "No reassembly needed."),
    ]
    notes4b = []
    if haves:
        dts = [as_float(h["raw"]["frame.time_relative"], 0.0) for h in haves]
        notes4b.append((4, "HAVE idx=%d · frame%s %s" % (
            piece_idx, "" if len(haves) == 1 else "s", ", ".join(str(h["no"]) for h in haves)),
            "Once the piece verifies, %s sends HAVE to %d peer%s (%s)%s." % (
                getter, len(haves), "" if len(haves) == 1 else "s",
                ", ".join(h["ip_dst"] for h in haves),
                " within %.0f µs" % (1e6 * (max(dts) - min(dts))) if len(haves) > 1 else "")))
    if refill is not None:
        notes4b.append((5, "Next REQUEST · frame %d" % refill["no"],
                        "A new REQUEST (idx %s) to %s on the same connection keeps requests "
                        "outstanding." % (", ".join(str(i) for t, i in pdus(refill) if t == 2),
                                          refill["ip_dst"])))
    if asks:
        notes4b.append((6, "Other peers want idx=%d" % piece_idx,
                        "%d peer%s (%s) REQUEST it from %s right after the HAVE." % (
                            len(asks), "" if len(asks) == 1 else "s",
                            ", ".join(a["ip_src"] for a in asks), getter)
                        + (" Later, frame %d carries PIECE idx=%d from %s to %s: a leecher "
                           "uploading to a peer." % (reupload["no"], piece_idx, getter,
                                                     reupload["ip_dst"]) if reupload else "")))
    if not notes4b:
        notes4b.append((None, "No HAVE or REQUEST for idx=%d in the rows shown" % piece_idx, ""))
    out4 = render(os.path.join(OUT_DIR, "04_request_piece_have.png"), [
        [(Title("Figure 4. Peer wire: %s, %s PIECE and %s"
                % ("pipelined REQUESTs" if many else "a REQUEST",
                   "a reassembled" if seg_frames else "the",
                   "the HAVE broadcast" if len(haves) > 1 else "the HAVE"),
                source_line("peerwire.pcapng", version, True),
                "Capture on %s, tcp port 6881 · frames %d–%d of %d shown" % (
                    where, list_rows[0]["no"], list_rows[-1]["no"], total)), 1)],
        [(FilterBar("p2pcn.type == 2 || p2pcn.type == 3 || p2pcn.type == 4",
                    "Displayed: %d of %d (rows from frame %d to %d)" % (
                        sum(1 for r in rows if any(t in (2, 3, 4) for t in p2_types(r))), total,
                        list_rows[0]["no"], list_rows[-1]["no"])), 1)],
        [(plist4, 1)],
        [(d_req, 0.38), (d_piece, 0.62)],
        [(Notes(notes4a), 0.5), (Notes(notes4b, title="Callouts (continued)"), 0.5)],
    ])
    sel4 = [req["no"], piece["no"]] + [h["no"] for h in haves]
    ctx.setdefault("readme", []).append({
        "png": "04_request_piece_have.png", "pcap": "peerwire.pcapng",
        "filter": "p2pcn.type == 2 || p2pcn.type == 3 || p2pcn.type == 4",
        "select": ", ".join(str(n) for n in sel4),
        "what": "%d REQUEST%s in frame %d, PIECE idx=%d (%s data bytes%s) in frame %d, HAVE "
                "idx=%d to %d peer%s and the REQUESTs it triggers" % (
                    len(req_idx), "s" if many else "", req["no"], piece_idx, pdata,
                    ", reassembled from %s TCP segments" % seg_count if seg_frames else "",
                    piece["no"], piece_idx, len(haves), "" if len(haves) == 1 else "s")})
    return [out3, out4]


# --------------------------------------------------------------------------- figure 5

TRANSIT_FIELDS = LIST_FIELDS + ["tcp.analysis.retransmission", "tcp.analysis.fast_retransmission",
                                "tcp.analysis.spurious_retransmission", "tcp.analysis.duplicate_ack",
                                "tcp.analysis.lost_segment", "frame.cap_len"]
TRANSIT_DISABLE = ("bittorrent",)


def figure_transit(ts: Tshark, ctx: Dict) -> List[str]:
    pcap = os.path.join(PCAP_DIR, "transit_loss5.pcapng")
    rows = [to_row(r) for r in ts.fields(pcap, TRANSIT_FIELDS, lua=False, disable=TRANSIT_DISABLE)]
    total = len(rows)
    tcp = [r for r in rows if r["stream"] is not None]
    if not tcp:
        raise FigureError("transit_loss5.pcapng: no TCP")

    def flag(r, name):
        return bool(r["raw"].get(name))
    matching = [r for r in tcp if flag(r, "tcp.analysis.retransmission")
                or flag(r, "tcp.analysis.duplicate_ack") or flag(r, "tcp.analysis.lost_segment")]
    retrans = [r for r in tcp if flag(r, "tcp.analysis.retransmission")]
    fast = [r for r in retrans if flag(r, "tcp.analysis.fast_retransmission")]
    spurious = [r for r in tcp if flag(r, "tcp.analysis.spurious_retransmission")]
    dups = [r for r in tcp if flag(r, "tcp.analysis.duplicate_ack")]
    lost = [r for r in tcp if flag(r, "tcp.analysis.lost_segment")]
    if not fast:
        raise FigureError("transit_loss5.pcapng: no fast retransmission")
    fr = fast[0]
    sk = fr["stream"]
    stream_rows = [r for r in tcp if r["stream"] == sk]
    fr_seq = as_int(fr["raw"].get("tcp.seq"), 0)
    gap = next((r for r in stream_rows if r["no"] < fr["no"] and flag(r, "tcp.analysis.lost_segment")
                and r["ip_src"] == fr["ip_src"]), None)
    healed = next((r for r in stream_rows if r["no"] > fr["no"] and r["ip_src"] == fr["ip_dst"]
                   and (as_int(r["raw"].get("tcp.ack"), 0) or 0) > fr_seq), None)
    # The duplicate ACKs of this one loss episode: same stream, acking the
    # retransmitted sequence number, before the ACK that moves past it.
    end = healed["no"] if healed is not None else fr["no"]
    episode = [r for r in stream_rows if (gap["no"] if gap is not None else 0) < r["no"] < end
               and flag(r, "tcp.analysis.duplicate_ack")
               and as_int(r["raw"].get("tcp.ack"), None) == fr_seq]
    dup_before = [r for r in episode if r["no"] < fr["no"]]
    dup_after = [r for r in episode if r["no"] > fr["no"]]
    rto = next((r for r in retrans if not flag(r, "tcp.analysis.fast_retransmission")), None)
    shown = matching[:20]
    version, pk = ts.pdml(pcap, [fr["no"]], lua=False, disable=TRANSIT_DISABLE)
    if fr["no"] not in pk:
        raise FigureError("transit PDML lacks frame %d" % fr["no"])
    p = pk[fr["no"]]

    # statistics per conversation (unordered IP pair)
    conv = OrderedDict()  # type: OrderedDict
    for r in tcp:
        a, b = r["ip_src"], r["ip_dst"]
        key = tuple(sorted((a, b)))
        c = conv.setdefault(key, {"bytes": 0, "rbytes": 0, "pkts": 0, "rpkts": 0})
        c["bytes"] += r["tcp_len"]
        c["pkts"] += 1
        if flag(r, "tcp.analysis.retransmission"):
            c["rbytes"] += r["tcp_len"]
            c["rpkts"] += 1
    tot_bytes = sum(c["bytes"] for c in conv.values())
    tot_rbytes = sum(c["rbytes"] for c in conv.values())
    lan_pairs = {}
    for a, b in conv:
        pair = "".join(sorted((lan_of_ip(a) or "?") + (lan_of_ip(b) or "?")))
        lan_pairs[pair] = lan_pairs.get(pair, 0) + 1
    all_cross = all(("C" in k) and (k != "CC") for k in lan_pairs)
    snap = as_int(fr["raw"].get("frame.cap_len"), 0)

    def badge_for(n):
        if n.name in ("tcp.analysis.fast_retransmission", "tcp.analysis.retransmission") \
                or (n.name == "_ws.expert" and "retransmission" in n.text):
            return 3
        if n.name in ("tcp.seq", "tcp.len"):
            return 3
        if n.name == "frame":
            return 6
        return None
    rules = Rules(expand=names("tcp", "tcp.analysis", "tcp.analysis.flags"),
                  keep=lambda n: not (n.parent is not None and n.parent.name == "tcp")
                  or n.name in ("tcp.srcport", "tcp.dstport", "tcp.stream", "tcp.len", "tcp.seq",
                                "tcp.nxtseq", "tcp.ack", "tcp.flags", "tcp.analysis"),
                  badge=badge_for)
    details = TreePane("Packet details · frame %d (selected)" % fr["no"], tree_lines(p, rules),
                       footer="Pruned: TCP header fields other than ports, sequence numbers, flags "
                              "and analysis hidden")
    badges = {}
    if gap is not None:
        badges[gap["no"]] = 1
    for r in dup_before + dup_after:
        badges[r["no"]] = 2
    badges[fr["no"]] = 3
    if rto is not None:
        badges[rto["no"]] = 4
    plist = PacketList(COLUMNS, shown, selected=[fr["no"]], badges=badges,
                       title="Packet list (first %d of %d matching frames)" % (len(shown), len(matching)))
    pct = 100.0 * tot_rbytes / tot_bytes if tot_bytes else 0.0
    ack_dup = as_int(dup_before[0]["raw"].get("tcp.ack"), None) if dup_before else None
    fr_len = fr["tcp_len"]
    gap_seq = as_int(gap["raw"].get("tcp.seq"), None) if gap is not None else None
    notes = []
    if gap is not None:
        notes.append((1, "Gap · frame %d" % gap["no"],
                      "%s sends Seq=%s while the receiver still expects %s: the bytes in between "
                      "were dropped by netem on the transit, so the capture never saw them "
                      "(\"previous segment not captured\")." % (gap["ip_src"], gap_seq, ack_dup)))
    if dup_before:
        notes.append((2, "Duplicate ACKs · frames %s" % ", ".join(str(r["no"]) for r in dup_before + dup_after),
                      "%s repeats Ack=%s; each carries a SACK block (SLE/SRE in Info) for the data that "
                      "did arrive after the hole." % (fr["ip_dst"], ack_dup)))
    notes.append((3, "Fast retransmission · frame %d" % fr["no"],
                  "Seq=%d Len=%d resent %s ms after the gap was seen, without waiting for the "
                  "retransmission timer.%s%s" % (
                      fr_seq, fr_len,
                      "%.1f" % (1000 * (as_float(fr["raw"]["frame.time_relative"], 0) -
                                        as_float(gap["raw"]["frame.time_relative"], 0)))
                      if gap is not None else "?",
                      " Seq+Len = %d = the gap frame's Seq: exactly the missing bytes." % (fr_seq + fr_len)
                      if gap_seq is not None and fr_seq + fr_len == gap_seq else "",
                      " Frame %d then acknowledges up to %s." % (healed["no"], healed["raw"].get("tcp.ack"))
                      if healed is not None else "")))
    if rto is not None:
        notes.append((4, "Timeout retransmission · frame %d" % rto["no"],
                      "%s → %s, Len=%d: a plain [TCP Retransmission], not a fast one: no "
                      "duplicate ACKs triggered it, so it went out when the sender's "
                      "retransmission timer expired." % (rto["ip_src"], rto["ip_dst"], rto["tcp_len"])))
    notes.append((5, "Whole capture",
                  "%d frames, %d TCP: %d retransmissions (%d fast, %d spurious), %d duplicate ACKs, "
                  "%d gaps. Retransmitted payload %s of %s = %.2f %%." % (
                      total, len(tcp), len(retrans), len(fast), len(spurious), len(dups), len(lost),
                      fmt_bytes(tot_rbytes), fmt_bytes(tot_bytes), pct)))
    notes.append((6, "Headers only",
                  "Frames are cut at %d bytes (tcpdump -s 96): lengths and TCP analysis use the "
                  "IP/TCP headers; payload dissectors are off for this figure." % snap))
    pair_txt = ", ".join("%s↔%s: %d" % (k[0], k[1], v) for k, v in sorted(lan_pairs.items()))
    notes.append((7, "Who crosses %s" % R1_TRANSIT,
                  ("Every one of the %d conversations has one end in LAN C and the other in LAN A or B "
                   "(%s). Traffic inside A and B never reaches the transit." % (len(conv), pair_txt))
                  if all_cross else "Conversations by LAN pair: %s." % pair_txt))

    order = sorted(conv.items(), key=lambda kv: -kv[1]["bytes"])

    def plot(page, x, y, width, h):
        page.text(x + GUTTER, y + 8, "Retransmitted share of TCP payload bytes per conversation "
                  "on %s (from the same tshark pass)" % R1_TRANSIT, 6.8, family=SANS, weight="bold",
                  color=C_MUTED)
        page.badge(x + GUTTER / 2 - 0.5, y + 5.5, 7, r=4.4)
        left, right = 205.0, 175.0
        ax_x, ax_y, ax_w, ax_h = x + left, y + 16, width - left - right, h - 30
        ax = page.fig.add_axes([ax_x / PAGE_W, 1 - (ax_y + ax_h) / page.h, ax_w / PAGE_W, ax_h / page.h])
        labels, vals, texts = [], [], []
        for (a, b), c in order:
            labels.append("%s (%s) ↔ %s (%s)" % (a, lan_label(a).replace("LAN ", ""),
                                                  b, lan_label(b).replace("LAN ", "")))
            vals.append(100.0 * c["rbytes"] / c["bytes"] if c["bytes"] else 0.0)
            texts.append("%.2f %% · %s / %s · %d/%d pkts" % (
                vals[-1], fmt_bytes(c["rbytes"]), fmt_bytes(c["bytes"]), c["rpkts"], c["pkts"]))
        labels.append("all conversations")
        vals.append(pct)
        texts.append("%.2f %% · %s / %s · %d/%d pkts" % (
            pct, fmt_bytes(tot_rbytes), fmt_bytes(tot_bytes), len(retrans), len(tcp)))
        ys = list(range(len(labels)))
        colors = ["#4c78a8"] * (len(labels) - 1) + ["#1f3b5c"]
        ax.barh(ys, vals, height=0.62, color=colors)
        ax.set_yticks(ys)
        ax.set_yticklabels(labels, fontsize=5.8, family=MONO, parse_math=False)
        ax.invert_yaxis()
        vmax = max(vals) if vals else 1.0
        ax.set_xlim(0, vmax * 1.02 if vmax > 0 else 1)
        for yy, v, t in zip(ys, vals, texts):
            ax.text(vmax * 1.04, yy, t, va="center", fontsize=5.6, family=MONO, color=C_INK,
                    clip_on=False, parse_math=False)
        ax.tick_params(axis="x", labelsize=5.8)
        ax.set_xlabel("retransmitted bytes / payload bytes (%)", fontsize=6.2, parse_math=False)
        for side in ("top", "right"):
            ax.spines[side].set_visible(False)
        ax.grid(axis="x", color="#dddddd", linewidth=0.5)
        ax.set_axisbelow(True)
    chart = Chart(36 + 10.5 * (len(order) + 1), plot)
    out = render(os.path.join(OUT_DIR, "05_transit_retransmissions.png"), [
        [(Title("Figure 5. Transit link at 5 % loss: gaps, duplicate ACKs and retransmissions",
                source_line("transit_loss5.pcapng", version, False,
                            " (TCP analysis only: frames cut at 96 bytes, BitTorrent heuristic "
                            "disabled, Lua dissector not loaded)"),
                "Capture on %s (r1, towards r2 and LAN C) · %d frames over %.1f s" % (
                    R1_TRANSIT, total, as_float(rows[-1]["raw"]["frame.time_relative"], 0.0))), 1)],
        [(FilterBar("tcp.analysis.retransmission || tcp.analysis.duplicate_ack || "
                    "tcp.analysis.lost_segment", "Displayed: %d of %d" % (len(matching), total)), 1)],
        [(plist, 1)],
        [(details, 0.56), (Notes(notes), 0.44)],
        [(chart, 1)],
    ])
    ctx.setdefault("readme", []).append({
        "png": "05_transit_retransmissions.png", "pcap": "transit_loss5.pcapng",
        "filter": "tcp.analysis.retransmission || tcp.analysis.duplicate_ack || "
                  "tcp.analysis.lost_segment",
        "select": ", ".join(str(n) for n in ([gap["no"]] if gap is not None else [])
                            + [r["no"] for r in dup_before] + [fr["no"]]),
        "what": "a gap%s, its duplicate ACKs%s, the fast retransmission in frame %d that fills it%s, "
                "and the retransmitted share per conversation (%d retransmissions, %.2f %% of "
                "payload bytes)" % (
                    " (frame %d)" % gap["no"] if gap is not None else "",
                    " (frames %s)" % ", ".join(str(r["no"]) for r in dup_before + dup_after)
                    if dup_before or dup_after else "", fr["no"],
                    ", a timeout retransmission (frame %d)" % rto["no"] if rto is not None else "",
                    len(retrans), pct)})
    return [out]


README_HEAD = """# Packet-capture figures

<!-- Generated by docs/make_capture_figures.py from the pcaps; do not edit by hand.
     Run `make figures` after re-capturing and this file is rewritten. -->

The five PNGs in this folder are the annotated packet-capture evidence for the
three saved traces in `pcaps/`. They are **rendered from tshark output**, not
taken from the Wireshark GUI: `docs/make_capture_figures.py` runs tshark on the
pcaps, parses the packet list (`-T fields`) and the protocol trees (`-T pdml`),
and draws Wireshark-style panes with numbered callouts. Every frame number,
address, port, flag, field value and count in them comes from that output; the
title of each figure names the pcap, the tshark version and whether
`evidence/p2pcn.lua` was loaded. The frames below were picked from the current
pcaps by the script (tshark %s).

| Figure | Capture | Display filter | What is marked |
|---|---|---|---|
"""

README_TAIL = """
The transit capture keeps only the first 96 bytes of each packet, so figure 5
uses TCP analysis only (BitTorrent heuristic disabled, Lua dissector not
loaded). Loaded on that capture, `evidence/p2pcn.lua` marks the cut segments
`[truncated capture: N of M bytes]` (`p2pcn.truncated`) instead of decoding them.

## Regenerate

From the repository root, as a normal user (tshark refuses Lua plugins as root):

```sh
make figures            # or: python3 docs/make_capture_figures.py
```

Needs `tshark` and matplotlib. It takes about ten seconds and rewrites the PNGs
and this README only.

## Real Wireshark screenshots

To take GUI screenshots of the same packets:

1. Load the peer-wire dissector, either for one session

   ```sh
   wireshark -X lua_script:evidence/p2pcn.lua pcaps/peerwire.pcapng
   ```

   or permanently: open **Help > About Wireshark > Folders**, find
   **Personal Lua Plugins** (on Linux usually `~/.local/lib/wireshark/plugins/`),
   copy `evidence/p2pcn.lua` there and restart Wireshark (or
   **Analyze > Reload Lua Plugins**, Ctrl+Shift+L). The protocol shows up as
   `P2PCN` on TCP port 6881.
2. Open the pcap, type the display filter, press Enter, select the frame(s) and
   expand the tree:

| Figure | Open | Display filter | Select frame(s) |
|---|---|---|---|
%s
   Shorter filters work too: `http` for figures 1 and 2,
   `p2pcn.type == 0 || p2pcn.type == 1` for the handshakes, `p2pcn.type == 3`
   for the PIECEs, `tcp.analysis.retransmission` for the retransmissions. For
   figure 5 disable the BitTorrent heuristic first (**Analyze > Enabled
   Protocols**, untick BitTorrent) so the snaplen-96 segments show as TCP.
3. To get the TCP flags as a packet-list column: right-click **Flags** in the
   details pane > **Apply as Column**.
4. Annotate the screenshot (arrows, numbers) in any image editor.
"""


def md_cell(text: str) -> str:
    return clean(text).replace("|", r"\|")


def write_readme(entries: List[Dict], version: str) -> str:
    """docs/screenshots/README.md with the frame table of this run."""
    figs = sorted(entries, key=lambda e: e["png"])
    rows = "".join("| `%s` | `pcaps/%s` | `%s` | %s |\n" % (
        e["png"], e["pcap"], md_cell(e["filter"]), md_cell(e["what"])) for e in figs)
    howto = "".join("| %d | `pcaps/%s` | `%s` | %s |\n" % (
        k + 1, e["pcap"], md_cell(e["filter"]), md_cell(e["select"])) for k, e in enumerate(figs))
    path = os.path.join(OUT_DIR, "README.md")
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(README_HEAD % version + rows + README_TAIL % howto)
    return path


# --------------------------------------------------------------------------- main

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--tshark", default=None, help="tshark binary (default: found on PATH)")
    args = ap.parse_args(argv)
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        print("run as a normal user: tshark refuses Lua plugins as root", file=sys.stderr)
        return 2
    binary = args.tshark or shutil.which("tshark")
    if not binary:
        print("tshark not found (apt install tshark)", file=sys.stderr)
        return 2
    for name in ("announce.pcapng", "peerwire.pcapng", "transit_loss5.pcapng"):
        if not os.path.isfile(os.path.join(PCAP_DIR, name)):
            print("missing pcaps/%s (sudo bash evidence/capture_demo.sh)" % name, file=sys.stderr)
            return 2
    os.makedirs(OUT_DIR, exist_ok=True)
    ts = Tshark(binary)
    ctx = {}  # type: Dict
    try:
        written = figures_announce(ts, ctx) + figures_peerwire(ts, ctx) + figure_transit(ts, ctx)
        written.append(write_readme(ctx["readme"], ctx["version"]))
    except FigureError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1
    for path in written:
        print(os.path.relpath(path, ROOT))
    return 0


if __name__ == "__main__":
    sys.exit(main())
