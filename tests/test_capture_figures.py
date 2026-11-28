"""docs/make_capture_figures.py: parsing and safety invariants (no tshark needed)."""
import importlib.util
import os
import subprocess

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location(
    "make_capture_figures", os.path.join(REPO, "docs", "make_capture_figures.py"))
mcf = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mcf)

PDML = """<?xml version="1.0" encoding="utf-8"?>
<pdml version="0" creator="wireshark/9.9.9" capture_file="x.pcapng">
<packet>
  <proto name="geninfo" pos="0" showname="General information" size="9">
    <field name="num" pos="0" show="7" showname="Number" value="7" size="9"/>
  </proto>
  <proto name="p2pcn" showname="P2PCN Peer Wire Protocol, HAVE idx=69" size="9" pos="0">
    <field name="p2pcn.length" showname="Length: 5" size="4" pos="0" show="5" value="00000005"/>
    <field name="p2pcn.type" showname="Type: HAVE (4)" size="1" pos="4" show="4" value="04"/>
    <field name="p2pcn.index" showname="Piece index: 69" size="4" pos="5" show="69" value="00000045"/>
    <field name="p2pcn.secret" showname="hidden" hide="yes" size="0" pos="0" show=""/>
  </proto>
</packet>
</pdml>
"""


def test_pdml_parse_tree_and_bytes():
    version, packets = mcf.parse_pdml(PDML)
    assert version == "9.9.9"
    protos = packets[7]
    assert mcf.field_show(protos, "p2pcn.index") == "69"
    lines = mcf.tree_lines(protos, mcf.Rules(expand=mcf.names("p2pcn"),
                                             keep=lambda n: n.name != "p2pcn.type"))
    texts = [ln.text for ln in lines]
    assert texts[0].startswith("P2PCN Peer Wire Protocol")
    assert "Type: HAVE (4)" not in texts and "hidden" not in texts
    assert any("1 more field not shown" in t for t in texts)   # pruning is announced
    assert mcf.frame_bytes(protos, 9) == dict(enumerate(bytes.fromhex("000000050400000045")))


def test_frame_bytes_rejects_conflicting_values():
    # Move the type byte onto the last length byte (0x05) with a different value.
    bad = PDML.replace('value="04"', 'value="07"').replace(
        'pos="4" show="4"', 'pos="3" show="4"')
    _v, packets = mcf.parse_pdml(bad)
    with pytest.raises(mcf.FigureError):
        mcf.frame_bytes(packets[7], 9)


def test_fields_column_count_is_checked():
    assert mcf.parse_fields("1\ta\n2\tb\n", ["n", "x"]) == [{"n": "1", "x": "a"}, {"n": "2", "x": "b"}]
    with pytest.raises(mcf.FigureError):
        mcf.parse_fields("1\ta\textra\n", ["n", "x"])


def test_tshark_runs_with_argument_list_and_integer_frame_filter(monkeypatch):
    calls = []

    def fake_run(argv, **kw):
        calls.append((argv, kw))
        return subprocess.CompletedProcess(argv, 0, PDML.encode(), b"")
    monkeypatch.setattr(mcf.subprocess, "run", fake_run)
    ts = mcf.Tshark("/usr/bin/tshark")
    ts.pdml("/tmp/a b; rm x.pcapng", [7, 3, 7], lua=True)
    argv, kw = calls[0]
    assert isinstance(argv, list) and not kw.get("shell")
    assert argv[:4] == ["/usr/bin/tshark", "-n", "-r", "/tmp/a b; rm x.pcapng"]
    assert argv[argv.index("-Y") + 1] == "frame.number == 3 || frame.number == 7"
    with pytest.raises(ValueError):
        ts.pdml("x", ["1 || 1"], lua=False)   # frames must be integers


def test_packet_text_is_not_parsed_as_mathtext(tmp_path):
    # Strings from packets (HTTP headers, JSON) may contain '$' or control
    # characters; matplotlib must draw them literally (parse_math=False).
    assert mcf.clean("a\x00b\x1bc\nd") == "a.b.c d"
    page = mcf.Page(50)
    page.text(5, 20, "$\\frac{unbalanced$ \x07 50$ per $GB", 8)
    page.save(str(tmp_path / "t.png"))
    assert (tmp_path / "t.png").stat().st_size > 0


def test_wrap_and_clip_fit_width():
    assert mcf.clip("abcdef", 4) == "abc…" and mcf.clip("abc", 4) == "abc"
    lines = mcf.wrap("282f4d13a12a1ee5912ad64e8848002a37c91b020af30c3edb6bf3bb75ae7369 x", 60, 7)
    assert len(lines) > 1
    assert all(mcf.sans_width(ln, 7) <= 60 for ln in lines)
