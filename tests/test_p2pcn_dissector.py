"""evidence/p2pcn.lua under tshark: Info-column separators and snaplen-cut captures.

Builds small pcaps here (no Mininet, no capture privileges); skipped when tshark
is not installed or when running as root (tshark refuses Lua plugins as root).
"""
import os
import shutil
import socket
import struct
import subprocess

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LUA = os.path.join(REPO, "evidence", "p2pcn.lua")
TSHARK = shutil.which("tshark")

pytestmark = pytest.mark.skipif(
    TSHARK is None or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="needs tshark, run as a normal user")

CLIENT, SERVER = ("10.0.0.1", 40000), ("10.0.0.2", 6881)
SYN, SYNACK, ACK, PSHACK = 0x02, 0x12, 0x10, 0x18


def frame(src, dst, seq, ack, flags, payload, ident):
    tcp = struct.pack("!HHIIBBHHH", src[1], dst[1], seq, ack, 5 << 4, flags, 65535, 0, 0)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40 + len(payload), ident, 0, 64, 6, 0,
                     socket.inet_aton(src[0]), socket.inet_aton(dst[0]))
    return b"\x02" * 6 + b"\x04" * 6 + b"\x08\x00" + ip + tcp + payload


def write_pcap(path, frames, snaplen=None):
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, snaplen or 65535, 1))
        for i, data in enumerate(frames):
            cap = data[:snaplen] if snaplen else data
            fh.write(struct.pack("<IIII", 1, 1000 * i, len(cap), len(data)) + cap)


def stream(server_segments):
    """3-way handshake, then the given server -> client payloads in order."""
    c_isn, s_isn = 1000, 5000
    out = [frame(CLIENT, SERVER, c_isn, 0, SYN, b"", 1),
           frame(SERVER, CLIENT, s_isn, c_isn + 1, SYNACK, b"", 2),
           frame(CLIENT, SERVER, c_isn + 1, s_isn + 1, ACK, b"", 3)]
    seq = s_isn + 1
    for k, payload in enumerate(server_segments):
        out.append(frame(SERVER, CLIENT, seq, c_isn + 1, PSHACK, payload, 10 + k))
        seq += len(payload)
    return out


def piece(index, size):
    return struct.pack(">IBI", 5 + size, 3, index) + bytes(size)


def have(index):
    return struct.pack(">IBI", 5, 4, index)


def tshark(pcap, *args):
    proc = subprocess.run([TSHARK, "-n", "-X", "lua_script:" + LUA, "-r", pcap] + list(args),
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
    assert proc.returncode == 0, proc.stderr
    return proc.stdout


def info_by_frame(pcap):
    out = tshark(pcap, "-T", "fields", "-e", "frame.number", "-e", "_ws.col.Info")
    return dict(line.split("\t", 1) for line in out.splitlines() if "\t" in line)


def p2pcn_errors(pcap):
    return tshark(pcap, "-Y", "p2pcn.malformed || p2pcn.too_long || p2pcn.unknown_type").strip()


def test_reassembled_piece_and_following_have_are_separated(tmp_path):
    data = piece(7, 200) + have(7)
    pcap = str(tmp_path / "fence.pcap")
    write_pcap(pcap, stream([data[:100], data[100:]]))
    info = info_by_frame(pcap)
    # TCP fences the column between the reassembled PIECE and the HAVE that
    # follows it in the same segment; the two must still read as two messages.
    assert info["5"] == "PIECE idx=7 len=200, HAVE idx=7"
    assert p2pcn_errors(pcap) == ""


def test_snaplen_cut_segments_are_reported_not_decoded(tmp_path):
    data = piece(7, 200)
    segments = [data[:100], data[100:], have(8), b"\xff" * 12]
    pcap = str(tmp_path / "cut.pcap")
    write_pcap(pcap, stream(segments), snaplen=54 + 30)
    out = tshark(pcap, "-T", "fields", "-e", "frame.number", "-e", "p2pcn.truncated",
                 "-e", "p2pcn.type", "-e", "p2pcn.index")
    rows = {line.split("\t")[0]: line.split("\t")[1:] for line in out.splitlines()}
    # Frames 4 and 5 are cut by the snaplen; frame 6 (a whole HAVE, fully
    # captured) is a well-formed message and is decoded; frame 7 is 12 bytes
    # that do not form messages and is shown as continuation data.
    assert rows["4"][0] and rows["5"][0]
    assert rows["6"] == ["", "4", "8"]
    assert rows["7"][0] and rows["7"][1] == ""
    assert p2pcn_errors(pcap) == ""
    verbose = tshark(pcap, "-O", "p2pcn")
    assert "[truncated capture: 30 of 100 bytes]" in verbose
    assert "message boundaries unknown after truncated frame 4" in verbose
