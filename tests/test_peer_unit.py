"""In-process tests of peer.peer: hostile remotes, stalls and tracker-reply bounds.

No tracker runs here; the peer's announces fail (and are logged) while the
tests talk to it directly over 127.0.0.1.
"""
import asyncio
import collections
import http.server
import socket
import struct
import threading

from common import protocol
from common.logutil import read_events
from common.manifest import create_manifest, info_hash_bytes, save_manifest
from peer import peer as peer_mod
from peer.peer import Peer, http_get_json, make_peer_id, parse_args, parse_peer_list

OTHER_ID = b"\x11" * 20


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def setup_manifest(tmp_path, make_file, size=3 * 1024 + 5, piece_size=1024):
    src = make_file(size)
    m = create_manifest(src, piece_size=piece_size)
    mpath = str(tmp_path / "m.json")
    save_manifest(m, mpath)
    return src, m, mpath


def seed_args(tmp_path, src, mpath, port, extra=()):
    return parse_args(["--manifest", mpath, "--tracker", "http://127.0.0.1:%d" % free_port(),
                       "--port", str(port), "--host", "127.0.0.1", "--seed", "--file", src,
                       "--log", str(tmp_path / "seed.jsonl"), "--name", "seed"] + list(extra))


async def wait_listening(port):
    for _ in range(200):
        try:
            _, w = await asyncio.open_connection("127.0.0.1", port)
            w.close()
            return
        except OSError:
            await asyncio.sleep(0.02)
    raise AssertionError("peer never listened")


async def read_until_eof(reader, timeout=5.0):
    """Read and decode frames until EOF; returns the list of messages."""
    msgs = []
    try:
        while True:
            msgs.append(await asyncio.wait_for(protocol.read_message(reader), timeout))
    except asyncio.IncompleteReadError:
        return msgs


async def handshake_with(port, info_hash, bitfield_bytes):
    r, w = await asyncio.open_connection("127.0.0.1", port)
    w.write(protocol.encode_handshake(info_hash, OTHER_ID))
    if bitfield_bytes is not None:
        w.write(struct.pack(">IB", 1 + len(bitfield_bytes), protocol.BITFIELD) + bitfield_bytes)
    await w.drain()
    return r, w


def test_peer_id_is_deterministic_and_distinct():
    assert make_peer_id(1, "p1") == make_peer_id(1, "p1")
    assert make_peer_id(1, "p1") != make_peer_id(1, "p2")
    assert make_peer_id(1, "p1") != make_peer_id(2, "p1")
    assert len(make_peer_id(0, "x")) == 20


def test_seed_survives_hostile_remotes_and_serves_honest_one(tmp_path, make_file):
    src, m, mpath = setup_manifest(tmp_path, make_file)
    port = free_port()
    ih = info_hash_bytes(m)
    zero_bits = protocol.bits_to_bytes([False] * m["num_pieces"])
    with open(src, "rb") as f:
        data = f.read()

    async def scenario():
        peer = Peer(seed_args(tmp_path, src, mpath, port))
        run = asyncio.ensure_future(peer.run())
        await wait_listening(port)

        # 1. Oversized frame length: closed after our handshake + bitfield.
        r, w = await asyncio.open_connection("127.0.0.1", port)
        w.write(struct.pack(">I", protocol.MAX_FRAME_LEN + 1))
        msgs = await read_until_eof(r)
        assert [t for t, _ in msgs] == [protocol.HANDSHAKE, protocol.BITFIELD]
        w.close()

        # 2. Wrong info_hash.
        r, w = await handshake_with(port, b"\x00" * 32, zero_bits)
        await read_until_eof(r)
        w.close()

        # 3. Bitfield of the wrong length.
        r, w = await handshake_with(port, ih, zero_bits + b"\x00")
        await read_until_eof(r)
        w.close()

        # 4. Out-of-range REQUEST and HAVE indices.
        for frame in (protocol.encode_request(m["num_pieces"]), protocol.encode_have(2 ** 32 - 1)):
            r, w = await handshake_with(port, ih, zero_bits)
            w.write(frame)
            await read_until_eof(r)
            w.close()

        # 5. Our own peer_id (connection to self).
        r, w = await asyncio.open_connection("127.0.0.1", port)
        w.write(protocol.encode_handshake(ih, peer.peer_id) + protocol.encode_bitfield(
            [False] * m["num_pieces"]))
        await read_until_eof(r)
        w.close()

        # 6. A PIECE we never requested (connections carry data both ways,
        #    but only requested pieces are accepted).
        r, w = await handshake_with(port, ih, zero_bits)
        w.write(protocol.encode_piece(0, b"x" * 10))
        await read_until_eof(r)
        w.close()

        # 7. An honest downloader still gets correct pieces, including the short last one.
        r, w = await handshake_with(port, ih, zero_bits)
        assert (await protocol.read_message(r))[0] == protocol.HANDSHAKE
        bf = await protocol.read_message(r)
        assert protocol.bytes_to_bits(bf[1], m["num_pieces"]) == [True] * m["num_pieces"]
        w.write(protocol.encode_request(3) + protocol.encode_request(0))
        got = []
        for _ in range(2):
            mtype, payload = await asyncio.wait_for(protocol.read_message(r), 5)
            assert mtype == protocol.PIECE
            got.append(protocol.decode_piece(payload))
        assert got == [(3, data[3072:]), (0, data[:1024])]
        w.close()

        peer.begin_shutdown("test")
        assert await asyncio.wait_for(run, 10) == 0

    asyncio.run(scenario())
    events = read_events(str(tmp_path / "seed.jsonl"))
    reasons = [e["reason"] for e in events if e["event"] == "conn_close"]
    assert any(r.startswith("protocol_error") for r in reasons)
    for expected in ("bad_info_hash", "bad_index", "self", "unsolicited_piece"):
        assert expected in reasons, (expected, reasons)
    sent = [e for e in events if e["event"] == "piece_sent"]
    assert [(e["index"], e["bytes"], e["corrupted"]) for e in sent] == [(3, 5, False), (0, 1024, False)]
    failed = [e for e in events if e["event"] == "announce_recv"]
    assert failed and all(e["error"] and e["status"] is None for e in failed)
    assert events[-1]["event"] == "exit" and events[-1]["uploaded"] == 1029
    start = events[0]
    assert start["event"] == "start" and start["role"] == "seed" and start["ip"] == "127.0.0.1"


def test_max_incoming_accepts_then_closes(tmp_path, make_file):
    src, m, mpath = setup_manifest(tmp_path, make_file)
    port = free_port()

    async def scenario():
        peer = Peer(seed_args(tmp_path, src, mpath, port, ["--max-incoming", "0"]))
        run = asyncio.ensure_future(peer.run())
        await wait_listening(port)
        r, w = await asyncio.open_connection("127.0.0.1", port)
        assert await read_until_eof(r) == []
        w.close()
        peer.begin_shutdown("test")
        await asyncio.wait_for(run, 10)

    asyncio.run(scenario())
    events = read_events(str(tmp_path / "seed.jsonl"))
    assert "max_incoming" in [e["reason"] for e in events if e["event"] == "conn_close"]


def test_leecher_times_out_stalled_uploader_and_requeues(tmp_path, make_file, monkeypatch):
    src, m, mpath = setup_manifest(tmp_path, make_file, size=4096, piece_size=1024)
    ih = info_hash_bytes(m)
    monkeypatch.setattr(peer_mod, "TICK", 0.1)
    requests = []

    async def stalling_uploader(reader, writer):
        writer.write(protocol.encode_handshake(ih, OTHER_ID)
                     + protocol.encode_bitfield([True] * m["num_pieces"]))
        try:
            while True:
                msg = await protocol.read_message(reader)
                if msg and msg[0] == protocol.REQUEST:
                    requests.append(protocol.decode_index(msg[1]))
        except (asyncio.IncompleteReadError, ConnectionError):
            writer.close()

    async def scenario():
        server = await asyncio.start_server(stalling_uploader, "127.0.0.1", 0)
        up_port = server.sockets[0].getsockname()[1]
        args = parse_args(["--manifest", mpath, "--tracker", "http://127.0.0.1:%d" % free_port(),
                           "--port", str(free_port()), "--host", "127.0.0.1",
                           "--data-dir", str(tmp_path / "dl"), "--log", str(tmp_path / "l.jsonl"),
                           "--name", "l1", "--request-timeout", "0.5", "--pipeline", "3"])
        peer = Peer(args)
        run = asyncio.ensure_future(peer.run())
        await asyncio.sleep(0.2)
        peer.tracker_peers = [(OTHER_ID.hex(), "127.0.0.1", up_port)]
        peer._maybe_connect()
        for _ in range(100):
            await asyncio.sleep(0.05)
            closes = [e for e in read_events(str(tmp_path / "l.jsonl")) if e["event"] == "conn_close"]
            if closes:
                break
        # Adaptive depth: a source that has delivered nothing yet holds one request.
        assert len(requests) == 1
        assert not peer.picker.in_flight  # requests returned to the pool
        assert not peer.out_by_addr
        peer.begin_shutdown("test")
        await asyncio.wait_for(run, 10)
        server.close()
        return closes

    closes = asyncio.run(scenario())
    assert closes[0]["reason"] == "request_timeout" and closes[0]["direction"] == "out"


def test_parse_peer_list_bounds_and_validation():
    good = {"peer_id": "ab" * 20, "ip": "10.0.1.5", "port": 6881}
    entries = [good] * 500
    assert len(parse_peer_list(entries)) == peer_mod.MAX_TRACKER_PEERS
    bad = [
        "not a dict",
        {"peer_id": "zz" * 20, "ip": "10.0.0.1", "port": 1},
        {"peer_id": "ab" * 19, "ip": "10.0.0.1", "port": 1},
        {"peer_id": "ab" * 20, "ip": "10.0.0.1; rm -rf /", "port": 1},
        {"peer_id": "ab" * 20, "ip": None, "port": 1},
        {"peer_id": "ab" * 20, "ip": "10.0.0.1", "port": 0},
        {"peer_id": "ab" * 20, "ip": "10.0.0.1", "port": 70000},
        {"peer_id": "ab" * 20, "ip": "10.0.0.1", "port": True},
        {"peer_id": "ab" * 20, "ip": "10.0.0.1", "port": "6881"},
    ]
    assert parse_peer_list(bad + [{"peer_id": "AB" * 20, "ip": "::1", "port": 2}]) == [
        ("ab" * 20, "::1", 2)]
    for not_list in (None, {}, "peers"):
        try:
            parse_peer_list(not_list)
        except ValueError:
            continue
        raise AssertionError("accepted %r" % (not_list,))


def test_http_get_json_caps_body_and_reports_errors():
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/big":
                body = b"[" + b"0," * (peer_mod.MAX_TRACKER_BODY // 2) + b"0]"
                code = 200
            elif self.path == "/bad":
                body, code = b'{"error": "nope"}', 400
            elif self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:1/elsewhere")
                self.end_headers()
                return
            else:
                body, code = b"not json", 200
            self.send_response(code)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = "http://127.0.0.1:%d" % server.server_address[1]
    try:
        status, body, error, latency = http_get_json(base + "/big", 5)
        assert status == 200 and body is None and "larger" in error and latency >= 0
        assert http_get_json(base + "/bad", 5)[:3] == (400, {"error": "nope"}, None)
        assert http_get_json(base + "/text", 5)[2] == "response is not JSON"
        status, _, error, _ = http_get_json(base + "/redirect", 5)
        assert status == 302  # redirects are not followed
        status, body, error, _ = http_get_json("http://127.0.0.1:%d/x" % free_port(), 2)
        assert status is None and body is None and error
    finally:
        server.shutdown()
        server.server_close()


def test_seed_leaves_only_once_peers_confirm_every_piece(tmp_path, make_file):
    """--leave-after-upload-bytes: bytes uploaded are not enough; the seed waits
    until remotes have advertised (verified) every piece, then leaves on the HAVE."""
    src, m, mpath = setup_manifest(tmp_path, make_file, size=4096, piece_size=1024)
    ih = info_hash_bytes(m)
    port = free_port()

    async def scenario():
        peer = Peer(seed_args(tmp_path, src, mpath, port, ["--leave-after-upload-bytes", "1"]))
        run = asyncio.ensure_future(peer.run())
        await wait_listening(port)
        r, w = await handshake_with(port, ih, protocol.bits_to_bytes([False] * 4))
        await protocol.read_message(r)
        await protocol.read_message(r)
        w.write(protocol.encode_request(0) + protocol.encode_request(1))
        for _ in range(2):
            assert (await asyncio.wait_for(protocol.read_message(r), 5))[0] == protocol.PIECE
        w.write(protocol.encode_have(0) + protocol.encode_have(1) + protocol.encode_have(2))
        await asyncio.sleep(0.3)
        assert not run.done() and peer.uploaded == 2048  # limit met, piece 3 unconfirmed
        w.write(protocol.encode_have(3))
        # Leaves without uploading more: a graceful FIN (no reset), after
        # which the seed waits for us to close, as a real leecher does on EOF.
        assert await read_until_eof(r) == []
        w.close()
        assert await asyncio.wait_for(run, 10) == 0

    asyncio.run(scenario())
    last = read_events(str(tmp_path / "seed.jsonl"))[-1]
    assert last["event"] == "exit" and last["reason"] == "upload_limit"
    assert last["uploaded"] == 2048 and last["pieces_confirmed"] == 4



def leecher_args(tmp_path, mpath, name, extra=()):
    return parse_args(["--manifest", mpath, "--tracker", "http://127.0.0.1:%d" % free_port(),
                       "--port", str(free_port()), "--host", "127.0.0.1",
                       "--data-dir", str(tmp_path / name), "--log", str(tmp_path / (name + ".jsonl")),
                       "--name", name] + list(extra))


async def wait_until(cond, timeout=10.0):
    for _ in range(int(timeout / 0.02)):
        if cond():
            return
        await asyncio.sleep(0.02)
    raise AssertionError("condition not reached")


def test_leecher_downloads_over_a_connection_the_remote_dialled(tmp_path, make_file):
    """No tracker and no outgoing connections: an uploader that dials us is a source."""
    src, m, mpath = setup_manifest(tmp_path, make_file, size=10 * 1024 + 3, piece_size=1024)
    with open(src, "rb") as f:
        data = f.read()

    async def scenario():
        peer = Peer(leecher_args(tmp_path, mpath, "l1"))
        run = asyncio.ensure_future(peer.run())
        await wait_listening(peer.port)
        r, w = await asyncio.open_connection("127.0.0.1", peer.port)
        w.write(protocol.encode_handshake(info_hash_bytes(m), OTHER_ID)
                + protocol.encode_bitfield([True] * m["num_pieces"]))
        assert (await protocol.read_message(r))[0] == protocol.HANDSHAKE
        assert (await protocol.read_message(r))[0] == protocol.BITFIELD
        while not peer.complete:  # play uploader for whatever the leecher asks
            mtype, payload = await asyncio.wait_for(protocol.read_message(r), 5)
            if mtype == protocol.REQUEST:
                i = protocol.decode_index(payload)
                w.write(protocol.encode_piece(i, data[i * 1024:(i + 1) * 1024]))
        await wait_until(lambda: any(e["event"] == "complete"
                                     for e in read_events(str(tmp_path / "l1.jsonl"))))
        peer.begin_shutdown("test")
        w.close()
        await asyncio.wait_for(run, 15)

    asyncio.run(scenario())
    events = read_events(str(tmp_path / "l1.jsonl"))
    assert [e["ok"] for e in events if e["event"] == "complete"] == [True]
    assert all(e["event"] != "conn_open" or e["direction"] == "in" for e in events)


def test_leecher_serves_requests_on_a_connection_it_dialled(tmp_path, make_file):
    """A peer nobody dials still uploads: requests arrive on its own outgoing connection."""
    src, m, mpath = setup_manifest(tmp_path, make_file, size=8 * 1024, piece_size=1024)
    with open(src, "rb") as f:
        data = f.read()
    ih = info_hash_bytes(m)
    got = {}

    async def uploader(reader, writer):  # full source, answers every request
        writer.write(protocol.encode_handshake(ih, b"\x21" * 20) + protocol.encode_bitfield([True] * 8))
        try:
            while True:
                msg = await protocol.read_message(reader)
                if msg and msg[0] == protocol.REQUEST:
                    i = protocol.decode_index(msg[1])
                    writer.write(protocol.encode_piece(i, data[i * 1024:(i + 1) * 1024]))
        except (asyncio.IncompleteReadError, ConnectionError):
            writer.close()

    async def downloader(reader, writer):  # empty peer, requests each piece it hears of
        writer.write(protocol.encode_handshake(ih, b"\x22" * 20) + protocol.encode_bitfield([False] * 8))
        try:
            while True:
                msg = await protocol.read_message(reader)
                if msg is None:
                    continue
                if msg[0] == protocol.HAVE:
                    writer.write(protocol.encode_request(protocol.decode_index(msg[1])))
                elif msg[0] == protocol.PIECE:
                    i, piece = protocol.decode_piece(msg[1])
                    got[i] = piece
        except (asyncio.IncompleteReadError, ConnectionError):
            writer.close()

    async def scenario():
        up = await asyncio.start_server(uploader, "127.0.0.1", 0)
        down = await asyncio.start_server(downloader, "127.0.0.1", 0)
        peer = Peer(leecher_args(tmp_path, mpath, "l1", ["--max-incoming", "0"]))
        run = asyncio.ensure_future(peer.run())
        await wait_listening(peer.port)
        peer.tracker_peers = [((b"\x21" * 20).hex(), "127.0.0.1", up.sockets[0].getsockname()[1]),
                              ((b"\x22" * 20).hex(), "127.0.0.1", down.sockets[0].getsockname()[1])]
        peer._maybe_connect()
        await wait_until(lambda: len(got) == 8)
        peer.begin_shutdown("test")
        await asyncio.wait_for(run, 15)
        up.close()
        down.close()

    asyncio.run(scenario())
    assert got == {i: data[i * 1024:(i + 1) * 1024] for i in range(8)}
    events = read_events(str(tmp_path / "l1.jsonl"))
    sent = [e for e in events if e["event"] == "piece_sent"]
    assert len(sent) == 8 and {e["to_peer"] for e in sent} == {(b"\x22" * 20).hex()}
    # The only connections were ones it dialled (it accepts no incoming).
    assert {e["direction"] for e in events if e["event"] == "handshake_ok"} == {"out"}


def test_peers_dialling_each_other_keep_one_agreed_connection(tmp_path, make_file):
    src, m, mpath = setup_manifest(tmp_path, make_file, size=4096, piece_size=1024)

    async def scenario():
        a = Peer(leecher_args(tmp_path, mpath, "a"))
        b = Peer(leecher_args(tmp_path, mpath, "b"))
        runs = [asyncio.ensure_future(a.run()), asyncio.ensure_future(b.run())]
        await wait_listening(a.port)
        await wait_listening(b.port)
        a.tracker_peers = [(b.peer_hex, "127.0.0.1", b.port)]
        b.tracker_peers = [(a.peer_hex, "127.0.0.1", a.port)]
        a._maybe_connect()
        b._maybe_connect()  # both dial at once
        await asyncio.sleep(1.0)
        conns = [(len(p.out_by_pid), len(p.in_by_pid)) for p in (a, b)]
        lower = a if a.peer_hex < b.peer_hex else b
        higher = b if lower is a else a
        state = (conns, list(lower.out_by_pid), list(higher.in_by_pid))
        for p in (a, b):
            p.begin_shutdown("test")
        await asyncio.wait_for(asyncio.gather(*runs), 15)
        return state, lower, higher

    (conns, lower_out, higher_in), lower, higher = asyncio.run(scenario())
    assert sorted(conns) == [(0, 1), (1, 0)]  # exactly one connection each side
    assert lower_out == [higher.peer_hex] and higher_in == [lower.peer_hex]  # dialled by lower id


def test_request_flood_closes_the_connection(tmp_path, make_file):
    src, m, mpath = setup_manifest(tmp_path, make_file)
    port = free_port()

    async def scenario():
        peer = Peer(seed_args(tmp_path, src, mpath, port))
        run = asyncio.ensure_future(peer.run())
        await wait_listening(port)
        r, w = await handshake_with(port, info_hash_bytes(m), protocol.bits_to_bytes([False] * 4))
        w.write(protocol.encode_request(0) * (peer_mod.MAX_QUEUED_REQUESTS + 1))
        await read_until_eof(r)
        w.close()
        peer.begin_shutdown("test")
        await asyncio.wait_for(run, 10)

    asyncio.run(scenario())
    reasons = [e["reason"] for e in read_events(str(tmp_path / "seed.jsonl")) if e["event"] == "conn_close"]
    assert "too_many_requests" in reasons


def test_request_depth_tracks_delivery_rate():
    from peer.peer import request_depth
    piece = 262144
    assert request_depth(0.0, piece, 5) == 1  # unknown rate: one request
    assert request_depth(0.6e6 / 8, piece, 5) == 1  # a source shared by many: ~3 s of it
    assert request_depth(2e6 / 8, piece, 5) == 3
    assert request_depth(5e6 / 8, piece, 5) == 5  # a lone 5 Mbit/s source: full pipeline
    assert request_depth(100e6 / 8, piece, 5) == 5  # never above --pipeline
    assert request_depth(1e9, piece, 2) == 2


def test_fast_source_gets_a_deep_queue_and_slow_one_a_shallow_one(tmp_path, make_file, monkeypatch):
    """With two sources, the one that delivers quickly is asked for more at once.

    Depth is about 3 s of a connection's rate in pieces: 20 pieces/s earns the
    full pipeline, 0.5 pieces/s earns at most 2."""
    src, m, mpath = setup_manifest(tmp_path, make_file, size=100 * 16384, piece_size=16384)
    with open(src, "rb") as f:
        data = f.read()
    ih = info_hash_bytes(m)
    peak = {}

    def source(name, delay):
        async def handle(reader, writer):
            writer.write(protocol.encode_handshake(ih, name * 20)
                         + protocol.encode_bitfield([True] * m["num_pieces"]))
            pending = collections.deque()
            wake = asyncio.Event()

            async def serve():
                while True:
                    while not pending:
                        wake.clear()
                        await wake.wait()
                    await asyncio.sleep(delay)
                    i = pending.popleft()
                    writer.write(protocol.encode_piece(i, data[i * 16384:(i + 1) * 16384]))

            task = asyncio.ensure_future(serve())
            try:
                while True:
                    msg = await protocol.read_message(reader)
                    if msg and msg[0] == protocol.REQUEST:
                        pending.append(protocol.decode_index(msg[1]))
                        peak[name] = max(peak.get(name, 0), len(pending))
                        wake.set()
            except (asyncio.IncompleteReadError, ConnectionError):
                pass
            finally:
                task.cancel()
                writer.close()
        return handle

    async def scenario():
        fast = await asyncio.start_server(source(b"1", 0.05), "127.0.0.1", 0)
        slow = await asyncio.start_server(source(b"2", 2.0), "127.0.0.1", 0)
        peer = Peer(leecher_args(tmp_path, mpath, "l1"))
        run = asyncio.ensure_future(peer.run())
        await wait_listening(peer.port)
        peer.tracker_peers = [((b"1" * 20).hex(), "127.0.0.1", fast.sockets[0].getsockname()[1]),
                              ((b"2" * 20).hex(), "127.0.0.1", slow.sockets[0].getsockname()[1])]
        peer._maybe_connect()
        await wait_until(lambda: peer.complete, timeout=30)
        peer.begin_shutdown("test")
        await asyncio.wait_for(run, 15)
        fast.close()
        slow.close()

    asyncio.run(scenario())
    assert peak[b"1"] == 5  # grew to the full --pipeline
    assert peak[b"2"] <= 2  # a slow source never got more than a little


def test_spoofed_peer_id_from_another_ip_cannot_displace_a_connection(tmp_path, make_file):
    """A newcomer claiming a connected peer's id is refused unless it comes from
    that peer's IP, even when the lower-id rule would otherwise favour it."""
    src, m, mpath = setup_manifest(tmp_path, make_file, size=4096, piece_size=1024)
    ih = info_hash_bytes(m)

    async def scenario():
        peer = Peer(leecher_args(tmp_path, mpath, "l1"))
        run = asyncio.ensure_future(peer.run())
        await wait_listening(peer.port)
        victim_id = bytes(20)  # lower than any real id: its dial would win the tie-break
        ups = []

        async def victim(reader, writer):
            ups.append(writer)
            writer.write(protocol.encode_handshake(ih, victim_id) + protocol.encode_bitfield([True] * 4))
            try:
                while True:
                    await protocol.read_message(reader)
            except (asyncio.IncompleteReadError, ConnectionError):
                pass

        server = await asyncio.start_server(victim, "127.0.0.1", 0)
        peer.tracker_peers = [(victim_id.hex(), "127.0.0.1", server.sockets[0].getsockname()[1])]
        peer._maybe_connect()
        await wait_until(lambda: victim_id.hex() in peer.out_by_pid)
        real = peer.out_by_pid[victim_id.hex()]
        # The spoofer dials from 127.0.0.2 claiming the victim's id.
        r, w = await asyncio.open_connection("127.0.0.1", peer.port, local_addr=("127.0.0.2", 0))
        w.write(protocol.encode_handshake(ih, victim_id) + protocol.encode_bitfield([True] * 4))
        await read_until_eof(r)
        w.close()
        still = peer.out_by_pid.get(victim_id.hex()) is real and not real.closed
        peer.begin_shutdown("test")
        await asyncio.wait_for(run, 15)
        server.close()
        return still

    assert asyncio.run(scenario())
    closes = [e for e in read_events(str(tmp_path / "l1.jsonl")) if e["event"] == "conn_close"]
    assert [e["ip"] for e in closes if e["reason"] == "duplicate"] == ["127.0.0.2"]
