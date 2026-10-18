"""Asyncio BitTorrent-style peer: CLI entry point (spec Section 8).

    python3 -m peer.peer --manifest M --tracker http://10.0.1.10:8000 --port 6881 \\
        --data-dir /tmp/p2p/p1 --log results/.../p1.jsonl [--seed --file F] ...

Every TCP connection carries data both ways, as in BitTorrent: on any
connection we request pieces the remote has and we lack, and serve the
remote's requests for pieces we hold. "Outgoing" only says who dialled (we
open at most --max-conns, accept at most --max-incoming). This matters for
throughput: if downloads ran only on connections we opened, a peer that few
others happened to pick (e.g. one that announced last and so was missing from
everyone's first tracker list) would never upload; now every peer is at least
a source for the peers it connected to itself.

Complete peers (seeds and finished leechers) dial out too, to peers not
known to be complete, so their upload capacity keeps finding the peers still
downloading instead of idling once their original downloaders have finished.

Each connection has a reader task (which never blocks on uploading) and an
upload task serving queued REQUESTs in order. The tracker is announced over
HTTP with urllib in a worker thread so the event loop never blocks on it.

Nothing received from the network is trusted: frame sizes are capped by the
codec, every piece index is range checked, bitfields are length/spare-bit
checked, every PIECE is SHA-256 verified, and tracker replies are size capped
and validated entry by entry. A misbehaving remote only ever closes its own
connection.
"""
import argparse
import asyncio
import collections
import hashlib
import ipaddress
import json
import random
import signal
import sys
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
from typing import Dict, List, Optional, Set, Tuple

from common import protocol
from common.logutil import EventLogger
from common.manifest import info_hash_bytes, load_manifest
from common.protocol import BITFIELD, HANDSHAKE, HAVE, PIECE, REQUEST, ProtocolError
from peer.picker import PiecePicker
from peer.storage import Storage

CONNECT_TIMEOUT = 10.0
HANDSHAKE_TIMEOUT = 10.0
KEEPALIVE_AFTER = 30.0       # send KEEPALIVE after this long with nothing sent
IDLE_DROP_AFTER = 120.0      # drop a connection after this long with nothing received
UNINTERESTING_AFTER = 5.0    # replace an outgoing connection useless for this long
REPICK_BACKOFF = 10.0        # do not reconnect to an address for this long after a close/failure
TICK = 1.0                   # housekeeping period (timeouts, keepalives, refill)
ANNOUNCE_TIMEOUT = 5.0
STOP_ANNOUNCE_TIMEOUT = 2.0
CLOSE_GRACE = 10.0           # time allowed for buffered data to flush at exit
DEFAULT_INTERVAL = 10
MIN_INTERVAL, MAX_INTERVAL = 1, 3600
MAX_TRACKER_BODY = 1 << 20
MAX_TRACKER_PEERS = 200
MAX_STRIKES = 3
# Request depth per connection: keep about QUEUE_TIME seconds of that
# connection's measured delivery rate outstanding, between 1 and --pipeline.
# A source shared by many downloaders delivers slowly and so holds few of our
# requests; pieces are not parked for tens of seconds in its queue while
# another holder of them sits idle. RATE_ALPHA smooths the per-tick rate.
QUEUE_TIME = 3.0
RATE_ALPHA = 0.3
MAX_QUEUED_REQUESTS = 64     # a remote with more unanswered REQUESTs is misbehaving
# Transport buffer above which an upload waits before writing the next PIECE.
# Kept small so our own REQUESTs on the same connection do not queue behind
# much upload data (head-of-line delay); the kernel socket buffer keeps the
# link busy.
UPLOAD_HIGH_WATER = 32768

Addr = Tuple[str, int]
Candidate = Tuple[str, str, int]  # (peer_id hex, ip, port)


def request_depth(rate: float, piece_len: int, pipeline: int,
                  queue_time: float = QUEUE_TIME) -> int:
    """Outstanding requests to keep on a connection delivering rate bytes/s."""
    want = int(-(-rate * queue_time // piece_len))  # ceil
    return max(1, min(pipeline, want))


def make_peer_id(rng_seed: int, name: str) -> bytes:
    """Deterministic 20-byte peer_id from the run seed and the node name."""
    return hashlib.sha256(("%s:%s" % (rng_seed, name)).encode("utf-8")).digest()[:20]


class _Close(Exception):
    """Close this connection with the given reason (not an error of ours)."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """The tracker is a fixed URL; never follow it somewhere else."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


# No proxies (an http_proxy variable must not reroute announces) and no redirects.
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)


def http_get_json(url: str, timeout: float):
    """Blocking GET of a JSON document; never raises.

    Returns (status or None, parsed JSON or None, error string or None,
    latency_ms measured around the HTTP exchange). The body is capped at
    MAX_TRACKER_BODY bytes.
    """
    t0 = time.perf_counter()
    status = None
    try:
        try:
            with _OPENER.open(url, timeout=timeout) as resp:
                status = resp.status
                body = resp.read(MAX_TRACKER_BODY + 1)
        except urllib.error.HTTPError as exc:
            status = exc.code
            body = exc.read(MAX_TRACKER_BODY + 1)
            exc.close()
        latency = (time.perf_counter() - t0) * 1000.0
        if len(body) > MAX_TRACKER_BODY:
            return status, None, "response larger than %d bytes" % MAX_TRACKER_BODY, latency
        try:
            return status, json.loads(body.decode("utf-8")), None, latency
        except ValueError:
            return status, None, "response is not JSON", latency
    except Exception as exc:  # URLError, timeouts, http.client errors, resets
        return status, None, "%s: %s" % (exc.__class__.__name__, exc), (time.perf_counter() - t0) * 1000.0


def parse_peer_list(peers) -> List[Candidate]:
    """Validate a tracker peer list; malformed entries are skipped.

    Accepts at most MAX_TRACKER_PEERS entries. Each must be an object with a
    40-hex-digit peer_id, a parseable IP address and a port in 1..65535.
    """
    if not isinstance(peers, list):
        raise ValueError("peers is not a list")
    out = []  # type: List[Candidate]
    for entry in peers[:MAX_TRACKER_PEERS]:
        if not isinstance(entry, dict):
            continue
        pid, ip, port = entry.get("peer_id"), entry.get("ip"), entry.get("port")
        if not isinstance(pid, str) or len(pid) != 40:
            continue
        try:
            bytes.fromhex(pid)
            ip = str(ipaddress.ip_address(ip))
        except (TypeError, ValueError):
            continue
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            continue
        out.append((pid.lower(), ip, port))
    return out


class Connection:
    """State of one TCP connection to a remote peer."""

    def __init__(self, cid: int, reader, writer, direction: str, ip: str, port: int):
        self.cid = cid
        self.reader = reader
        self.writer = writer
        self.direction = direction  # "out" = we dialled, "in" = the remote dialled
        self.ip = ip
        self.port = port            # remote listen port for "out", source port for "in"
        self.peer_hex = None        # type: Optional[str]
        self.remote_bits = None     # type: Optional[List[bool]]
        self.remote_count = 0       # pieces set in remote_bits
        # Download role: piece -> [sent_monotonic, cancelled], in request order.
        # A cancelled entry is an endgame duplicate whose other copy already
        # won; it stays here (it will still arrive, FIFO) but frees its slot.
        self.outstanding = collections.OrderedDict()  # type: collections.OrderedDict
        self.active = 0             # outstanding entries not cancelled
        self.last_piece = 0.0
        self.useless_since = None   # type: Optional[float]
        self.rate = 0.0             # smoothed useful download rate, bytes/s
        self.tick_bytes = 0         # useful bytes since the last housekeeping tick
        now = time.monotonic()
        self.last_recv = now
        self.last_send = now
        self.closed = False
        self.task = None            # type: Optional[asyncio.Task]
        # Upload role: REQUESTs received and not yet served, oldest first.
        self.upload_queue = collections.deque()  # type: collections.deque
        self.upload_wake = asyncio.Event()
        self.upload_task = None     # type: Optional[asyncio.Task]

    def write(self, data: bytes) -> None:
        """Queue one or more whole frames (no await, so frames never interleave).

        Dropped if the transport is already closing; the read side will see
        the close and tear the connection down.
        """
        if self.writer.is_closing():
            return
        self.writer.write(data)
        self.last_send = time.monotonic()

    def half_close(self) -> None:
        """Send FIN once queued data is flushed, but keep reading.

        Closing a socket that still has unread input (e.g. pipelined
        REQUESTs) makes the kernel send RST and discard unsent output, which
        would lose the last PIECE we wrote. After a half-close the remote
        reads everything, sees EOF and closes, and our read side ends cleanly.
        """
        try:
            if self.writer.can_write_eof() and not self.writer.is_closing():
                self.writer.write_eof()
        except OSError:
            pass


class Peer:
    """One swarm member: seed or leecher."""

    def __init__(self, args):
        self.start_ts = time.time()
        self.args = args
        self.name = args.name or "peer%d" % args.port
        self.log = EventLogger(args.log, self.name)
        self.manifest = load_manifest(args.manifest)
        self.num_pieces = self.manifest["num_pieces"]
        self.info_hash = info_hash_bytes(self.manifest)
        self.peer_id = make_peer_id(args.rng_seed, self.name)
        self.peer_hex = self.peer_id.hex()
        self.is_seed = bool(args.seed)
        self.tracker = args.tracker.rstrip("/")
        self.port = args.port
        self.pipeline = args.pipeline
        self.picker = PiecePicker(self.num_pieces,
                                  random.Random("%s:%s:picker" % (args.rng_seed, self.name)))
        self.rng = random.Random("%s:%s:peer" % (args.rng_seed, self.name))
        try:
            if self.is_seed:
                self.storage = Storage.open_seed(self.manifest, args.file)
            else:
                self.storage = Storage.create(self.manifest, args.data_dir)
        except (OSError, ValueError) as exc:
            self.log.log("exit", reason="storage_error: %s" % exc, uploaded=0, downloaded=0)
            self.log.close()
            raise
        if self.is_seed:
            for i in range(self.num_pieces):
                self.picker.mark_held(i)
            self.bytes_left = 0
        else:
            self.bytes_left = self.manifest["size"]
        self.complete = self.is_seed
        self.stopping = False
        self.uploaded = 0
        self.downloaded = 0
        self.bytes_by_ip = collections.Counter()    # type: collections.Counter
        self.bytes_by_peer = collections.Counter()  # type: collections.Counter
        # Pieces some remote has advertised (BITFIELD/HAVE, sent only after it
        # verified them). Never shrinks: a peer that finished and left still
        # passed its copy on. Drives --leave-after-upload-bytes for a seed.
        self.confirmed = [False] * self.num_pieces
        self.num_confirmed = 0

        self._next_cid = 0
        self.conns = {}         # type: Dict[int, Connection]
        self.out_by_addr = {}   # type: Dict[Addr, Connection]
        self.out_by_pid = {}    # type: Dict[str, Connection]
        self.in_by_pid = {}     # type: Dict[str, Connection]
        self.incoming = set()   # type: Set[Connection]
        self.connecting = set()  # type: Set[Addr]
        # The one connection per remote peer whose bitfield is counted in
        # availability, so a peer reached both ways is not counted twice.
        self.avail_src = {}     # type: Dict[str, Connection]
        self.tracker_peers = []  # type: List[Candidate]
        self.interval = DEFAULT_INTERVAL
        self.self_addrs = set()  # type: Set[Addr]
        if args.host not in ("0.0.0.0", "::", ""):
            self.self_addrs.add((args.host, self.port))
        self.backoff = {}        # type: Dict[Addr, float]
        self.strikes = collections.Counter()  # type: collections.Counter
        self.banned_ids = set()  # type: Set[str]
        self.banned_addrs = set()  # type: Set[Addr]
        self.known_complete = set()  # type: Set[str]  # peer_ids seen holding every piece
        self._announced_completed = False
        self._last_tick = time.monotonic()

        self.loop = None         # type: Optional[asyncio.AbstractEventLoop]
        self.server = None
        self._tasks = []         # type: List[asyncio.Task]
        self._shutdown_task = None
        self._done = None        # type: Optional[asyncio.Event]

    # -- lifecycle ------------------------------------------------------------

    async def run(self) -> int:
        """Serve, announce and download until shut down; returns the exit code."""
        self.loop = asyncio.get_running_loop()
        self._done = asyncio.Event()
        self._install_signal_handlers()
        try:
            self.server = await asyncio.start_server(self._on_incoming, self.args.host, self.port)
        except OSError as exc:
            self.log.log("exit", reason="listen_error: %s" % exc, uploaded=0, downloaded=0)
            self.storage.close()
            raise
        bind_ip = None if self.args.host in ("0.0.0.0", "::", "") else self.args.host
        self.log.log("start", role="seed" if self.is_seed else "leecher", ip=bind_ip,
                     port=self.port, peer_id=self.peer_hex, rng_seed=self.args.rng_seed,
                     info_hash=self.manifest["info_hash"], num_pieces=self.num_pieces,
                     size=self.manifest["size"])
        self._tasks = [self.loop.create_task(self._announce_loop()),
                       self.loop.create_task(self._tick_loop())]
        if not self.complete and self.picker.complete:  # empty file
            self._on_complete()
        await self._done.wait()
        return 0

    def _install_signal_handlers(self) -> None:
        for sig in (signal.SIGTERM, signal.SIGINT):
            try:
                self.loop.add_signal_handler(sig, self.begin_shutdown, "signal")
            except (NotImplementedError, RuntimeError):  # Windows event loops
                signal.signal(sig, lambda *_: self.loop.call_soon_threadsafe(
                    self.begin_shutdown, "signal"))

    def begin_shutdown(self, reason: str) -> None:
        """Start a clean exit once; later calls are ignored."""
        if self._shutdown_task is None:
            self._shutdown_task = self.loop.create_task(self._shutdown(reason))

    async def _shutdown(self, reason: str) -> None:
        self.stopping = True
        for task in self._tasks:
            task.cancel()
        self.server.close()
        await self._announce("stopped", timeout=STOP_ANNOUNCE_TIMEOUT)
        conns = list(self.conns.values())
        for conn in conns:
            conn.half_close()
        readers = [c.task for c in conns if c.task is not None and not c.task.done()]
        if readers:
            # Requests arriving meanwhile are ignored (stopping); each task ends
            # when its remote has read our last bytes and closed.
            await asyncio.wait(readers, timeout=CLOSE_GRACE)
        for conn in list(self.conns.values()):
            # Remote never closed within the grace period: do not wait longer.
            self._close_conn(conn, "shutdown")
            conn.writer.transport.abort()
        self.log.log("exit", reason=reason, uploaded=self.uploaded, downloaded=self.downloaded,
                     pieces_confirmed=self.num_confirmed)
        self.storage.close()
        self._done.set()

    # -- tracker --------------------------------------------------------------

    async def _announce_loop(self) -> None:
        event = "started"
        while True:
            try:
                await self._announce(event)
            except Exception:  # a bug here must not stop future announces
                traceback.print_exc()
            event = ""
            await asyncio.sleep(self.interval)

    async def _announce(self, event: str, timeout: float = ANNOUNCE_TIMEOUT) -> None:
        """One announce; failures are logged and retried at the next interval."""
        params = {"info_hash": self.manifest["info_hash"], "peer_id": self.peer_hex,
                  "port": self.port, "uploaded": self.uploaded, "downloaded": self.downloaded,
                  "left": self.bytes_left, "event": event}
        url = self.tracker + "/announce?" + urllib.parse.urlencode(params)
        self.log.log("announce_sent", announce_event=event, uploaded=self.uploaded,
                     downloaded=self.downloaded, left=self.bytes_left)
        try:
            status, body, error, latency = await asyncio.wait_for(
                self.loop.run_in_executor(None, http_get_json, url, timeout), timeout + 1.0)
        except asyncio.TimeoutError:
            status, body, error, latency = None, None, "timeout", (timeout + 1.0) * 1000.0
        peers = None  # type: Optional[List[Candidate]]
        interval = None
        if error is None and status != 200:
            msg = body.get("error") if isinstance(body, dict) else None
            error = "HTTP %s: %s" % (status, str(msg)[:200]) if msg else "HTTP %s" % status
        if error is None:
            try:
                if not isinstance(body, dict):
                    raise ValueError("response is not an object")
                peers = parse_peer_list(body.get("peers"))
                interval = body.get("interval")
                if isinstance(interval, bool) or not isinstance(interval, int):
                    raise ValueError("interval is not an integer")
            except ValueError as exc:
                error = str(exc)
        if error is not None:
            self.log.log("announce_recv", announce_event=event, latency_ms=round(latency, 3),
                         n_peers=None, interval=None, status=status, error=error)
            return
        self.interval = min(max(interval, MIN_INTERVAL), MAX_INTERVAL)
        self.log.log("announce_recv", announce_event=event, latency_ms=round(latency, 3),
                     n_peers=len(peers), interval=interval, status=status)
        if event != "stopped":
            self.tracker_peers = peers
            self._maybe_connect()

    # -- outgoing connections ---------------------------------------------------

    def _candidates(self) -> List[Candidate]:
        """Tracker peers we could open a new connection to."""
        now = time.monotonic()
        out = []
        for cand in self.tracker_peers:
            pid, ip, port = cand
            addr = (ip, port)
            if (pid == self.peer_hex or addr in self.self_addrs
                    or (self.complete and pid in self.known_complete)
                    or pid in self.banned_ids or addr in self.banned_addrs
                    or pid in self.out_by_pid or pid in self.in_by_pid
                    or addr in self.out_by_addr
                    or addr in self.connecting or self.backoff.get(addr, 0.0) > now):
                continue
            out.append(cand)
        return out

    def _maybe_connect(self) -> None:
        """Fill free outgoing slots from the last tracker list.

        A leecher dials sources; a complete peer dials peers that may still
        need pieces (anyone not seen complete), to upload to them.
        """
        if self.stopping:
            return
        free = self.args.max_conns - len(self.out_by_addr) - len(self.connecting)
        if free <= 0:
            return
        # Candidates exclude peers already connected either way (a connection
        # already carries data both ways); among the rest pick at random (seeded).
        ranked = sorted((self.rng.random(), pid, ip, port) for pid, ip, port in self._candidates())
        for _, pid, ip, port in ranked[:free]:
            self.connecting.add((ip, port))
            self.loop.create_task(self._connect_out(pid, ip, port))

    async def _connect_out(self, expected_pid: str, ip: str, port: int) -> None:
        addr = (ip, port)
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port),
                                                    CONNECT_TIMEOUT)
        except (OSError, asyncio.TimeoutError):
            self.backoff[addr] = time.monotonic() + REPICK_BACKOFF
            return
        finally:
            self.connecting.discard(addr)
        if self.stopping:
            writer.close()
            return
        sockname = writer.get_extra_info("sockname")
        if sockname:
            self.self_addrs.add((sockname[0], self.port))  # our address on this route
        conn = self._register(reader, writer, "out", ip, port)
        self.out_by_addr[addr] = conn
        await self._run_conn(conn, expected_pid)

    # -- incoming connections ---------------------------------------------------

    async def _on_incoming(self, reader, writer) -> None:
        peername = writer.get_extra_info("peername") or ("?", 0)
        if self.stopping:
            writer.close()
            return
        conn = self._register(reader, writer, "in", peername[0], peername[1])
        if len(self.incoming) >= self.args.max_incoming:
            self._close_conn(conn, "max_incoming")
            return
        self.incoming.add(conn)
        await self._run_conn(conn, None)

    # -- per-connection task ------------------------------------------------------

    def _register(self, reader, writer, direction: str, ip: str, port: int) -> Connection:
        self._next_cid += 1
        conn = Connection(self._next_cid, reader, writer, direction, ip, port)
        try:
            writer.transport.set_write_buffer_limits(high=UPLOAD_HIGH_WATER)
        except (AttributeError, NotImplementedError):
            pass
        self.conns[conn.cid] = conn
        self.log.log("conn_open", ip=ip, port=port, direction=direction)
        return conn

    async def _run_conn(self, conn: Connection, expected_pid: Optional[str]) -> None:
        """Handshake, then read messages until the connection ends; never raises."""
        conn.task = asyncio.current_task()
        reason = "eof"
        try:
            conn.write(protocol.encode_handshake(self.info_hash, self.peer_id)
                       + protocol.encode_bitfield(self.picker.held))
            await asyncio.wait_for(self._handshake(conn, expected_pid), HANDSHAKE_TIMEOUT)
            conn.upload_task = self.loop.create_task(self._upload_loop(conn))
            await self._read_loop(conn)
        except _Close as exc:
            reason = exc.reason
        except asyncio.CancelledError:
            reason = "cancelled"
        except asyncio.TimeoutError:
            reason = "handshake_timeout"
        except asyncio.IncompleteReadError:
            reason = "eof"
        except ProtocolError as exc:
            reason = "protocol_error: %s" % exc
        except (ConnectionError, OSError) as exc:
            reason = "conn_error: %s" % exc.__class__.__name__
        except Exception as exc:  # a bug of ours must still only cost this connection
            reason = "internal_error: %r" % (exc,)
        finally:
            self._close_conn(conn, "shutdown" if self.stopping else reason)

    async def _handshake(self, conn: Connection, expected_pid: Optional[str]) -> None:
        msg = await protocol.read_message(conn.reader)
        if msg is None or msg[0] != HANDSHAKE:
            raise ProtocolError("first message is not HANDSHAKE")
        tag, info_hash, pid = protocol.decode_handshake(msg[1])
        if tag != protocol.PROTOCOL_TAG:
            raise _Close("bad_tag")
        if info_hash != self.info_hash:
            raise _Close("bad_info_hash")
        if pid == self.peer_id:
            if conn.direction == "out":
                self.self_addrs.add((conn.ip, conn.port))
            raise _Close("self")
        pid_hex = pid.hex()
        if pid_hex in self.banned_ids or (conn.direction == "out"
                                          and (conn.ip, conn.port) in self.banned_addrs):
            raise _Close("banned")
        self._resolve_duplicate(conn, pid_hex)
        msg = await protocol.read_message(conn.reader)
        if msg is None or msg[0] != BITFIELD:
            raise ProtocolError("second message is not BITFIELD")
        conn.remote_bits = protocol.bytes_to_bits(msg[1], self.num_pieces)
        conn.remote_count = sum(conn.remote_bits)
        if conn.remote_count == self.num_pieces:
            self.known_complete.add(pid_hex)
            if self.complete:
                raise _Close("both_complete")  # nothing to trade either way
        conn.peer_hex = pid_hex
        conn.last_recv = time.monotonic()
        self._resolve_duplicate(conn, pid_hex)  # again: one may have finished meanwhile
        (self.out_by_pid if conn.direction == "out" else self.in_by_pid)[pid_hex] = conn
        extra = {}
        if expected_pid is not None and expected_pid != pid_hex:
            extra = {"tracker_peer_id": expected_pid, "peer_id_mismatch": True}
        self.log.log("handshake_ok", ip=conn.ip, port=conn.port, peer_id=pid_hex,
                     direction=conn.direction, **extra)
        if pid_hex not in self.avail_src:
            self.avail_src[pid_hex] = conn
            self.picker.add_bitfield(conn.remote_bits)
        for index, has in enumerate(conn.remote_bits):
            if has:
                self._confirm(index)
        self._check_upload_limit()
        self._fill_pipeline(conn)

    def _resolve_duplicate(self, conn: Connection, pid_hex: str) -> None:
        """Keep at most one connection per remote peer.

        If the two peers dialled each other, both sides keep the connection
        dialled by the lower peer_id, so they agree without talking. A second
        connection dialled by the same side is the newer one and is refused.
        Peer ids are not authenticated (the tracker publishes them), so a new
        connection from a different IP never displaces an existing one: that
        would let anyone cut our connection to a peer by claiming its id.
        """
        existing = self.out_by_pid.get(pid_hex) or self.in_by_pid.get(pid_hex)
        if existing is None or existing is conn:
            return
        if existing.direction == conn.direction or existing.ip != conn.ip:
            raise _Close("duplicate")
        dialler = self.peer_hex if conn.direction == "out" else pid_hex
        if dialler != min(self.peer_hex, pid_hex):
            raise _Close("duplicate")
        self._close_conn(existing, "duplicate")

    async def _read_loop(self, conn: Connection) -> None:
        while not conn.closed:
            msg = await protocol.read_message(conn.reader)
            conn.last_recv = time.monotonic()
            if msg is None:
                continue  # KEEPALIVE
            mtype, payload = msg
            if mtype == REQUEST:
                index = self._index(protocol.decode_index(payload))
                if len(conn.upload_queue) >= MAX_QUEUED_REQUESTS:
                    raise _Close("too_many_requests")
                conn.upload_queue.append(index)
                conn.upload_wake.set()
            elif mtype == PIECE:
                # read_message guarantees >= 4 bytes; slice without copying the data.
                index = self._index(protocol.decode_index(payload[:4]))
                self._on_piece(conn, index, memoryview(payload)[4:])
            elif mtype == HAVE:
                self._on_have(conn, self._index(protocol.decode_index(payload)))
            else:
                raise ProtocolError("%s after handshake" % protocol.MSG_NAMES[mtype])

    def _index(self, index: int) -> int:
        if index >= self.num_pieces:
            raise _Close("bad_index")
        return index

    def _close_conn(self, conn: Connection, reason: str) -> None:
        """Tear down one connection and return its work to the pool. Idempotent."""
        if conn.closed:
            return
        conn.closed = True
        self.log.log("conn_close", ip=conn.ip, port=conn.port, direction=conn.direction,
                     reason=reason)
        self.conns.pop(conn.cid, None)
        pid = conn.peer_hex
        for index, (_, cancelled) in conn.outstanding.items():
            if not cancelled:
                self.picker.cancel_request(index, conn.cid)
        conn.outstanding.clear()
        conn.active = 0
        conn.upload_queue.clear()
        if conn.direction == "out":
            addr = (conn.ip, conn.port)
            if self.out_by_addr.get(addr) is conn:
                del self.out_by_addr[addr]
            if pid is not None and self.out_by_pid.get(pid) is conn:
                del self.out_by_pid[pid]
            if reason not in ("complete", "shutdown", "both_complete"):
                self.backoff[addr] = time.monotonic() + REPICK_BACKOFF
        else:
            self.incoming.discard(conn)
            if pid is not None and self.in_by_pid.get(pid) is conn:
                del self.in_by_pid[pid]
        if pid is not None and self.avail_src.get(pid) is conn:
            del self.avail_src[pid]
            self.picker.remove_bitfield(conn.remote_bits)
            other = self.out_by_pid.get(pid) or self.in_by_pid.get(pid)
            if other is not None and other.remote_bits is not None:
                self.avail_src[pid] = other
                self.picker.add_bitfield(other.remote_bits)
        try:
            conn.writer.close()
        except Exception:
            pass
        for task in (conn.task, conn.upload_task):
            if task is not None and task is not asyncio.current_task():
                task.cancel()
        if not self.stopping:
            self.loop.call_soon(self._after_download_close)

    def _after_download_close(self) -> None:
        self._maybe_connect()
        self._fill_all()

    # -- downloading --------------------------------------------------------------

    def _fill_pipeline(self, conn: Connection) -> None:
        """Send REQUESTs on conn until its request depth is outstanding.

        The depth is about QUEUE_TIME seconds of the connection's measured rate,
        between 1 and --pipeline. Requests are 9-byte frames bounded by that
        depth, so they are written without awaiting drain.
        """
        if conn.closed or conn.remote_bits is None or self.complete or self.stopping:
            return
        frames = []
        now = time.monotonic()
        depth = request_depth(conn.rate, self.manifest["piece_size"], self.pipeline)
        while conn.active < depth:
            # Endgame duplicates only on a connection with nothing else
            # outstanding: there is no CANCEL, so a duplicate queued behind
            # other work is usually uploaded after the first copy has arrived.
            index = self.picker.pick(conn.remote_bits, conn.cid, conn.peer_hex,
                                     endgame=conn.active == 0)
            if index is None:
                break
            self.picker.start_request(index, conn.cid)
            conn.outstanding[index] = [now, False]
            conn.active += 1
            frames.append(protocol.encode_request(index))
        if frames:
            conn.write(b"".join(frames))

    def _fill_all(self) -> None:
        for conn in list(self.conns.values()):
            self._fill_pipeline(conn)

    def _on_have(self, conn: Connection, index: int) -> None:
        if conn.remote_bits[index]:
            return
        conn.remote_bits[index] = True
        conn.remote_count += 1
        if conn.remote_count == self.num_pieces:
            self.known_complete.add(conn.peer_hex)
        if self.avail_src.get(conn.peer_hex) is conn:
            self.picker.add_have(index)
        if not self.confirmed[index]:
            self._confirm(index)
            self._check_upload_limit()
        if not self.picker.held[index]:
            self._fill_pipeline(conn)

    def _on_piece(self, conn: Connection, index: int, data) -> None:
        entry = conn.outstanding.pop(index, None)
        if entry is None:
            raise _Close("unsolicited_piece")
        conn.last_piece = time.monotonic()
        if entry[1] or self.picker.held[index]:
            # Endgame duplicate: the other copy won. Dropped, not counted or logged.
            if not entry[1]:
                conn.active -= 1
                self.picker.cancel_request(index, conn.cid)
            self._fill_pipeline(conn)
            return
        conn.active -= 1
        if not self.storage.piece_ok(index, data):
            self.picker.cancel_request(index, conn.cid)
            self.picker.exclude(index, conn.peer_hex)
            self.strikes[conn.peer_hex] += 1
            strikes = self.strikes[conn.peer_hex]
            self.log.log("hash_fail", index=index, from_ip=conn.ip, from_peer=conn.peer_hex,
                         strikes=strikes)
            if strikes >= MAX_STRIKES:
                self._ban(conn, strikes)
            self._fill_all()
            return
        try:
            self.storage.write_piece(index, data)
        except Exception:
            self.picker.cancel_request(index, conn.cid)
            raise
        others = self.picker.mark_held(index)
        nbytes = len(data)
        conn.tick_bytes += nbytes
        self.bytes_left -= nbytes
        self.downloaded += nbytes
        self.bytes_by_ip[conn.ip] += nbytes
        self.bytes_by_peer[conn.peer_hex] += nbytes
        self.log.log("piece_recv", index=index, from_ip=conn.ip, from_peer=conn.peer_hex,
                     bytes=nbytes)
        have = protocol.encode_have(index)
        for other in list(self.conns.values()):
            if not other.closed:
                other.write(have)  # 9 bytes, at most one per piece per connection
        if self.picker.complete:
            self._on_complete()
            return
        self._fill_pipeline(conn)
        for cid in others:
            dup = self.conns.get(cid)
            if dup is None or dup is conn:
                continue
            slot = dup.outstanding.get(index)
            if slot is not None and not slot[1]:
                slot[1] = True
                dup.active -= 1
            self._fill_pipeline(dup)

    def _ban(self, conn: Connection, strikes: int) -> None:
        pid = conn.peer_hex
        self.banned_ids.add(pid)
        self.banned_addrs.add((conn.ip, conn.port))
        self.log.log("ban", ip=conn.ip, port=conn.port, peer_id=pid, strikes=strikes)
        self._close_conn(conn, "banned")
        upload = self.in_by_pid.get(pid)
        if upload is not None:
            self._close_conn(upload, "banned")

    def _on_complete(self) -> None:
        """All pieces held: stop downloading, verify the file, keep serving.

        Connections stay open, since remotes may still download over them;
        housekeeping closes those whose remote has finished too.
        """
        self.complete = True
        self.loop.create_task(self._finish_download())

    async def _finish_download(self) -> None:
        digest = await self.loop.run_in_executor(None, self.storage.file_sha256)
        ok = digest == self.manifest["file_sha256"]
        self.log.log("complete", elapsed_s=round(time.time() - self.start_ts, 3), ok=ok,
                     bytes_by_source_ip=dict(self.bytes_by_ip), total_bytes=self.downloaded,
                     bytes_by_source_peer=dict(self.bytes_by_peer), file_sha256=digest)
        if not self._announced_completed and not self.stopping:
            self._announced_completed = True
            self.loop.create_task(self._announce("completed"))
        if self.args.linger > 0:
            self.loop.call_later(self.args.linger, self.begin_shutdown, "linger_done")

    # -- uploading ------------------------------------------------------------------

    async def _upload_loop(self, conn: Connection) -> None:
        """Serve this connection's queued REQUESTs in arrival order.

        Runs beside the reader so a slow upload (tc-shaped drain) never stops
        us reading the PIECEs we download on the same connection. The queue is
        bounded by MAX_QUEUED_REQUESTS; this is the only task that awaits
        drain on the connection.
        """
        try:
            while not conn.closed:
                if not conn.upload_queue:
                    conn.upload_wake.clear()
                    await conn.upload_wake.wait()
                    continue
                await self._serve(conn, conn.upload_queue.popleft())
        except asyncio.CancelledError:
            pass
        except (ConnectionError, OSError) as exc:
            self._close_conn(conn, "shutdown" if self.stopping
                             else "conn_error: %s" % exc.__class__.__name__)

    async def _serve(self, conn: Connection, index: int) -> None:
        """Answer one REQUEST; awaiting drain lets tc shaping pace us."""
        if self.stopping or not self.picker.held[index]:
            return  # spec: ignore requests for pieces we lack
        data = self.storage.read_piece(index)
        corrupted = self.args.corrupt_rate > 0 and self.rng.random() < self.args.corrupt_rate
        if corrupted:
            flipped = bytearray(data)
            flipped[self.rng.randrange(len(flipped))] ^= 0xFF
            data = flipped
        conn.write(protocol.encode_piece(index, data))
        await conn.writer.drain()
        self.uploaded += len(data)
        self.log.log("piece_sent", index=index, to_ip=conn.ip, to_peer=conn.peer_hex,
                     bytes=len(data), corrupted=corrupted)
        self._check_upload_limit()

    def _confirm(self, index: int) -> None:
        if not self.confirmed[index]:
            self.confirmed[index] = True
            self.num_confirmed += 1

    def _check_upload_limit(self) -> None:
        """--leave-after-upload-bytes: leave once B bytes are uploaded.

        A seed additionally waits until other peers have advertised (HAVE or
        BITFIELD, i.e. verified) every piece, so "one full copy" really exists
        outside it. Bytes uploaded alone do not prove that: duplicate uploads
        can leave a piece that only the seed holds, and a PIECE handed to the
        kernel can still be lost if its connection is reset. Re-checked on
        every upload and on every HAVE/BITFIELD received.
        """
        limit = self.args.leave_after_upload_bytes
        if limit <= 0 or self.uploaded < limit or self.stopping:
            return
        if self.is_seed and self.num_confirmed < self.num_pieces:
            return
        self.begin_shutdown("upload_limit")

    # -- housekeeping -----------------------------------------------------------------

    async def _tick_loop(self) -> None:
        while True:
            await asyncio.sleep(TICK)
            try:
                self._housekeeping(time.monotonic())
            except Exception:  # keep timeouts running even if one pass hits a bug
                traceback.print_exc()

    def _remote_wants(self, conn: Connection) -> bool:
        """True if we hold a piece the remote lacks."""
        held = self.picker.held
        return any(h and not r for h, r in zip(held, conn.remote_bits))

    def _housekeeping(self, now: float) -> None:
        """Timeouts, keepalives, useless-connection replacement and refill."""
        keepalive = protocol.encode_keepalive()
        dt = max(now - self._last_tick, 1e-3)
        self._last_tick = now
        for conn in list(self.conns.values()):
            if conn.closed:
                continue
            conn.rate += RATE_ALPHA * (conn.tick_bytes / dt - conn.rate)
            conn.tick_bytes = 0
            self._fill_pipeline(conn)  # the depth may have grown
            if now - conn.last_recv > IDLE_DROP_AFTER:
                self._close_conn(conn, "idle_timeout")
                continue
            if now - conn.last_send > KEEPALIVE_AFTER:
                conn.write(keepalive)
            if conn.remote_bits is None:
                continue
            if conn.active:
                # Stall detection rather than a per-request deadline: PIECEs on
                # one TCP connection arrive in request order, so only the oldest
                # request can be late, and it is timed from when it was sent or
                # from the previous PIECE, whichever is later. An uploader that
                # is slow because it serves many peers but keeps delivering is
                # not cut off; one that stops delivering for --request-timeout
                # seconds is.
                sent = next(iter(conn.outstanding.values()))[0]
                if now - max(sent, conn.last_piece) > self.args.request_timeout:
                    self._close_conn(conn, "request_timeout")
                continue
            if self.complete and conn.remote_count == self.num_pieces:
                self._close_conn(conn, "both_complete")  # nothing left to trade either way
                continue
            if conn.direction != "out":
                continue
            # Replace a dialled connection that is useless both ways.
            if (conn.upload_queue or self.picker.is_interesting(conn.remote_bits, conn.peer_hex)
                    or self._remote_wants(conn)):
                conn.useless_since = None
            elif conn.useless_since is None:
                conn.useless_since = now
            elif now - conn.useless_since >= UNINTERESTING_AFTER and self._candidates():
                self._close_conn(conn, "uninteresting")
        self._maybe_connect()


def parse_args(argv: Optional[List[str]] = None):
    """CLI of spec Section 8.1 plus --host (bind address)."""
    p = argparse.ArgumentParser(prog="python3 -m peer.peer", description="P2P swarm peer")
    p.add_argument("--manifest", required=True)
    p.add_argument("--tracker", required=True, help="tracker base URL, e.g. http://10.0.1.10:8000")
    p.add_argument("--port", type=int, default=6881)
    p.add_argument("--host", default="0.0.0.0", help="address to listen on")
    p.add_argument("--data-dir", default=None, help="download directory (leecher)")
    p.add_argument("--log", default=None, help="JSON-lines log file (default stdout)")
    p.add_argument("--seed", action="store_true", help="seed --file instead of downloading")
    p.add_argument("--file", default=None, help="file to seed (with --seed)")
    p.add_argument("--max-conns", type=int, default=4)
    p.add_argument("--pipeline", type=int, default=5)
    p.add_argument("--max-incoming", type=int, default=20)
    p.add_argument("--request-timeout", type=float, default=15.0)
    p.add_argument("--corrupt-rate", type=float, default=0.0)
    p.add_argument("--leave-after-upload-bytes", type=int, default=0)
    p.add_argument("--linger", type=float, default=0.0)
    p.add_argument("--rng-seed", type=int, default=0)
    p.add_argument("--name", default=None)
    args = p.parse_args(argv)
    if not 1 <= args.port <= 65535:
        p.error("--port must be in 1..65535")
    if args.max_conns < 1 or args.pipeline < 1 or args.max_incoming < 0:
        p.error("--max-conns and --pipeline must be >= 1, --max-incoming >= 0")
    if not args.request_timeout > 0:
        p.error("--request-timeout must be > 0")
    if not 0.0 <= args.corrupt_rate <= 1.0:
        p.error("--corrupt-rate must be in [0, 1]")
    if args.leave_after_upload_bytes < 0 or args.linger < 0:
        p.error("--leave-after-upload-bytes and --linger must be >= 0")
    if args.seed and not args.file:
        p.error("--seed requires --file")
    if not args.seed and not args.data_dir:
        p.error("a leecher requires --data-dir")
    if not args.tracker.startswith(("http://", "https://")):
        p.error("--tracker must be an http:// or https:// URL")
    return args


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    try:
        peer = Peer(args)
    except (OSError, ValueError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2
    try:
        return asyncio.run(peer.run())
    except OSError as exc:  # e.g. port already in use
        print("error: %s" % exc, file=sys.stderr)
        return 2
    finally:
        peer.log.close()


if __name__ == "__main__":
    sys.exit(main())
