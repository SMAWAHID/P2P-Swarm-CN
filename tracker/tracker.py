"""HTTP tracker (spec Section 6).

Endpoints: GET /announce, GET /scrape, GET /debug/state. State lives in memory
behind one lock; a reaper thread drops peers not heard from in expiry_s seconds.

    python3 -m tracker.tracker --host 0.0.0.0 --port 8000 --log results/tracker.jsonl

The tracker is reachable by any host, so every query parameter is validated,
the peer IP is always the socket address (never a client-supplied value), a
peer entry can only be changed from the IP that registered it, and memory is
bounded by caps on swarms, peers per swarm and remembered completions.
"""
import argparse
import logging
import random
import re
import signal
import sys
import threading
import time
from typing import Dict, List, Optional

from flask import Flask, g, jsonify, request

from common.logutil import EventLogger

ANNOUNCE_EVENTS = ("started", "completed", "stopped", "")
DEFAULT_MAX_PEERS_PER_SWARM = 1000
DEFAULT_MAX_SWARMS = 64
DEFAULT_MAX_COMPLETED_IDS = 10000

_HEX40 = re.compile(r"\A[0-9a-fA-F]{40}\Z")
_HEX64 = re.compile(r"\A[0-9a-fA-F]{64}\Z")
_UINT = re.compile(r"\A[0-9]{1,20}\Z")
_LOG_RAW_MAX = 80


class TrackerError(Exception):
    """A request the tracker refuses; becomes an HTTP error with {"error": message}."""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


class _Swarm(object):
    """Peers of one info_hash plus its completion counter."""

    def __init__(self):
        self.peers = {}  # type: Dict[str, dict]
        self.completed_ids = set()
        self.completed = 0


class TrackerState(object):
    """Thread-safe tracker table: info_hash -> peer_id -> peer record."""

    def __init__(self, interval: int = 10, expiry_s: float = 30, rng: Optional[random.Random] = None,
                 max_peers: int = 30, logger: Optional[EventLogger] = None,
                 max_peers_per_swarm: int = DEFAULT_MAX_PEERS_PER_SWARM,
                 max_swarms: int = DEFAULT_MAX_SWARMS,
                 max_completed_ids: int = DEFAULT_MAX_COMPLETED_IDS):
        self.interval = interval
        self.expiry_s = expiry_s
        self.max_peers = max_peers
        self.max_peers_per_swarm = max_peers_per_swarm
        self.max_swarms = max_swarms
        self.max_completed_ids = max_completed_ids
        self._rng = rng if rng is not None else random.Random(0)
        self._logger = logger
        self._lock = threading.Lock()
        self._swarms = {}  # type: Dict[str, _Swarm]

    def _swarm_for_insert(self, info_hash: str) -> _Swarm:
        swarm = self._swarms.get(info_hash)
        if swarm is not None:
            return swarm
        if len(self._swarms) >= self.max_swarms:
            empty = next((h for h, s in self._swarms.items() if not s.peers), None)
            if empty is None:
                raise TrackerError(503, "tracker is full: too many swarms")
            del self._swarms[empty]
        swarm = self._swarms[info_hash] = _Swarm()
        return swarm

    def _mark_completed(self, swarm: _Swarm, peer_id: str) -> None:
        """Count a completion once per peer_id. Past max_completed_ids remembered ids,
        new ids are still counted but can no longer be de-duplicated."""
        if peer_id in swarm.completed_ids:
            return
        if len(swarm.completed_ids) < self.max_completed_ids:
            swarm.completed_ids.add(peer_id)
        swarm.completed += 1

    @staticmethod
    def _counts(swarm: Optional[_Swarm]) -> Dict[str, int]:
        if swarm is None:
            return {"complete": 0, "incomplete": 0, "downloaded": 0}
        complete = sum(1 for p in swarm.peers.values() if p["left"] == 0)
        return {"complete": complete, "incomplete": len(swarm.peers) - complete,
                "downloaded": swarm.completed}

    def announce(self, info_hash: str, peer_id: str, ip: str, port: int, uploaded: int,
                 downloaded: int, left: int, event: str, now: Optional[float] = None) -> dict:
        """Apply one validated announce and return the response body."""
        now = time.time() if now is None else now
        with self._lock:
            if event == "stopped":
                swarm = self._swarms.get(info_hash)
                if swarm is not None:
                    existing = swarm.peers.get(peer_id)
                    if existing is not None and existing["ip"] != ip:
                        raise TrackerError(403, "peer_id is registered from another ip")
                    swarm.peers.pop(peer_id, None)
                chosen = []  # type: List[tuple]
            else:
                swarm = self._swarm_for_insert(info_hash)
                existing = swarm.peers.get(peer_id)
                if existing is not None and existing["ip"] != ip:
                    raise TrackerError(403, "peer_id is registered from another ip")
                if existing is None and len(swarm.peers) >= self.max_peers_per_swarm:
                    raise TrackerError(503, "swarm is full")
                swarm.peers[peer_id] = {"ip": ip, "port": port, "left": left, "uploaded": uploaded,
                                        "downloaded": downloaded, "last_seen": now}
                if event == "completed":
                    self._mark_completed(swarm, peer_id)
                others = [(pid, p) for pid, p in swarm.peers.items() if pid != peer_id]
                chosen = self._rng.sample(others, min(self.max_peers, len(others)))
            counts = self._counts(swarm)
        body = {"interval": self.interval,
                "peers": [{"peer_id": pid, "ip": p["ip"], "port": p["port"]} for pid, p in chosen],
                "complete": counts["complete"], "incomplete": counts["incomplete"]}
        return body

    def scrape(self, info_hash: str) -> Dict[str, int]:
        """complete / incomplete / downloaded counts; zeros for an unknown swarm."""
        with self._lock:
            return self._counts(self._swarms.get(info_hash))

    def reap(self, now: Optional[float] = None) -> List[dict]:
        """Drop peers silent for more than expiry_s; log and return them."""
        now = time.time() if now is None else now
        expired = []
        with self._lock:
            for info_hash, swarm in self._swarms.items():
                for peer_id, peer in list(swarm.peers.items()):
                    if now - peer["last_seen"] > self.expiry_s:
                        del swarm.peers[peer_id]
                        expired.append({"info_hash": info_hash, "peer_id": peer_id, "ip": peer["ip"]})
        if self._logger is not None:
            for item in expired:
                self._logger.log("expire", n_peers_returned=None, **item)
        return expired

    def snapshot(self) -> dict:
        """JSON-safe copy of the whole table for /debug/state."""
        with self._lock:
            swarms = {}
            for info_hash, swarm in self._swarms.items():
                entry = {"peers": {pid: dict(p) for pid, p in swarm.peers.items()}}
                entry.update(self._counts(swarm))
                swarms[info_hash] = entry
        return {"interval": self.interval, "expiry_s": self.expiry_s, "swarms": swarms}


def _raw(name: str) -> Optional[str]:
    """A query parameter as received, truncated for logging."""
    value = request.args.get(name)
    return None if value is None else value[:_LOG_RAW_MAX]


def _require(name: str) -> str:
    value = request.args.get(name)
    if value is None or value == "":
        raise TrackerError(400, "missing parameter: %s" % name)
    return value


def _parse_info_hash() -> str:
    value = _require("info_hash")
    if not _HEX64.match(value):
        raise TrackerError(400, "info_hash must be 64 hex characters")
    return value.lower()


def _parse_uint(name: str) -> int:
    value = _require(name)
    if not _UINT.match(value):
        raise TrackerError(400, "%s must be a non-negative integer" % name)
    return int(value)


def _parse_announce() -> dict:
    info_hash = _parse_info_hash()
    peer_id = _require("peer_id")
    if not _HEX40.match(peer_id):
        raise TrackerError(400, "peer_id must be 40 hex characters")
    port = _parse_uint("port")
    if not 1 <= port <= 65535:
        raise TrackerError(400, "port must be in 1..65535")
    event = request.args.get("event", "")
    if event not in ANNOUNCE_EVENTS:
        raise TrackerError(400, "event must be one of started, completed, stopped or empty")
    return {"info_hash": info_hash, "peer_id": peer_id.lower(), "port": port, "event": event,
            "uploaded": _parse_uint("uploaded"), "downloaded": _parse_uint("downloaded"),
            "left": _parse_uint("left")}


def create_app(interval: int = 10, expiry_s: float = 30, logger: Optional[EventLogger] = None,
               rng: Optional[random.Random] = None, max_peers: int = 30,
               max_peers_per_swarm: int = DEFAULT_MAX_PEERS_PER_SWARM,
               max_swarms: int = DEFAULT_MAX_SWARMS) -> Flask:
    """Build the tracker Flask app; its TrackerState is app.config["TRACKER"]."""
    app = Flask(__name__)
    state = TrackerState(interval=interval, expiry_s=expiry_s, rng=rng, max_peers=max_peers,
                         logger=logger, max_peers_per_swarm=max_peers_per_swarm,
                         max_swarms=max_swarms)
    app.config["TRACKER"] = state

    @app.before_request
    def _start_log_fields():
        g.log_fields = {"peer_id": _raw("peer_id"), "info_hash": _raw("info_hash"),
                        "announce_event": _raw("event"), "n_peers_returned": None}

    @app.after_request
    def _log_request(response):
        if logger is not None:
            fields = getattr(g, "log_fields", {})
            logger.log("request", path=request.path[:_LOG_RAW_MAX], ip=request.remote_addr,
                       status=response.status_code, **fields)
        return response

    @app.errorhandler(TrackerError)
    def _tracker_error(exc):
        return jsonify({"error": exc.message}), exc.status

    @app.errorhandler(404)
    def _not_found(exc):
        return jsonify({"error": "not found"}), 404

    @app.errorhandler(405)
    def _bad_method(exc):
        return jsonify({"error": "method not allowed"}), 405

    @app.route("/announce")
    def announce():
        params = _parse_announce()
        g.log_fields.update(peer_id=params["peer_id"], info_hash=params["info_hash"],
                            announce_event=params["event"])
        body = state.announce(ip=request.remote_addr, **params)
        g.log_fields["n_peers_returned"] = len(body["peers"])
        return jsonify(body)

    @app.route("/scrape")
    def scrape():
        info_hash = _parse_info_hash()
        g.log_fields["info_hash"] = info_hash
        return jsonify(state.scrape(info_hash))

    @app.route("/debug/state")
    def debug_state():
        return jsonify(state.snapshot())

    return app


def _raise_exit(signum, frame):
    raise SystemExit(0)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m tracker.tracker", description="P2P HTTP tracker")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--log", default=None, help="JSON-lines log path (default stdout)")
    parser.add_argument("--interval", type=int, default=10, help="announce interval sent to peers")
    parser.add_argument("--expiry", type=float, default=30, help="seconds before a silent peer expires")
    parser.add_argument("--reap-every", type=float, default=5, help="reaper period in seconds")
    parser.add_argument("--name", default="tracker")
    parser.add_argument("--rng-seed", type=int, default=0)
    args = parser.parse_args(argv)

    logger = EventLogger(args.log, args.name)
    app = create_app(interval=args.interval, expiry_s=args.expiry, logger=logger,
                     rng=random.Random(args.rng_seed))
    state = app.config["TRACKER"]
    logging.getLogger("werkzeug").setLevel(logging.ERROR)  # requests are in our JSON log

    stop = threading.Event()

    def reaper():
        while not stop.wait(args.reap_every):
            state.reap()

    threading.Thread(target=reaper, name="reaper", daemon=True).start()
    signal.signal(signal.SIGTERM, _raise_exit)
    logger.log("start", role="tracker", ip=args.host, port=args.port, rng_seed=args.rng_seed,
               interval=args.interval, expiry_s=args.expiry)
    reason, code = "shutdown", 0
    try:
        app.run(host=args.host, port=args.port, threaded=True)
    except (KeyboardInterrupt, SystemExit):
        reason = "signal"
    except OSError as exc:
        reason, code = "error: %s" % exc, 1
    finally:
        stop.set()
        logger.log("exit", reason=reason, uploaded=0, downloaded=0)
        logger.close()
    return code


if __name__ == "__main__":
    sys.exit(main())
