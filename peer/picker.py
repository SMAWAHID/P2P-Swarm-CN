"""Piece selection: random first piece, rarest-first, endgame (spec Section 8.2.6).

Pure bookkeeping with no I/O so it can be unit tested directly. The peer owns
one PiecePicker and tells it about remote bitfields, HAVEs, requests sent,
pieces verified and hash failures; pick() then answers "what should this
connection request next?".

Connections are identified by any hashable conn_id and remote peers by a
hashable peer_key (the peer uses the hex peer_id), so the same remote reached
over two TCP connections shares its per-piece exclusions.
"""
import random
from typing import Dict, Hashable, List, Optional, Sequence, Set


# Endgame copies of one piece in flight at once (the original plus one
# duplicate). There is no CANCEL message, so every extra copy is uploaded in
# full; in the measured runs all wasted uploads were endgame duplicates, most
# for pieces the receiver already had by the time they were sent.
ENDGAME_MAX_COPIES = 2


class PiecePicker:
    """Tracks availability, held pieces, in-flight requests and exclusions."""

    def __init__(self, num_pieces: int, rng: random.Random,
                 endgame_max_copies: int = ENDGAME_MAX_COPIES):
        self.num_pieces = num_pieces
        self.rng = rng
        self.endgame_max_copies = endgame_max_copies
        self.availability = [0] * num_pieces  # connected peers holding each piece
        self.held = [False] * num_pieces
        self.num_held = 0
        # piece -> connections it is currently requested on (only unheld pieces)
        self.in_flight = {}  # type: Dict[int, Set[Hashable]]
        # piece -> peers that sent a bad copy of it and must not be asked again
        self.excluded = {}  # type: Dict[int, Set[Hashable]]

    # -- availability -------------------------------------------------------

    def add_bitfield(self, bits: Sequence[bool]) -> None:
        """Count a newly connected peer's pieces."""
        avail = self.availability
        for i, has in enumerate(bits):
            if has:
                avail[i] += 1

    def remove_bitfield(self, bits: Sequence[bool]) -> None:
        """Forget a disconnected peer's pieces (its bitfield as last updated)."""
        avail = self.availability
        for i, has in enumerate(bits):
            if has and avail[i] > 0:
                avail[i] -= 1

    def add_have(self, index: int) -> None:
        """A connected peer announced a new piece."""
        self.availability[index] += 1

    # -- request bookkeeping --------------------------------------------------

    @property
    def complete(self) -> bool:
        return self.num_held == self.num_pieces

    def start_request(self, index: int, conn_id: Hashable) -> None:
        """Record that index was requested on conn_id."""
        self.in_flight.setdefault(index, set()).add(conn_id)

    def cancel_request(self, index: int, conn_id: Hashable) -> None:
        """Return index to the pool for conn_id (timeout, close or bad hash)."""
        conns = self.in_flight.get(index)
        if conns is None:
            return
        conns.discard(conn_id)
        if not conns:
            del self.in_flight[index]

    def mark_held(self, index: int) -> Set[Hashable]:
        """Mark index verified and held.

        Returns every connection that still had it in flight (endgame
        duplicates, plus the one that delivered it) so the caller can drop the
        late copies when they arrive.
        """
        if self.held[index]:
            return set()
        self.held[index] = True
        self.num_held += 1
        self.excluded.pop(index, None)
        return self.in_flight.pop(index, set())

    def exclude(self, index: int, peer_key: Hashable) -> None:
        """Never ask peer_key for index again (it sent a copy that failed the hash)."""
        self.excluded.setdefault(index, set()).add(peer_key)

    def _is_excluded(self, index: int, peer_key: Optional[Hashable]) -> bool:
        peers = self.excluded.get(index)
        return peers is not None and peer_key in peers

    # -- selection ------------------------------------------------------------

    def is_interesting(self, remote_bits: Sequence[bool], peer_key: Optional[Hashable] = None) -> bool:
        """True if the remote holds a piece we lack and may still ask it for."""
        held = self.held
        for i, has in enumerate(remote_bits):
            if has and not held[i] and not self._is_excluded(i, peer_key):
                return True
        return False

    def pick(self, remote_bits: Sequence[bool], conn_id: Hashable,
             peer_key: Optional[Hashable] = None, endgame: bool = True) -> Optional[int]:
        """Next piece to request on conn_id from a remote with remote_bits, or None.

        1. Nothing held and nothing in flight: uniformly random among the
           remote's pieces (gets a first piece to trade quickly).
        2. Otherwise rarest-first among pieces the remote has that are not
           held, not in flight and not excluded for peer_key; ties broken with
           the seeded rng.
        3. Endgame: if that finds nothing and every remaining piece is in
           flight, duplicate a piece in flight on another connection, fewest
           duplicates first, while it has fewer than endgame_max_copies.
           endgame=False skips this step (the caller allows duplicates only on
           a connection with nothing else outstanding).
        Each call is one O(num_pieces) scan.
        """
        if self.complete:
            return None
        held = self.held
        in_flight = self.in_flight

        if self.num_held == 0 and not in_flight:
            first = [i for i, has in enumerate(remote_bits)
                     if has and not self._is_excluded(i, peer_key)]
            return self.rng.choice(first) if first else None

        avail = self.availability
        best = -1
        rarest = []  # type: List[int]
        for i, has in enumerate(remote_bits):
            if not has or held[i] or i in in_flight or self._is_excluded(i, peer_key):
                continue
            a = avail[i]
            if best < 0 or a < best:
                best = a
                rarest = [i]
            elif a == best:
                rarest.append(i)
        if rarest:
            return self.rng.choice(rarest)

        if not endgame or len(in_flight) != self.num_pieces - self.num_held:
            return None  # no duplicates wanted, or some unheld piece is free elsewhere
        fewest = -1
        dupes = []  # type: List[int]
        for i, conns in in_flight.items():
            n = len(conns)
            if (n >= self.endgame_max_copies or not remote_bits[i] or conn_id in conns
                    or self._is_excluded(i, peer_key)):
                continue
            if fewest < 0 or n < fewest:
                fewest = n
                dupes = [i]
            elif n == fewest:
                dupes.append(i)
        if not dupes:
            return None
        dupes.sort()  # dict order depends on request history; sort for repeatability
        return self.rng.choice(dupes)
