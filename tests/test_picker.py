"""Unit tests for peer.picker (random first, rarest-first, endgame)."""
import random

from peer.picker import PiecePicker


def bits(n, ones):
    """A bitfield of n pieces with the given indices set."""
    out = [False] * n
    for i in ones:
        out[i] = True
    return out


def make(n, seed=7):
    return PiecePicker(n, random.Random(seed))


def test_random_first_only_among_remote_pieces():
    remote = bits(50, [3, 17, 42])
    seen = set()
    for seed in range(200):
        p = make(50, seed)
        p.add_bitfield(remote)
        seen.add(p.pick(remote, "c1"))
    assert seen == {3, 17, 42}  # uniform over the remote's pieces, never outside them


def test_random_first_ignores_rarity():
    # Piece 0 is rarest, but the very first pick is random, not rarest-first.
    p = make(10)
    p.add_bitfield(bits(10, range(10)))
    p.add_bitfield(bits(10, range(1, 10)))
    picks = set()
    for seed in range(100):
        q = make(10, seed)
        q.availability = list(p.availability)
        picks.add(q.pick(bits(10, range(10)), "c1"))
    assert len(picks) > 1


def test_rarest_first_after_first_piece():
    n = 6
    p = make(n)
    p.mark_held(5)  # no longer the "first piece" phase
    p.add_bitfield(bits(n, [0, 1, 2, 3, 4]))
    p.add_bitfield(bits(n, [0, 1, 3]))
    p.add_bitfield(bits(n, [0, 3]))
    # availability: 0:3, 1:2, 2:1, 3:3, 4:1
    remote = bits(n, range(5))
    first = p.pick(remote, "c1")
    assert first in (2, 4)
    p.start_request(first, "c1")
    second = p.pick(remote, "c1")
    assert {first, second} == {2, 4}
    p.start_request(second, "c1")
    assert p.pick(remote, "c1") == 1
    p.start_request(1, "c1")
    assert p.pick(remote, "c1") in (0, 3)


def test_tie_break_is_deterministic_for_a_seed():
    def sequence(seed):
        p = make(40, seed)
        p.mark_held(39)
        remote = bits(40, range(39))
        p.add_bitfield(remote)
        out = []
        for _ in range(10):
            i = p.pick(remote, "c")
            p.start_request(i, "c")
            out.append(i)
        return out

    assert sequence(1) == sequence(1)
    assert sequence(1) != sequence(2)


def test_excludes_held_in_flight_and_excluded():
    n = 5
    p = make(n)
    remote = bits(n, range(n))
    p.add_bitfield(remote)
    p.mark_held(0)
    p.start_request(1, "other")
    p.exclude(2, "bad-peer")
    picks = set()
    for _ in range(50):
        picks.add(p.pick(remote, "c1", "bad-peer"))
    assert picks <= {3, 4}
    # A different peer may still be asked for piece 2.
    assert any(p.pick(remote, "c2", "good-peer") == 2 for _ in range(50))


def test_exclusion_applies_to_random_first_phase():
    p = make(3)
    remote = bits(3, [0, 1])
    p.add_bitfield(remote)
    p.exclude(0, "bad")
    assert all(p.pick(remote, "c", "bad") == 1 for _ in range(20))


def test_returns_none_when_remote_has_nothing_useful():
    p = make(4)
    p.add_bitfield(bits(4, [0, 1, 2, 3]))
    assert p.pick(bits(4, []), "c1") is None
    p.mark_held(0)
    p.mark_held(1)
    assert p.pick(bits(4, [0, 1]), "c1") is None
    assert not p.is_interesting(bits(4, [0, 1]))
    assert p.is_interesting(bits(4, [2]))
    p.exclude(2, "x")
    assert not p.is_interesting(bits(4, [2]), "x")


def test_no_endgame_while_some_piece_is_free_elsewhere():
    p = make(3)
    p.mark_held(0)
    p.start_request(1, "c-other")
    # Piece 2 is not in flight but this remote lacks it: no duplicate yet.
    assert p.pick(bits(3, [1]), "c1") is None


def test_endgame_duplicates_only_to_a_different_connection():
    p = PiecePicker(4, random.Random(7), endgame_max_copies=3)
    p.mark_held(0)
    p.mark_held(1)
    p.start_request(2, "c1")
    p.start_request(3, "c1")
    p.start_request(3, "c2")
    remote = bits(4, range(4))
    # c1 already has both in flight: nothing to duplicate on c1 itself.
    assert p.pick(remote, "c1") is None
    # c3 gets the piece with the fewest duplicates (2 has one, 3 has two).
    assert p.pick(remote, "c3") == 2
    p.start_request(2, "c3")
    # c2 has 3 already; 2 is in flight on c1 and c3, so c2 duplicates 2.
    assert p.pick(remote, "c2") == 2


def test_endgame_caps_copies_per_piece():
    # Default cap: the original request plus one duplicate, never a third copy.
    p = make(4)
    p.mark_held(0)
    p.mark_held(1)
    p.start_request(2, "c1")
    p.start_request(3, "c1")
    remote = bits(4, range(4))
    assert p.pick(remote, "c2") in (2, 3)
    first = p.pick(remote, "c2")
    p.start_request(first, "c2")
    second = p.pick(remote, "c2")
    assert {first, second} == {2, 3}
    p.start_request(second, "c2")
    assert p.pick(remote, "c3") is None  # both pieces already have two copies
    p.cancel_request(2, "c2")
    assert p.pick(remote, "c3") == 2


def test_endgame_can_be_declined():
    p = make(3)
    p.mark_held(0)
    p.start_request(1, "c1")
    p.start_request(2, "c1")
    remote = bits(3, range(3))
    assert p.pick(remote, "c2", endgame=False) is None
    assert p.pick(remote, "c2") in (1, 2)
    # Normal picks are unaffected by the flag.
    q = make(3)
    q.mark_held(0)
    assert q.pick(remote, "c1", endgame=False) in (1, 2)


def test_endgame_respects_exclusion():
    p = make(2)
    p.mark_held(0)
    p.start_request(1, "c1")
    p.exclude(1, "bad")
    assert p.pick(bits(2, [1]), "c2", "bad") is None
    assert p.pick(bits(2, [1]), "c2", "good") == 1


def test_mark_held_returns_duplicate_connections_and_clears_flight():
    p = make(3)
    p.start_request(1, "a")
    p.start_request(1, "b")
    assert p.mark_held(1) == {"a", "b"}
    assert 1 not in p.in_flight
    assert p.mark_held(1) == set()  # idempotent
    assert p.num_held == 1


def test_cancel_request_returns_piece_to_pool():
    p = make(2)
    p.mark_held(0)
    p.start_request(1, "a")
    assert p.pick(bits(2, [1]), "a") is None
    p.cancel_request(1, "a")
    assert p.pick(bits(2, [1]), "a") == 1
    p.cancel_request(1, "never-requested")  # harmless


def test_availability_updates():
    p = make(4)
    a = bits(4, [0, 1])
    b = bits(4, [1, 2])
    p.add_bitfield(a)
    p.add_bitfield(b)
    assert p.availability == [1, 2, 1, 0]
    p.add_have(3)
    b[3] = True
    assert p.availability == [1, 2, 1, 1]
    p.remove_bitfield(b)
    assert p.availability == [1, 1, 0, 0]
    p.remove_bitfield(b)  # never goes negative
    assert min(p.availability) >= 0


def test_completion():
    p = make(2)
    assert not p.complete
    p.mark_held(0)
    p.mark_held(1)
    assert p.complete
    assert p.pick(bits(2, [0, 1]), "c") is None


def test_full_download_simulation_requests_each_piece_once_before_endgame():
    n = 200
    p = make(n, 3)
    remotes = {c: bits(n, range(n)) for c in ("s1", "s2", "s3")}
    for r in remotes.values():
        p.add_bitfield(r)
    requested = []
    while not p.complete:
        progressed = False
        for c, r in remotes.items():
            i = p.pick(r, c)
            if i is None:
                continue
            progressed = True
            p.start_request(i, c)
            requested.append(i)
            p.mark_held(i)
        assert progressed
    assert sorted(requested) == list(range(n))
