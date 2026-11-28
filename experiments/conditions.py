"""Experiment conditions E1, E2, E3 (spec Section 10.1).

Each condition is a plain dict with the keys
``exp, cond_id, n, delay_ms, loss_pct, x_value, x_label``.
``delay_ms`` is the one-way netem delay on each transit interface, so the
round-trip time added by the transit link is ``2 * delay_ms``.
"""
import hashlib
from typing import Dict, List

MODES = ["cs", "p2p"]
EXPERIMENTS = ["E1", "E2", "E3"]


def _cond(exp, cond_id, n, delay_ms, loss_pct, x_value, x_label):
    # type: (str, str, int, int, float, float, str) -> Dict
    return {
        "exp": exp,
        "cond_id": cond_id,
        "n": n,
        "delay_ms": delay_ms,
        "loss_pct": loss_pct,
        "x_value": x_value,
        "x_label": x_label,
    }


def _build_table():
    # type: () -> Dict[str, List[Dict]]
    e1 = [_cond("E1", "N%d" % n, n, 0, 0, n, "N") for n in (2, 4, 8, 16)]
    e2 = [_cond("E2", "loss%d" % p, 8, 10, p, p, "loss_pct") for p in (0, 2, 5)]
    e3 = [_cond("E3", "rtt%d" % (2 * d), 8, d, 0, 2 * d, "rtt_ms") for d in (10, 50, 100)]
    return {"E1": e1, "E2": e2, "E3": e3}


_TABLE = _build_table()


def get_conditions(exp):
    # type: (str) -> List[Dict]
    """Conditions for "E1", "E2", "E3" or "all" (in that order). Returns fresh copies."""
    if exp == "all":
        names = EXPERIMENTS
    elif exp in _TABLE:
        names = [exp]
    else:
        raise ValueError("unknown experiment %r (expected one of %s or 'all')" % (exp, EXPERIMENTS))
    return [dict(c) for name in names for c in _TABLE[name]]


def get_condition(exp, cond_id):
    # type: (str, str) -> Dict
    """The single condition ``cond_id`` of experiment ``exp``; ValueError if unknown."""
    for cond in get_conditions(exp):
        if cond["cond_id"] == cond_id:
            return cond
    raise ValueError("unknown condition %r for experiment %r" % (cond_id, exp))


def condition_order(exp, cond_id):
    # type: (str, str) -> int
    """Position of a condition inside its experiment (for sorting); unknown ids sort last."""
    for i, cond in enumerate(_TABLE.get(exp, [])):
        if cond["cond_id"] == cond_id:
            return i
    return len(_TABLE.get(exp, []))


def rng_seed_for(exp, cond_id, mode, run):
    # type: (str, str, str, int) -> int
    """Stable per-run seed: sha256 of "exp/cond_id/mode/run" as an int, mod 2**31."""
    key = "%s/%s/%s/%d" % (exp, cond_id, mode, int(run))
    return int(hashlib.sha256(key.encode("utf-8")).hexdigest(), 16) % (2 ** 31)
