"""Experiment condition table (spec Section 10.1) and per-run seeds."""
import hashlib

import pytest

from experiments.conditions import MODES, get_condition, get_conditions, rng_seed_for

KEYS = {"exp", "cond_id", "n", "delay_ms", "loss_pct", "x_value", "x_label"}


def test_modes():
    assert MODES == ["cs", "p2p"]


def test_condition_counts():
    assert len(get_conditions("E1")) == 4
    assert len(get_conditions("E2")) == 3
    assert len(get_conditions("E3")) == 3
    assert [c["exp"] for c in get_conditions("all")] == ["E1"] * 4 + ["E2"] * 3 + ["E3"] * 3


def test_every_condition_has_the_contract_keys():
    for cond in get_conditions("all"):
        assert set(cond) == KEYS


def test_e1_scaling():
    conds = get_conditions("E1")
    assert [c["cond_id"] for c in conds] == ["N2", "N4", "N8", "N16"]
    assert [c["n"] for c in conds] == [2, 4, 8, 16]
    assert [c["x_value"] for c in conds] == [2, 4, 8, 16]
    assert all(c["delay_ms"] == 0 and c["loss_pct"] == 0 and c["x_label"] == "N" for c in conds)


def test_e2_loss():
    conds = get_conditions("E2")
    assert [c["cond_id"] for c in conds] == ["loss0", "loss2", "loss5"]
    assert [c["loss_pct"] for c in conds] == [0, 2, 5]
    assert [c["x_value"] for c in conds] == [0, 2, 5]
    assert all(c["n"] == 8 and c["delay_ms"] == 10 for c in conds)


def test_e3_delay():
    conds = get_conditions("E3")
    assert [c["cond_id"] for c in conds] == ["rtt20", "rtt100", "rtt200"]
    assert [c["delay_ms"] for c in conds] == [10, 50, 100]
    assert [c["x_value"] for c in conds] == [20, 100, 200]
    assert all(c["n"] == 8 and c["loss_pct"] == 0 for c in conds)


def test_returned_dicts_are_copies():
    get_conditions("E1")[0]["n"] = 99
    assert get_conditions("E1")[0]["n"] == 2


def test_get_condition():
    assert get_condition("E3", "rtt100")["delay_ms"] == 50
    with pytest.raises(ValueError):
        get_condition("E1", "N3")
    with pytest.raises(ValueError):
        get_conditions("E4")


def test_rng_seed_is_sha256_of_joined_key():
    expected = int(hashlib.sha256(b"E1/N16/p2p/2").hexdigest(), 16) % (2 ** 31)
    assert rng_seed_for("E1", "N16", "p2p", 2) == expected


def test_rng_seeds_stable_in_range_and_distinct():
    seeds = {}
    for cond in get_conditions("all"):
        for mode in MODES:
            for run in (1, 2, 3):
                seed = rng_seed_for(cond["exp"], cond["cond_id"], mode, run)
                assert seed == rng_seed_for(cond["exp"], cond["cond_id"], mode, run)
                assert 0 <= seed < 2 ** 31
                seeds[(cond["cond_id"], mode, run)] = seed
    assert len(seeds) == 60
    assert len(set(seeds.values())) == 60
