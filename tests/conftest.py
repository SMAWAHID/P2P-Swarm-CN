"""Shared pytest setup: repo root on sys.path plus small file fixtures."""
import os
import sys

import pytest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)


@pytest.fixture
def repo_root():
    """Absolute path of the repository root."""
    return REPO_ROOT


@pytest.fixture
def make_file(tmp_path):
    """Factory: make_file(size, name="data.bin") writes size random bytes, returns the path."""
    def _make(size, name="data.bin"):
        path = tmp_path / name
        with open(str(path), "wb") as f:
            remaining = size
            while remaining:
                chunk = os.urandom(min(remaining, 1 << 20))
                f.write(chunk)
                remaining -= len(chunk)
        return str(path)
    return _make
