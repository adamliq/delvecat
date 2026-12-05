"""The cycle collector is paused while a catalog is built, checked or written, and is back
as it was afterwards: nested, after errors, and left off where it was off."""

from __future__ import annotations

import gc

import pytest

from delvecat_ingest.bulk import bulk, few_collections


def test_paused_inside_and_restored_after_nesting_and_errors():
    assert gc.isenabled()

    @bulk
    def inner() -> bool:
        return gc.isenabled()

    @bulk
    def outer() -> tuple[bool, bool]:
        seen = inner()
        return seen, gc.isenabled()  # still paused after the inner step

    assert outer() == (False, False)
    assert gc.isenabled()

    @bulk
    def fails() -> None:
        raise ValueError("x")

    with pytest.raises(ValueError):
        fails()
    assert gc.isenabled()


def test_left_off_where_it_was_off():
    gc.disable()
    try:
        with few_collections():
            assert not gc.isenabled()
        assert not gc.isenabled()
    finally:
        gc.enable()
