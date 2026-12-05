"""Building, checking, merging and writing a catalog make millions of long-lived objects
(dicts, lists, strings) and next to no reference cycles. Python's cycle collector still
walks every one of them each time enough new objects have been made: at 300,000 objects it
ran 21 full passes in one build, freed nothing, and took 15 of 74 seconds. These steps run
with it paused; it is back as before when they end, nested or not, and on errors too."""

from __future__ import annotations

import functools
import gc
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any, TypeVar

F = TypeVar("F", bound=Callable[..., Any])


@contextmanager
def few_collections() -> Iterator[None]:
    """Pause the cycle collector (reference counting still frees everything else)."""
    was = gc.isenabled()
    gc.disable()
    try:
        yield
    finally:
        if was:
            gc.enable()


def bulk(fn: F) -> F:
    """Run ``fn`` with the cycle collector paused."""

    @functools.wraps(fn)
    def run(*args: Any, **kwargs: Any) -> Any:
        with few_collections():
            return fn(*args, **kwargs)

    return run  # type: ignore[return-value]
