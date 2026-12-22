"""Tell a response that follows the input from one that changes by itself."""

from __future__ import annotations

from collections.abc import Awaitable, Callable

# No regular pattern (A B A B, every third request...) fits this order.
_ORDER = (False, True, True, False, False, True, False, True, True, False)


async def follows_input(holds: Callable[[], Awaitable[bool]], fails: Callable[[], Awaitable[bool]]) -> bool:
    """Repeat a suspicious pair of requests in an irregular order.

    *holds* sends the payload that should change the answer and *fails* its
    counterpart; each returns whether the answer was the expected one. Pages
    served by two backends in turn, random content, rate limits and sporadic
    errors pass a single comparison easily, but not all of these.
    """
    for first in _ORDER:
        if not await (holds if first else fails)():
            return False
    return True
