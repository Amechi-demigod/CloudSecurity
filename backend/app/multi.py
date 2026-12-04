"""Multi-value filters for list endpoints: `?type=a,b` and / or `?type=a&type=b` (a single value works as before).

Declare the parameter as `list[str] | None = Query(None)` and pass it through `multi()`; SQL then uses `matches()`
(`=` for one value, `IN` for several)."""
from __future__ import annotations

from collections.abc import Iterable

from fastapi import HTTPException


def multi(values: Iterable[str] | str | None, allowed: Iterable[str] | None = None, name: str = "value") -> list[str]:
    """The distinct, non-empty values of a repeated and / or comma-separated parameter, in order.
    `allowed`: a value outside it is a 422 (the same rule a `pattern=` gives a single-value parameter)."""
    if isinstance(values, str):
        values = [values]
    out: list[str] = []
    for raw in values or []:
        for part in raw.split(","):
            part = part.strip()
            if part and part not in out:
                out.append(part)
    if allowed is not None:
        ok = set(allowed)
        bad = [v for v in out if v not in ok]
        if bad:
            raise HTTPException(422, f"{name}: unknown value {', '.join(bad)}; use {', '.join(sorted(ok))}")
    return out


def matches(column, values: list[str]):
    """SQL condition: the column equals the one value, or is one of several."""
    return column == values[0] if len(values) == 1 else column.in_(values)
