"""How sure a vulnerability match is ("Confidence" on the Vulnerabilities page, docs/VULNERABILITIES.md).

* confirmed: the exact installed version was read from the device or the cloud account (endpoint agent inventory,
  Linux packages from the agent or the runtime sensor, cloud scan, collector / network scan firmware, an operating
  system build, an end-of-life runtime read from the cloud configuration).
* banner: the version is what a network service announces (the external attack-surface scan, source "external").
  Linux vendors often fix a flaw without changing that number.
* inferred: matched on the product name with no reliable version.

The label never changes the risk score."""
from __future__ import annotations

import zlib

CONFIRMED, BANNER, INFERRED = "confirmed", "banner", "inferred"
CONFIDENCES = (CONFIRMED, BANNER, INFERRED)
_UNKNOWN_VERSIONS = {"", "-", "*", "unknown", "n/a", "none", "?"}


def from_version(version: str | None) -> str:
    """confirmed when a version was read, inferred when there is none to trust."""
    return CONFIRMED if (version or "").strip().lower() not in _UNKNOWN_VERSIONS else INFERRED


def for_source(source: str, version: str | None = None) -> str:
    """The confidence of a row by where it came from (the migration backfill and rows written outside the matcher).
    "simulated" is demo data: callers give it a realistic mix (`demo_mix`)."""
    if source == "external":
        return BANNER
    return from_version(version)


def demo_mix(key: str) -> str:
    """A stable, realistic mix for demo data: about 6 in 10 confirmed, 3 in 10 from a banner, 1 in 10 inferred."""
    n = zlib.crc32(key.encode()) % 10
    return CONFIRMED if n < 6 else BANNER if n < 9 else INFERRED
