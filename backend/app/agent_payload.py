"""Base model for everything an endpoint agent, directory collector or network
sensor sends to the server.

Agents are upgraded on their own schedule, so a newer agent regularly talks to
an older server. Rejecting an unknown field with a 422 would take the whole
device offline over one optional field, so agent-facing models *ignore* fields
they do not know. They are still noticed: each unknown field path is logged
once per agent version (INFO, path only, never the value, which may hold host
data) so an operator can see that the server is behind its agents.

Console / user-facing request models must NOT use this base: strictness
(``extra="forbid"``) is intentional there. tests/test_agent_payload.py fails if
an agent-facing body model is not an AgentPayload or forbids extras.
"""
from __future__ import annotations

import contextvars
import logging
import re
import time
from typing import Any

from pydantic import BaseModel, ConfigDict, ModelWrapValidatorHandler, model_validator

log = logging.getLogger(__name__)

# `cnapp-agent/1.9.0 (linux; amd64)`, `cnapp-collector/1.9.0 (...)`.
_UA_RE = re.compile(r"^cnapp-[a-z]+/(\S{1,64})")
# The agent version of the request being handled (set by AgentVersionMiddleware).
agent_version: contextvars.ContextVar[str] = contextvars.ContextVar("agent_version", default="unknown")
_depth: contextvars.ContextVar[int] = contextvars.ContextVar("agent_payload_depth", default=0)

LOG_INTERVAL_SECONDS = 24 * 3600
_MAX_REMEMBERED = 2000
_seen: dict[tuple[str, str], float] = {}


def version_from_user_agent(ua: str | None) -> str:
    m = _UA_RE.match(ua or "")
    return m[1] if m else "unknown"


def _walk(obj: Any, path: str, out: list[str]) -> None:
    """Collect the paths of unknown fields below `obj`, and drop them from it."""
    if isinstance(obj, BaseModel):
        extra = obj.__pydantic_extra__
        if extra:
            out.extend(f"{path}.{k}" if path else str(k) for k in extra)
            obj.__pydantic_extra__ = {}  # never stored, never dumped
        for name in type(obj).model_fields:
            _walk(getattr(obj, name, None), f"{path}.{name}" if path else name, out)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            _walk(item, f"{path}[]", out)


def report_unknown(paths: list[str], version: str | None = None, now: float | None = None) -> None:
    """Log each (agent version, field path) once per LOG_INTERVAL_SECONDS. Paths only: never values."""
    version = version or agent_version.get()
    now = time.monotonic() if now is None else now
    for p in dict.fromkeys(paths):
        p = p[:200]
        key = (version, p)
        last = _seen.get(key)
        if last is not None and now - last < LOG_INTERVAL_SECONDS:
            continue
        if len(_seen) >= _MAX_REMEMBERED:
            _seen.clear()
        _seen[key] = now
        log.info("agent %s sent unknown field %s; ignored", version, p)


class AgentPayload(BaseModel):
    """Agent-facing request body: unknown fields are ignored (and reported by name)."""

    model_config = ConfigDict(extra="allow", str_strip_whitespace=True)

    @model_validator(mode="wrap")
    @classmethod
    def _report_unknown_fields(cls, data: Any, handler: ModelWrapValidatorHandler) -> Any:
        depth = _depth.get()
        token = _depth.set(depth + 1)
        try:
            obj = handler(data)
        finally:
            _depth.reset(token)
        if depth == 0:  # outermost model: the whole tree is built, so paths are complete
            found: list[str] = []
            _walk(obj, "", found)
            if found:
                report_unknown(found)
        return obj


class AgentVersionMiddleware:
    """Pure ASGI middleware: remembers the agent version (from User-Agent) for the request."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        path = scope.get("path", "")
        if scope["type"] == "http" and (path.startswith("/api/agent") or path.startswith("/api/collector")):
            ua = next((v.decode("latin-1") for k, v in scope.get("headers", ()) if k == b"user-agent"), None)
            token = agent_version.set(version_from_user_agent(ua))
            try:
                await self.app(scope, receive, send)
            finally:
                agent_version.reset(token)
            return
        await self.app(scope, receive, send)
