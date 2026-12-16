"""HTTP client with browser TLS/HTTP fingerprint impersonation.

    from damned import Session

    with Session() as s:
        r = s.get("https://example.com")
"""

from __future__ import annotations

from .async_session import AsyncSession
from .diagnose import Diagnosis, available_baselines
from . import requests as requests  # noqa: A004
from .exceptions import (
    HTTPError,
    DamnedCancelled,
    DamnedConnectError,
    DamnedError,
    DamnedProxyError,
    DamnedRedirectError,
    DamnedTimeout,
    DamnedTLSError,
    WebSocketClosed,
)
from .models import CaseInsensitiveHeaders, Response
from .session import CookieJar, Session
from .solver import CallableSolver, Challenge, Solution, Solver
from .websocket import (
    OP_BINARY,
    OP_CLOSE,
    OP_CONT,
    OP_PING,
    OP_PONG,
    OP_TEXT,
    AsyncWebSocket,
    WebSocket,
)

__version__ = "0.1.1"

__all__ = [
    "__version__",
    "Session",
    "AsyncSession",
    "WebSocket",
    "AsyncWebSocket",
    "WebSocketClosed",
    "Response",
    "requests",
    "CaseInsensitiveHeaders",
    "CookieJar",
    "Diagnosis",
    "available_baselines",
    "Challenge",
    "Solution",
    "Solver",
    "CallableSolver",
    "DamnedError",
    "DamnedTimeout",
    "DamnedConnectError",
    "DamnedTLSError",
    "DamnedProxyError",
    "DamnedRedirectError",
    "DamnedCancelled",
    "HTTPError",
    "OP_CONT",
    "OP_TEXT",
    "OP_BINARY",
    "OP_CLOSE",
    "OP_PING",
    "OP_PONG",
]
