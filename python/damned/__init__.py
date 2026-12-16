"""damned — HTTP client with real browser impersonation.

Example::

    from damned import Session

    with Session(impersonate="chrome_155") as s:
        r = s.get("https://tls.peet.ws/api/all")
        print(r.status_code, r.http_version, r.conn_info)
        print(r.json())

The native engine (``libdamned.so`` on Linux, ``libdamned.dylib`` on macOS,
``damned.dll`` on Windows) is loaded lazily on the first session.
"""

from __future__ import annotations

from .async_session import AsyncSession
from .diagnose import Diagnosis, available_baselines
from . import requests as requests  # noqa: A004  (curl_cffi-style facade)
from .exceptions import (
    HTTPError,
    DamnedCancelled,
    DamnedConnectError,
    DamnedError,
    DamnedProxyError,
    DamnedRedirectError,
    DamnedTimeout,
    DamnedTLSError,
)
from .models import CaseInsensitiveHeaders, Response
from .session import CookieJar, Session
from .solver import CallableSolver, Challenge, Solution, Solver

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "Session",
    "AsyncSession",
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
]
