"""Challenge detection and the optional solver hook.

The client does not run JavaScript. When a challenge page is detected it is
passed to the solver, and the request is retried once with the returned
cookies/headers. If the solver returns nothing the original response is kept.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Mapping, Optional, Protocol, runtime_checkable

__all__ = [
    "Challenge",
    "Solution",
    "Solver",
    "CallableSolver",
    "as_solver",
    "detect_challenge",
]

_CHALLENGE_MARKERS: Dict[str, tuple] = {
    "cloudflare": (
        b"just a moment",
        b"challenge-platform",
        b"cf_chl_opt",
        b"/cdn-cgi/challenge-platform/",
        b"cf-chl-",
    ),
    "akamai": (b"reference&#32;#", b"reference #", b"_abck"),
    "datadome": (b"datadome", b"captcha-delivery"),
    "perimeterx": (b"_pxcaptcha", b"px-captcha", b"perimeterx"),
    "incapsula": (b"_incapsula_resource", b"incapsula incident id"),
    "kasada": (b"kpsdk", b"kasada"),
}

_CHALLENGE_STATUSES = frozenset({403, 429, 503})


@dataclass
class Challenge:
    """Challenge response passed to a solver."""

    url: str
    status_code: int
    headers: Any
    body: bytes
    kind: str

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def __repr__(self) -> str:
        return f"<Challenge {self.kind} {self.status_code} {self.url}>"


@dataclass
class Solution:
    """Cookies and headers returned by a solver."""

    cookies: Dict[str, str] = field(default_factory=dict)
    headers: Dict[str, str] = field(default_factory=dict)

    def __bool__(self) -> bool:
        return bool(self.cookies or self.headers)


@runtime_checkable
class Solver(Protocol):
    """Turns a :class:`Challenge` into a :class:`Solution`."""

    def solve(self, challenge: Challenge) -> Optional[Any]:  # pragma: no cover
        ...


class CallableSolver:
    """Adapts ``solver(challenge)`` to the :class:`Solver` interface."""

    def __init__(self, fn: Any) -> None:
        if not callable(fn):
            raise TypeError("solver must be callable or expose .solve(challenge)")
        self._fn = fn

    def solve(self, challenge: Challenge) -> Optional[Any]:
        return self._fn(challenge)


def as_solver(value: Any) -> Optional[Solver]:
    """Normalise the ``solver=`` argument of a Session."""

    if value is None:
        return None
    if isinstance(value, (CallableSolver,)):
        return value
    solve = getattr(value, "solve", None)
    if callable(solve):
        return value
    if callable(value):
        return CallableSolver(value)
    raise TypeError("solver must be callable or expose .solve(challenge)")


def detect_challenge(response: Any) -> Optional[Challenge]:
    """Return a Challenge if the buffered response looks like a challenge page."""

    status = int(getattr(response, "status_code", 0))
    headers = getattr(response, "headers", None)
    body = getattr(response, "content", b"") or b""
    if not body:
        return None

    header = headers.get if headers is not None else (lambda *_: None)

    # Cloudflare marks mitigated responses explicitly, whatever the status.
    if header("cf-mitigated") is not None:
        return Challenge(response.url, status, headers, body, "cloudflare")

    lowered = body[:8192].lower()
    for kind, markers in _CHALLENGE_MARKERS.items():
        if not any(marker in lowered for marker in markers):
            continue
        if status in _CHALLENGE_STATUSES:
            return Challenge(response.url, status, headers, body, kind)
        # A 200 that still carries the challenge script is a challenge too.
        if status == 200 and (
            b"/cdn-cgi/challenge-platform/" in lowered or b"cf_chl_opt" in lowered
        ):
            return Challenge(response.url, status, headers, body, "cloudflare")

    return None


def normalize_solution(raw: Any) -> Optional[Solution]:
    """Convert solver output into a Solution (or None)."""

    if raw is None:
        return None
    if isinstance(raw, Solution):
        return raw if raw else None

    if isinstance(raw, str):
        cookies: Dict[str, str] = {}
        for part in raw.split(";"):
            name, sep, value = part.partition("=")
            name = name.strip()
            if sep and name:
                cookies[name] = value.strip()
        return Solution(cookies=cookies) if cookies else None

    if isinstance(raw, Mapping):
        if "cookies" in raw or "headers" in raw:
            cookies = raw.get("cookies") or {}
            headers = raw.get("headers") or {}
            if not isinstance(cookies, Mapping) or not isinstance(headers, Mapping):
                raise TypeError("solution cookies/headers must be mappings")
            solution = Solution(
                cookies={str(k): str(v) for k, v in cookies.items()},
                headers={str(k): str(v) for k, v in headers.items()},
            )
            return solution if solution else None
        solution = Solution(cookies={str(k): str(v) for k, v in raw.items()})
        return solution if solution else None

    raise TypeError(
        "solver must return Solution, a mapping, a cookie string, or None"
    )
