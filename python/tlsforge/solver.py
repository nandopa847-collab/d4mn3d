"""Challenge detection and the pluggable solver hook (F1.5).

`tlsforge` speaks HTTP only: it can never run the JavaScript of a Cloudflare
"Just a moment..." interstitial.  What it *can* do is notice that a challenge
was served and hand it to whatever solver you already pay for (a captcha
service, a headless browser elsewhere, a cookie you pasted by hand) and then
retry the request once with the cookies that solver produced.

The hook never fakes a challenge: if the solver returns nothing, the original
challenge response is handed back untouched.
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

# Markers that only appear on a vendor's interstitial, never on real content.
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

# A challenge is served with these codes; 200 only counts when the body itself
# is unmistakable, because plenty of normal 200 pages mention Cloudflare.
_CHALLENGE_STATUSES = frozenset({403, 429, 503})


@dataclass
class Challenge:
    """Everything a solver may need about the challenge it must clear."""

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
    """What a solver hands back: cookies to install and headers to send."""

    cookies: Dict[str, str] = field(default_factory=dict)
    headers: Dict[str, str] = field(default_factory=dict)

    def __bool__(self) -> bool:
        return bool(self.cookies or self.headers)


@runtime_checkable
class Solver(Protocol):
    """An object (or callable) that can turn a :class:`Challenge` into a
    :class:`Solution`.

    A plain callable is also accepted: ``solver(challenge)``.
    """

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
    """Return a :class:`Challenge` when `response` looks like an interstitial.

    `response` is a :class:`tlsforge.models.Response`; the body must already be
    buffered, which the Session guarantees before calling this.
    """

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
    """Accept the shapes people actually have on hand.

    - ``Solution``                  → as-is
    - ``{"cookies": {...}, "headers": {...}}``
    - ``{name: value}``             → cookies
    - ``"a=1; b=2"``                → Cookie header turned into cookies
    - ``None`` / empty              → give up
    """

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
