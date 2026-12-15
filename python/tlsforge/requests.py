"""curl_cffi-style module API.

``from tlsforge import requests`` gives the same shape people already use with
``curl_cffi`` and ``requests``: one-shot helpers plus the ``Session`` class.

    from tlsforge import requests

    r = requests.get("https://tls.peet.ws/api/all", impersonate="chrome")
    print(r.json()["tls"]["ja3_hash"])

Each one-shot call opens and closes its own session, exactly like
``requests.api``; pass a ``Session`` when you want to reuse connections.
"""

from __future__ import annotations

from typing import Any, Optional

from .async_session import AsyncSession
from .models import CaseInsensitiveHeaders, Response
from .session import CookieJar, Session

__all__ = [
    "Session",
    "AsyncSession",
    "Response",
    "CaseInsensitiveHeaders",
    "CookieJar",
    "request",
    "get",
    "post",
    "put",
    "patch",
    "delete",
    "head",
    "options",
]

DEFAULT_IMPERSONATE = "chrome"


def request(
    method: str,
    url: str,
    *,
    impersonate: Optional[str] = None,
    proxy: Optional[Any] = None,
    proxies: Any = None,
    timeout: Any = 30.0,
    verify: Any = True,
    headers: Any = None,
    http_version: str = "auto",
    default_headers: bool = True,
    **kwargs: Any,
) -> Response:
    """One request in its own session; ``impersonate`` picks the browser."""

    with Session(
        impersonate=impersonate or DEFAULT_IMPERSONATE,
        proxy=proxy,
        proxies=proxies,
        timeout=timeout,
        verify=verify,
        headers=headers,
        http_version=http_version,
        default_headers=default_headers,
    ) as session:
        return session.request(method, url, **kwargs)


def get(url: str, **kwargs: Any) -> Response:
    return request("GET", url, **kwargs)


def post(url: str, **kwargs: Any) -> Response:
    return request("POST", url, **kwargs)


def put(url: str, **kwargs: Any) -> Response:
    return request("PUT", url, **kwargs)


def patch(url: str, **kwargs: Any) -> Response:
    return request("PATCH", url, **kwargs)


def delete(url: str, **kwargs: Any) -> Response:
    return request("DELETE", url, **kwargs)


def head(url: str, **kwargs: Any) -> Response:
    return request("HEAD", url, **kwargs)


def options(url: str, **kwargs: Any) -> Response:
    return request("OPTIONS", url, **kwargs)
