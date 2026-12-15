"""Unit tests for the browser-grade cookie jar (no native library needed)."""

from __future__ import annotations

import time

import pytest

from tlsforge.cookies import (
    CookieJar,
    parse_cookie_date,
    parse_set_cookie,
)
from tlsforge.models import Response


def _set(jar: CookieJar, header: str, url: str = "https://example.com/") -> bool:
    return jar.set_from_set_cookie(header, url)


# ---------------------------------------------------------------------------
# Set-Cookie parsing
# ---------------------------------------------------------------------------
def test_parser_handles_awkward_values() -> None:
    cases = {
        "token=abc=def==; Path=/": ("token", "abc=def=="),
        'q="a b c"; Path=/': ("q", '"a b c"'),
        "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig; Path=/": (
            "jwt",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig",
        ),
        "weird=a|b%20c:d,e[f]; Path=/": ("weird", "a|b%20c:d,e[f]"),
        "empty=; Path=/": ("empty", ""),
        "a=1; Path=/; HttpOnly; Secure; SameSite=None": ("a", "1"),
    }
    for header, expected in cases.items():
        parsed = parse_set_cookie(header)
        assert parsed is not None, header
        assert (parsed.name, parsed.value) == expected, header


def test_parser_rejects_garbage_but_keeps_valid_part() -> None:
    assert parse_set_cookie("") is None
    assert parse_set_cookie("no-equals-sign") is None
    assert parse_set_cookie("=value") is None
    assert parse_set_cookie("bad name=1") is None
    # CR/LF injection is defused, not crashed on.
    parsed = parse_set_cookie("a=1\r\nX-Evil: 1; Path=/")
    assert parsed is not None and parsed.name == "a"


def test_parser_attributes_are_case_insensitive() -> None:
    parsed = parse_set_cookie(
        "sid=1; PATH=/app; DOMAIN=.Example.COM; HTTPONLY; SECURE; "
        "SAMESITE=Lax; Max-Age=60; Expires=Wed, 21 Oct 2099 07:28:00 GMT"
    )
    assert parsed is not None
    assert parsed.path == "/app"
    assert parsed.domain == "example.com"
    assert parsed.http_only and parsed.secure
    assert parsed.same_site == "lax"
    assert parsed.max_age == 60
    assert parsed.expires is not None


@pytest.mark.parametrize(
    "text,expected",
    [
        ("Wed, 21 Oct 2015 07:28:00 GMT", 1445412480.0),
        ("Thu, 01-Jan-1970 00:00:00 GMT", 0.0),
        ("Sunday, 06-Nov-94 08:49:37 GMT", 784111777.0),
        ("Sun Nov  6 08:49:37 1994", 784111777.0),
        ("Wed, 21 Oct 2015 07:28:00", 1445412480.0),
    ],
)
def test_cookie_date_formats(text: str, expected: float) -> None:
    assert parse_cookie_date(text) == expected


# ---------------------------------------------------------------------------
# scoping: domain, path, secure
# ---------------------------------------------------------------------------
def test_host_only_cookie_is_not_shared_with_subdomains_or_parent() -> None:
    jar = CookieJar()
    _set(jar, "a=1; Path=/", "https://sub.example.com/")

    assert jar.header_for("https://sub.example.com/x") == "a=1"
    assert jar.header_for("https://example.com/") == ""
    assert jar.header_for("https://other.sub.example.com/") == ""


def test_domain_cookie_matches_subdomains_and_rejects_foreign_domains() -> None:
    jar = CookieJar()
    assert _set(jar, "a=1; Domain=example.com; Path=/", "https://sub.example.com/")
    assert jar.header_for("https://example.com/") == "a=1"
    assert jar.header_for("https://api.example.com/") == "a=1"
    assert jar.header_for("https://notexample.com/") == ""

    # A server cannot set a cookie for a domain it does not belong to.
    assert not _set(jar, "b=2; Domain=other.com; Path=/", "https://sub.example.com/")
    assert "b" not in jar


def test_public_suffix_cookies_are_rejected() -> None:
    jar = CookieJar()
    assert not _set(jar, "x=1; Domain=com; Path=/", "https://example.com/")
    assert not _set(jar, "x=1; Domain=co.uk; Path=/", "https://site.co.uk/")
    assert not _set(jar, "x=1; Domain=github.io; Path=/", "https://user.github.io/")
    # ...but the host itself may still set a host-only cookie.
    assert _set(jar, "ok=1; Path=/", "https://user.github.io/")
    assert jar.header_for("https://user.github.io/") == "ok=1"
    assert jar.header_for("https://other.github.io/") == ""


def test_ip_hosts_ignore_domain_attribute() -> None:
    jar = CookieJar()
    assert _set(jar, "a=1; Domain=127.0.0.1; Path=/", "http://127.0.0.1:8000/")
    assert jar.header_for("http://127.0.0.1:8000/x") == "a=1"
    assert not _set(jar, "b=2; Domain=example.com; Path=/", "http://127.0.0.1:8000/")


def test_default_path_and_path_matching() -> None:
    jar = CookieJar()
    _set(jar, "root=1", "https://example.com/")
    _set(jar, "section=2", "https://example.com/a/b/c")
    _set(jar, "dir=3", "https://example.com/a/b/")

    assert jar.get_dict() == {"root": "1", "section": "2", "dir": "3"}
    records = {c["name"]: c["path"] for c in jar.to_list()}
    assert records == {"root": "/", "section": "/a/b", "dir": "/a/b"}

    assert jar.header_for("https://example.com/a/b/next") == "section=2; dir=3; root=1"
    assert jar.header_for("https://example.com/a") == "root=1"
    # /a/b must not match /a/bc
    assert jar.header_for("https://example.com/a/bc") == "root=1"


def test_secure_cookies() -> None:
    jar = CookieJar()
    # A browser refuses to create a Secure cookie from an insecure origin...
    assert not _set(jar, "s=1; Secure; Path=/", "http://example.com/")
    assert jar.header_for("https://example.com/") == ""
    # ...except on localhost, which is a trustworthy origin.
    assert _set(jar, "local=1; Secure; Path=/", "http://127.0.0.1:8000/")
    assert jar.header_for("http://127.0.0.1:8000/") == "local=1"

    assert _set(jar, "s=1; Secure; Path=/", "https://example.com/")
    assert jar.header_for("https://example.com/") == "s=1"
    assert jar.header_for("http://example.com/") == ""


def test_cookie_prefixes() -> None:
    jar = CookieJar()
    # __Secure- requires Secure and a secure origin.
    assert not _set(jar, "__Secure-a=1; Path=/", "https://example.com/")
    assert _set(jar, "__Secure-b=2; Secure; Path=/", "https://example.com/")
    # __Host- requires Secure, Path=/ and no Domain.
    assert not _set(jar, "__Host-c=3; Secure; Path=/app", "https://example.com/")
    assert not _set(
        jar, "__Host-d=4; Secure; Path=/; Domain=example.com", "https://example.com/"
    )
    assert _set(jar, "__Host-e=5; Secure; Path=/", "https://example.com/")
    assert jar.header_for("https://example.com/") == "__Secure-b=2; __Host-e=5"
    assert "c" not in jar and "d" not in jar


# ---------------------------------------------------------------------------
# lifetime: expires, max-age, deletion
# ---------------------------------------------------------------------------
def test_max_age_zero_and_past_expires_delete() -> None:
    jar = CookieJar()
    _set(jar, "sid=1; Path=/", "https://example.com/")
    _set(jar, "theme=dark; Path=/", "https://example.com/")
    assert jar.header_for("https://example.com/") == "sid=1; theme=dark"

    assert _set(jar, "sid=; Path=/; Max-Age=0", "https://example.com/")
    assert jar.header_for("https://example.com/") == "theme=dark"

    # Deletion only removes the exact (name, path) pair.
    _set(jar, "deep=1; Path=/app", "https://example.com/")
    _set(jar, "deep=; Path=/app; Expires=Thu, 01 Jan 1970 00:00:00 GMT", "https://example.com/")
    assert jar.get("deep") is None


def test_max_age_overrides_expires() -> None:
    jar = CookieJar()
    _set(
        jar,
        "a=1; Max-Age=3600; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/",
        "https://example.com/",
    )
    assert jar.header_for("https://example.com/") == "a=1"

    _set(
        jar,
        "b=2; Max-Age=0; Expires=Wed, 21 Oct 2099 07:28:00 GMT; Path=/",
        "https://example.com/",
    )
    assert "b" not in jar


def test_expired_cookies_are_not_sent() -> None:
    jar = CookieJar()
    _set(jar, "soon=1; Max-Age=1; Path=/", "https://example.com/")
    assert jar.header_for("https://example.com/") == "soon=1"
    for record in jar._cookies:
        record["expires"] = time.time() - 1
    assert jar.header_for("https://example.com/") == ""
    assert len(jar) == 0


# ---------------------------------------------------------------------------
# ordering, replacement, limits
# ---------------------------------------------------------------------------
def test_replacement_keeps_creation_order() -> None:
    jar = CookieJar()
    _set(jar, "a=1; Path=/", "https://example.com/")
    _set(jar, "b=2; Path=/", "https://example.com/")
    _set(jar, "a=9; Path=/", "https://example.com/")
    assert jar.header_for("https://example.com/") == "a=9; b=2"
    assert len(jar) == 2


def test_same_name_on_two_paths_both_sent_deepest_first() -> None:
    jar = CookieJar()
    _set(jar, "id=root; Path=/", "https://example.com/")
    _set(jar, "id=deep; Path=/app", "https://example.com/")
    assert jar.header_for("https://example.com/app/x") == "id=deep; id=root"
    assert jar.header_for("https://example.com/") == "id=root"


def test_limits_evict_least_recently_used() -> None:
    jar = CookieJar(max_cookies=10, max_per_domain=2)
    _set(jar, "a=1; Path=/", "https://example.com/")
    _set(jar, "b=2; Path=/", "https://example.com/")
    jar.header_for("https://example.com/")  # touches both; a still has the older seq
    _set(jar, "c=3; Path=/", "https://example.com/")
    # On a tie the oldest creation (a) goes first; touching again saves b next.
    assert set(jar) == {"b", "c"}
    jar.header_for("https://example.com/")
    _set(jar, "d=4; Path=/", "https://example.com/")
    assert set(jar) == {"c", "d"}


# ---------------------------------------------------------------------------
# programmatic API
# ---------------------------------------------------------------------------
def test_programmatic_set_and_management() -> None:
    jar = CookieJar()
    jar.set("host", "1", domain="example.com")
    jar.set("domain", "2", domain=".example.com")
    jar.set("global", "3")
    jar["bracket"] = "4"

    assert jar.header_for("https://example.com/") == "host=1; domain=2; global=3; bracket=4"
    assert jar.header_for("https://api.example.com/") == "domain=2; global=3; bracket=4"

    assert jar.get("host") == "1"
    assert jar.get("nope", "fallback") == "fallback"
    assert jar.get_dict(path="/") == {
        "host": "1", "domain": "2", "global": "3", "bracket": "4"
    }
    assert "host" in jar and "nope" not in jar
    assert len(jar) == 4
    assert list(jar) == ["host", "domain", "global", "bracket"]

    jar.delete("host")
    assert "host" not in jar
    jar.clear("example.com")
    assert set(jar) == {"global", "bracket"}
    jar.clear()
    assert not jar
    with pytest.raises(KeyError):
        jar["missing"]


def test_update_from_dict_and_jar() -> None:
    jar = CookieJar()
    jar.update({"a": "1", "b": "2"})
    assert jar.get_dict() == {"a": "1", "b": "2"}

    other = CookieJar()
    other.set("c", "3", domain="example.com")
    jar.update(other)
    assert jar.get("c") == "3"


# ---------------------------------------------------------------------------
# Response.cookies and multiple Set-Cookie headers
# ---------------------------------------------------------------------------
def test_response_cookies_parses_every_header_with_tricky_values() -> None:
    response = Response(
        200,
        [
            ("set-cookie", "a=1; Path=/"),
            ("set-cookie", 'q="x y"; HttpOnly'),
            ("set-cookie", "jwt=a=b==; Secure"),
            ("set-cookie", "invalid"),
        ],
        b"",
        "https://example.com/",
        "HTTP/2.0",
    )
    assert response.cookies == {"a": "1", "q": '"x y"', "jwt": "a=b=="}


def test_multiple_set_cookie_headers_all_land_in_the_jar() -> None:
    jar = CookieJar()
    headers = [
        "a=1; Path=/",
        'q="x y"; Path=/app',
        "jwt=a=b==; Path=/",
    ]
    for header in headers:
        assert _set(jar, header, "https://example.com/app")
    assert jar.get_dict() == {"a": "1", "q": '"x y"', "jwt": "a=b=="}
    assert jar.header_for("https://example.com/app/page") == 'q="x y"; a=1; jwt=a=b=='


# ---------------------------------------------------------------------------
# Netscape cookies.txt persistence
# ---------------------------------------------------------------------------
def test_save_and_load_netscape_cookies(tmp_path) -> None:
    import time

    jar = CookieJar()
    jar.set("host", "1", domain="example.com")
    jar.set(
        "dom",
        "2",
        domain=".example.com",
        path="/app",
        secure=True,
        http_only=True,
        expires=time.time() + 3600,
    )
    jar.set("other", "3", domain="other.test", path="/")
    out = tmp_path / "sub" / "cookies.txt"
    jar.save(out)

    text = out.read_text(encoding="utf-8")
    assert text.startswith("# Netscape HTTP Cookie File\n")
    assert "#HttpOnly_.example.com\tTRUE\t/app\tTRUE\t" in text
    assert "example.com\tFALSE\t/\tFALSE\t0\thost\t1" in text
    assert "other.test\tFALSE\t/\tFALSE\t0\tother\t3" in text

    loaded = CookieJar()
    assert loaded.load(out) == 3

    # Host-only cookie goes to the exact host, not subdomains; domain cookie
    # goes to subdomains and keeps Secure/HttpOnly/expiry.
    assert "host=1" in loaded.header_for("https://example.com/")
    assert "host=1" not in loaded.header_for("https://sub.example.com/")
    assert "dom=2" in loaded.header_for("https://sub.example.com/app/page")
    assert "dom=2" not in loaded.header_for("http://sub.example.com/app/page")
    record = next(c for c in loaded.to_list() if c["name"] == "dom")
    assert record["host_only"] is False
    assert record["secure"] is True and record["http_only"] is True
    assert record["expires"] and record["expires"] > time.time()

    # replace=True swaps the jar contents.
    other = CookieJar()
    other.set("stale", "x", domain="stale.test")
    assert other.load(out, replace=True) == 3
    assert other.get("stale") is None


def test_load_netscape_skips_expired_and_malformed(tmp_path) -> None:
    path = tmp_path / "cookies.txt"
    path.write_text(
        "\n".join(
            [
                "# Netscape HTTP Cookie File",
                "# a comment",
                ".example.com\tTRUE\t/\tFALSE\t1\told\tgone",
                ".example.com\tTRUE\t/\tFALSE\t0\tfresh\tok",
                "only\ttwo",
                "",
            ]
        ),
        encoding="utf-8",
    )
    jar = CookieJar()
    assert jar.load(path) == 1
    assert jar.get_dict() == {"fresh": "ok"}
    assert jar.get("old") is None


def test_save_roundtrips_session_wide_cookie(tmp_path) -> None:
    jar = CookieJar()
    jar.set("global", "yes")
    path = tmp_path / "cookies.txt"
    jar.save(path)
    other = CookieJar()
    assert other.load(path) == 1
    assert other.header_for("https://anything.test/") == "global=yes"
