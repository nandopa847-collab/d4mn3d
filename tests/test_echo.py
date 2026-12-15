"""Tests locales del servidor de eco (sin red y sin tlsforge).

Valida que ``tests/servers/echo_server.py`` devuelve método, path, query,
cabeceras **en orden** y cuerpo, usando solo ``urllib`` y sockets.
"""

from __future__ import annotations

import base64
import json
import socket
import threading
import urllib.request

import pytest

import echo_server


@pytest.fixture()
def echo_url():
    server = echo_server.make_server("127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    try:
        yield "http://%s:%s" % (host, port)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _get_json(url: str, headers: dict | None = None, data=None, method=None):
    request = urllib.request.Request(url, data=data, headers=headers or {},
                                     method=method)
    with urllib.request.urlopen(request, timeout=5) as response:
        return json.loads(response.read().decode("utf-8"))


def test_get_echoes_method_path_and_query(echo_url):
    payload = _get_json(echo_url + "/ruta/x?b=2&a=1")
    assert payload["method"] == "GET"
    assert payload["path"] == "/ruta/x?b=2&a=1"
    assert payload["path_only"] == "/ruta/x"
    assert payload["query"] == "b=2&a=1"
    assert payload["http_version"].startswith("HTTP/1.")
    assert payload["body"] == ""
    assert payload["body_len"] == 0


def test_headers_arrive_in_order(echo_url):
    headers = {
        "X-Alpha": "1",
        "X-Beta": "2",
        "X-Gamma": "3",
    }
    payload = _get_json(echo_url + "/orden", headers=headers)
    names = [name.lower() for name in payload["header_names"]]

    # Nuestras cabeceras llegan todas y conservan el orden de inserción.
    assert "host" in names
    positions = [names.index(name) for name in ("x-alpha", "x-beta", "x-gamma")]
    assert positions == sorted(positions)
    beta_index = names.index("x-beta")
    assert payload["headers"][beta_index][1] == "2"


def test_post_body_and_content_type(echo_url):
    body = json.dumps({"hola": "mundo"}).encode("utf-8")
    payload = _get_json(
        echo_url + "/api",
        headers={"Content-Type": "application/json"},
        data=body,
        method="POST",
    )
    assert payload["method"] == "POST"
    assert payload["body"] == '{"hola": "mundo"}'
    assert payload["body_len"] == len(body)
    assert payload["body_b64"] == base64.b64encode(body).decode()
    assert ["Content-Type", "application/json"] in payload["headers"]


def test_binary_body_is_preserved(echo_url):
    body = bytes([0x00, 0xFF, 0x10, 0x80])
    request = urllib.request.Request(echo_url + "/bin", data=body, method="PUT")
    with urllib.request.urlopen(request, timeout=5) as response:
        payload = json.loads(response.read().decode("utf-8"))
    assert payload["method"] == "PUT"
    assert payload["body_len"] == 4
    assert base64.b64decode(payload["body_b64"]) == body


def test_head_has_no_body(echo_url):
    request = urllib.request.Request(echo_url + "/head", method="HEAD")
    with urllib.request.urlopen(request, timeout=5) as response:
        assert response.status == 200
        assert response.headers["Content-Length"] is not None
        assert response.read() == b""


def _raw_request(host: str, port: int, request: bytes) -> dict:
    with socket.create_connection((host, port), timeout=5) as sock:
        sock.sendall(request)
        chunks = []
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
    raw = b"".join(chunks)
    head, _, body = raw.partition(b"\r\n\r\n")
    assert b" 200 " in head.split(b"\r\n", 1)[0], head
    return json.loads(body.decode("utf-8"))


def test_chunked_request_body(echo_url):
    host, port = echo_url.replace("http://", "").split(":")
    request = (
        b"POST /chunked HTTP/1.1\r\n"
        b"Host: " + host.encode() + b":" + port.encode() + b"\r\n"
        b"Transfer-Encoding: chunked\r\n"
        b"Connection: close\r\n"
        b"\r\n"
        b"5\r\nhola \r\n"
        b"5\r\nmundo\r\n"
        b"0\r\n\r\n"
    )
    payload = _raw_request(host, int(port), request)
    assert payload["method"] == "POST"
    assert payload["body"] == "hola mundo"
    assert payload["body_len"] == 10


def test_duplicate_headers_keep_order(echo_url):
    host, port = echo_url.replace("http://", "").split(":")
    request = (
        b"GET /dup HTTP/1.1\r\n"
        b"Host: " + host.encode() + b":" + port.encode() + b"\r\n"
        b"X-Multi: uno\r\n"
        b"X-Multi: dos\r\n"
        b"Connection: close\r\n"
        b"\r\n"
    )
    payload = _raw_request(host, int(port), request)
    values = [value for name, value in payload["headers"] if name.lower() == "x-multi"]
    assert values == ["uno", "dos"]
