# tlsforge (Python)

Cliente HTTP con **impersonación de navegador real**: ClientHello (JA3/JA4),
fingerprint HTTP/2 y orden de cabeceras. La API es deliberadamente parecida a
`requests` / `curl_cffi`; el paquete es Python puro (stdlib + `ctypes`) y el
motor vive en `libtlsforge.so`.

## Instalación

El paquete necesita la biblioteca nativa. Compílala desde la raíz del repo:

```bash
./scripts/build.sh          # genera dist/libtlsforge.so
pip install -e python       # o: pip install python/
```

`tlsforge` busca `libtlsforge.so` en este orden:

1. `$TLSFORGE_LIB` (archivo o directorio).
2. `<repo>/dist/libtlsforge.so`.
3. `python/tlsforge/_lib/libtlsforge.so`.
4. Cada directorio de `$LD_LIBRARY_PATH`.

Si no la encuentra, el error explica cómo compilarla. También puedes copiarla a
`python/tlsforge/_lib/` para empaquetarla como *package data*.

## Uso rápido

```python
from tlsforge import Session

with Session(impersonate="chrome_133", timeout=30) as s:
    r = s.get("https://tls.peet.ws/api/all")
    print(r.status_code)          # 200
    print(r.http_version)         # "HTTP/2.0"
    print(r.conn_info["ja3"])     # JA3 real del ClientHello
    print(r.json()["tls"]["ja3_hash"])
```

### Peticiones

```python
s = Session(impersonate="firefox_148", proxy="http://user:pass@127.0.0.1:8080")

r = s.get("https://example.com/search", params={"q": "tls", "page": [1, 2]})
r = s.post("https://example.com/api", json={"hello": "world"})
r = s.post("https://example.com/form", data={"a": "1", "b": "2"})
r = s.put("https://example.com/blob", data=b"\x00\x01\x02")
r = s.get("https://example.com/file", stream=True)

for chunk in r.iter_content(8192):
    ...

s.close()
```

- `headers=` conserva el **orden de inserción** (es parte del fingerprint).
- `params` se codifica con `urllib.parse.urlencode(..., doseq=True)`.
- `json=` envía UTF-8 y añade `content-type: application/json` si no lo pusiste.
- `data=` con dict / lista de pares se envía como
  `application/x-www-form-urlencoded`; `bytes` y `str` van tal cual.
- Las cookies se guardan por sesión (leyendo `Set-Cookie`) y se envían en la
  siguiente petición salvo que pongas tu propia cabecera `cookie`.

### Async

```python
import asyncio
from tlsforge import AsyncSession

async def main():
    async with AsyncSession(impersonate="safari_26_3") as s:
        r = await s.get("https://example.com")
        print(r.status_code)

asyncio.run(main())
```

`AsyncSession` usa `asyncio.to_thread` sobre la ABI bloqueante y comparte
cabeceras y cookies con su `Session` interna.

### Errores

```python
from tlsforge import (
    TlsForgeError, TlsForgeTimeout, TlsForgeConnectError,
    TlsForgeTLSError, TlsForgeProxyError, TlsForgeRedirectError, HTTPError,
)

try:
    r = s.get("https://example.com")
    r.raise_for_status()
except HTTPError as exc:
    print(exc.response.status_code)
except TlsForgeTimeout:
    ...
```

La ABI reporta el error como JSON `{"kind": "...", "msg": "...", "url": "..."}`
(y también se aceptan cadenas planas por compatibilidad). El paquete traduce
`kind` a la excepción correspondiente (`timeout`, `connect`, `tls`, `proxy`,
`too_many_redirects`, `invalid_url`, `read`) y expone `msg`, `url` y `kind`
como atributos.

## Desarrollo

```bash
cd python
python -m pytest tests -q
```

Los tests usan un `.so` falso (`tests/mocklib.c`) que implementa las 15
funciones `tf_*`, así que no hace falta compilar el motor Go para probar la
capa Python.

## Limitaciones (v1)

- Linux x86_64.
- Sin multipart, reintentos ni persistencia de cookies en disco (F2).
- `verify=False` desactiva la verificación TLS; no se acepta una ruta de CA.
