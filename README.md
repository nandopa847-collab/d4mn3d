# D4MN3D

Cliente HTTP en Python que imita la huella de un navegador real: TLS (JA3/JA4), HTTP/2, HTTP/3 y orden de cabeceras. El paquete se llama `damned`.

```python
from damned import Session

with Session(impersonate="chrome_155") as s:
    r = s.get("https://tls.peet.ws/api/all")
    print(r.status_code, r.http_version)
    print(r.json()["tls"]["ja3_hash"])
```

El motor está en Go (`utls`, `fhttp` y un fork de `quic-go`) y se compila a una librería nativa (`libdamned.so`, `libdamned.dylib` o `damned.dll`). La capa Python usa solo la stdlib y `ctypes`; en runtime no hace falta Go ni compilador.

## Instalación

```bash
pip install damned
```

Ruedas para Linux (x86_64, aarch64), macOS (x86_64, arm64) y Windows (x64), Python 3.9+.

Para trabajar desde el repo o en una plataforma sin rueda (Go 1.27+ con cgo y gcc/clang):

```bash
git clone https://github.com/nandopa847-collab/d4mn3d.git && cd d4mn3d
python scripts/build.py
pip install -e python
```

## Perfiles

El catálogo propio está en `core/catalog.go`, contrastado con capturas de navegador y con sus baselines en `python/damned/_data/baselines/`:

```
chrome_155
firefox_144  firefox_147  firefox_148  firefox_153  firefox_154  firefox_155
safari_26_0  safari_26_0_1  safari_27_0  safari_27_2  safari_ios_27_0
```

Los nombres de `tls-client v1.18.1` se mantienen como tabla de compatibilidad en `internal/legacyprofiles` (BSD-3, sin depender del módulo `tls-client`):

```
chrome_133  chrome_131  chrome_120  chrome_152  chrome_154
firefox_120  safari_16_0  safari_ios_18_5  safari_ios_26_0  safari_ipad_15_6
opera_91  brave_146  zalando_android_mobile  nike_ios_mobile
```

Alias: `chrome`, `firefox`, `safari`, `ios`, `ipad`, `opera`, `brave`, `android`, `default`, y formas tipo curl_cffi (`chrome155`, `safari27_2`).

## API

`Session` y `AsyncSession` siguen la API de `requests`: `params`, `data`, `json`, `files`, `auth`, `cookies`, `headers`, `timeout` (segundos o `(connect, read)`), `allow_redirects`, `stream`, `iter_content`, `iter_lines`. Además:

- `impersonate=` por sesión o por petición, `http_version=`, `proxy=` (URL o lista round-robin), `proxies=`, `verify=` (`bool` o ruta a un PEM de CA), `default_headers=False`.
- Redirecciones en Python (`response.history`, `response.elapsed`): 303 → GET, 307/308 conservan método y cuerpo, `https` → `http` se rechaza.
- Cookies con reglas de navegador (RFC 6265bis + PSL), `save_cookies()` / `load_cookies()` en formato Netscape.
- `files=` se envía en multipart por streaming (64 KiB); los cuerpos grandes tampoco se cargan enteros en memoria.
- `retries=`, `retry_delay=`, `cancel_event=`, `max_redirects=`.

`from damned import requests` ofrece las funciones de módulo (`get`, `post`, `put`, `patch`, `delete`, `head`, `options`), creando una sesión por llamada como `curl_cffi.requests`.

```python
from damned import requests

r = requests.get("https://example.com/", impersonate="firefox_155")
```

## HTTP/3

```python
with Session(impersonate="chrome_155", http_version="3") as s:
    r = s.get("https://cloudflare-quic.com/")
    print(r.http_version, r.conn_info["alpn"])  # HTTP/3.0 h3
```

`http_version="auto"` (defecto) usa TCP (HTTP/2 → HTTP/1.1). `"3"` intenta QUIC y cae a HTTP/2/1.1 por TCP si falla; `"3only"` no hace fallback. Con proxies `socks5://`/`socks5h://` usa UDP ASSOCIATE; con `http://`/`https://`, MASQUE CONNECT-UDP (RFC 9298) sobre HTTP/2. Si el proxy no ofrece túnel no se manda UDP directo: en `"3"` se reintenta por el mismo proxy y en `"3only"` se devuelve error.

## Retos JS

La huella TLS/HTTP2/HTTP3 no resuelve challenges JavaScript (`403 just a moment`, Turnstile, etc.). Para eso está `solver=`: recibe el `Challenge` detectado y lo que devuelva (`Solution`, `{"cookies": ..., "headers": ...}`, un dict de cookies o `"a=1; b=2"`) se instala antes de reintentar una vez. Si devuelve `None`, se entrega la respuesta del reto tal cual.

```python
def solver(challenge):
    return {"cookies": {"cf_clearance": "..."}}

with Session(impersonate="chrome_155", solver=solver) as s:
    r = s.get("https://example.com/")
```

## Diagnóstico

`Session.diagnose()` pide `https://tls.peet.ws/api/all` y compara lo que ve el servidor con el baseline del perfil:

```python
with Session(impersonate="chrome_155") as s:
    d = s.diagnose()
    print(d.summary, d.verdict)
    for row in d.critical_differences:
        print(row["path"], row["baseline"], row["actual"])
```

En Chromium el orden de extensiones TLS cambia en cada conexión, así que `ja3_hash` se marca `SKIP`; `ja4` y el resto sí se comparan.

## Desarrollo

```bash
python scripts/build.py
PYTHONPATH=python python -m pytest python/tests -q
PYTHONPATH=python DAMNED_LIB="$PWD/dist/libdamned.so" python -m pytest tests -m "not network" -q
./scripts/check_wheel.sh
```

Los tests de `tests/` sin `-m "not network"` consultan `tls.peet.ws` y `cloudflare-quic.com`. Para actualizar baselines y perfiles, ver `CONTRIBUTING.md`.

## Licencia

MIT (`LICENSE`). Atribuciones de los forks de `quic-go`/`utls` y del código adaptado de `tls-client` en `NOTICE` y `third_party/`. Sin telemetría.
