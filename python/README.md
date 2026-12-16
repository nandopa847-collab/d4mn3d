# D4MN3D

Cliente HTTP en Python con huella de navegador real: TLS (JA3/JA4), HTTP/2, HTTP/3 y orden de cabeceras. El paquete se importa como `damned`.

```python
from damned import Session

with Session(impersonate="chrome_155") as s:
    r = s.get("https://tls.peet.ws/api/all")
    print(r.status_code, r.http_version)       # 200 HTTP/2.0
    print(r.conn_info["ja3"])                  # JA3 real del ClientHello
    print(r.json()["tls"]["ja3_hash"])
```

La API sigue la de `requests`. El motor (Go: `utls`, `fhttp`, `quic-go`) viaja compilado en la rueda; el paquete Python usa solo la stdlib y `ctypes`.

## Instalación

```bash
pip install damned
```

Ruedas para Linux (x86_64, aarch64), macOS (x86_64, arm64) y Windows (x64), Python 3.9+.

Para desarrollar o compilar en una plataforma sin rueda (Go 1.27+ con cgo y gcc/clang):

```bash
git clone https://github.com/nandopa847-collab/d4mn3d.git && cd d4mn3d
python scripts/build.py
pip install -e python
```

El paquete busca la librería en `$DAMNED_LIB`, `dist/`, `python/damned/_lib/` y las rutas del sistema. `python scripts/build.py` genera `dist/libdamned.so` (o `.dylib` / `damned.dll`) y lo copia a `python/damned/_lib/`.

## Uso

```python
from damned import Session

with Session(impersonate="firefox_148", timeout=30) as s:
    r = s.get("https://example.com/search", params={"q": "tls", "page": [1, 2]})
    r = s.post("https://example.com/api", json={"hello": "world"})
    r = s.post("https://example.com/form", data={"a": "1", "b": "2"})
    r = s.post("https://example.com/upload",
               files={"doc": ("informe.pdf", pdf_bytes, "application/pdf")})
```

- `headers=` conserva el orden de inserción. `params`, `data`, `json`, `files`, `auth`, `cookies`, `timeout` (número o `(connect, read)`), `allow_redirects`, `max_redirects`, `stream`, `iter_content`, `iter_lines` y `verify=` (`bool` o ruta a un PEM de CA) funcionan como en `requests`.
- `timeout` es un timeout de inactividad: se reinicia con cada trozo de subida y cada lectura del cuerpo. `cancel_event=` (un `threading.Event`) aborta una petición en curso con `DamnedCancelled`.
- `files=` se lee en trozos de 64 KiB y se envía por streaming; las fuentes seekable se rebobinan en reintentos y redirects 307/308, las no seekable dan error en vez de enviar datos truncados.
- Las redirecciones se siguen en Python, con `response.history` y `response.elapsed`. Reglas de navegador: 303 → GET, 307/308 conservan método y cuerpo, `https` → `http` se rechaza con `DamnedRedirectError`. Al cambiar de host se quitan `authorization` y `cookie`.
- Las cookies usan un jar con reglas de navegador (RFC 6265bis + PSL): `session.cookies` es dict-like (`set`, `get`, `get_dict`, `update`, `delete`, `clear`, `to_list`), y `save_cookies()` / `load_cookies()` usan formato Netscape.
- `proxy=` acepta una URL o una lista que rota round-robin; `proxies=` acepta el dict estilo requests. Esquemas: `http`, `https`, `socks5`, `socks5h`.
- `impersonate=` se puede pasar en cada petición. `retries=` y `retry_delay=` reintentan errores de conexión; `default_headers=False` no envía las cabeceras del perfil.

Perfiles propios (ver `core/catalog.go` y los baselines empaquetados):

```
chrome_155
firefox_144  firefox_147  firefox_148  firefox_153  firefox_154  firefox_155
safari_26_0  safari_26_0_1  safari_27_0  safari_27_2  safari_ios_27_0
```

También se aceptan nombres históricos de `tls-client` (`chrome_133`, `chrome_152`, `firefox_120`, `safari_16_0`, ...), alias (`chrome`, `firefox`, `safari`, `ios`, `ipad`, `opera`, `brave`, `android`, `default`) y formas tipo curl_cffi (`chrome155`, `safari27_2`).

### Estilo curl_cffi

```python
from damned import requests

r = requests.get("https://tls.peet.ws/api/all", impersonate="chrome")
print(r.json()["tls"]["ja3_hash"])
```

Cada llamada crea y cierra su propia sesión. Para reutilizar conexiones usa `Session`.

### Async

```python
from damned import AsyncSession

async with AsyncSession(impersonate="safari_27_0") as s:
    r = await s.get("https://example.com")
```

`AsyncSession` ejecuta la ABI bloqueante en un executor; al cancelar la tarea se cancela también la petición nativa.

### HTTP/3

```python
with Session(impersonate="chrome_155", http_version="3") as s:
    r = s.get("https://cloudflare-quic.com/")
    print(r.http_version, r.conn_info["alpn"])   # HTTP/3.0 h3

# Solo HTTP/3, sin fallback
with Session(impersonate="firefox_155", http_version="3only") as s:
    r = s.get("https://cloudflare-quic.com/")
```

`auto` (defecto) usa TCP (HTTP/2 → HTTP/1.1). `"3"` intenta QUIC y cae a HTTP/2/1.1 por TCP si falla; `"3only"` no hace fallback. Los proxies `socks5://`/`socks5h://` usan UDP ASSOCIATE y los `http://`/`https://` usan MASQUE CONNECT-UDP (RFC 9298) sobre HTTP/2. Nunca se manda UDP directo: si el proxy no ofrece túnel, `"3"` reintenta por el mismo proxy y `"3only"` falla con `DamnedProxyError`.

### Retos JS y autodiagnóstico

La huella TLS/HTTP2/HTTP3 no resuelve challenges JavaScript (`403 just a moment`, Turnstile). El hook `solver=` recibe el `Challenge` detectado; lo que devuelva (`Solution`, `{"cookies": ..., "headers": ...}`, un dict de cookies o `"a=1; b=2"`) se instala y se reintenta una vez. Si devuelve `None`, se entrega la respuesta del reto tal cual. No se llama con `stream=True`.

```python
def solver(challenge):
    return {"cookies": {"cf_clearance": "..."}}

with Session(impersonate="chrome_155", solver=solver) as s:
    r = s.get("https://example.com/")

with Session(impersonate="chrome_155") as s:
    diag = s.diagnose()
    print(diag.summary, diag.verdict)
    print(diag.to_dict())
```

`diagnose()` compara `https://tls.peet.ws/api/all` con el baseline del perfil. En Chromium `ja3_hash` se marca `SKIP` porque el orden de extensiones TLS varía por conexión; `ja4` y el resto sí se comparan. También hay `AsyncSession.diagnose()`.

### Errores

```python
from damned import DamnedError, DamnedTimeout, HTTPError

try:
    r = s.get("https://example.com")
    r.raise_for_status()
except HTTPError as exc:
    print(exc.response.status_code)
except DamnedTimeout:
    ...
```

Excepciones: `DamnedError` (base), `DamnedTimeout`, `DamnedConnectError`, `DamnedTLSError`, `DamnedProxyError`, `DamnedRedirectError`, `DamnedCancelled`, `HTTPError`.

## Tests

Con fuente:

```bash
PYTHONPATH=python python -m pytest python/tests -q
PYTHONPATH=python DAMNED_LIB="$PWD/dist/libdamned.so" python -m pytest tests -m "not network" -q
```
