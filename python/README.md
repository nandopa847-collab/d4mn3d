# D4MN3D (Python)

El proyecto es **D4MN3D**; el paquete se importa como `damned`.

Cliente HTTP con **impersonación de navegador real**: ClientHello (JA3/JA4),
fingerprint HTTP/2, HTTP/3 (QUIC) y orden de cabeceras. La API es deliberadamente parecida a
`requests` / `curl_cffi`; el paquete es Python puro (stdlib + `ctypes`) y el
motor vive en `libdamned.so`.

## Instalación

Se publican en PyPI ruedas para Linux (x86_64 y aarch64, manylinux_2_28),
macOS (Intel y Apple Silicon) y Windows x64. Todas son `py3-none-<plataforma>`,
así que sirven para Python 3.9+:

```bash
pip install damned
```

La rueda incluye el motor nativo; no necesitas Go. Para desarrollo o para una
plataforma sin rueda, compila desde la raíz del repo:

```bash
python scripts/build.py     # .so / .dylib / .dll según el sistema
pip install -e python       # o: pip install python/
```

Orígenes que busca el paquete, en orden:

1. `$DAMNED_LIB` (archivo o directorio).
2. `<repo>/dist/libdamned.so` (o `.dylib` / `damned.dll`).
3. `python/damned/_lib/` (lo que va dentro de la rueda).
4. Cada directorio de `$LD_LIBRARY_PATH`, `$DYLD_LIBRARY_PATH` o `$PATH`.

Si no la encuentra, el error explica cómo compilarla. `./scripts/check_wheel.sh`
empaqueta el wheel, lo instala en un venv limpio y verifica que la biblioteca
cargue y que una petición funcione.

## Uso rápido

```python
from damned import Session

with Session(impersonate="chrome_155", timeout=30) as s:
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
- Las cookies se guardan por sesión en un jar con reglas de navegador
  (`damned/cookies.py`): domain/path, `Secure`, `Expires`/`Max-Age`,
  `__Host-`/`__Secure-`, sufijos públicos, orden de envío como Chromium.
  `session.cookies` es dict-like (`set`, `get`, `get_dict`, `update`,
  `delete`, `clear`, `to_list`). `session.save_cookies("cookies.txt")` y
  `session.load_cookies("cookies.txt")` usan el formato Netscape de
  curl/curl_cffi. `Session(..., cookies={...})` siembra el jar.
- `verify=` acepta `False` o la ruta a un bundle PEM de CA (como `requests`).
- `impersonate=` se puede pasar en cada petición para usar otro perfil sin
  cambiar de sesión.
- `proxies=` acepta el dict estilo requests (`{"http": ..., "https": ...}`);
  `proxy=` acepta una URL o una lista que rota round-robin por petición
  (esquemas `http`, `https`, `socks5`, `socks5h`, con `user:pass@`).
- `http_version=` acepta `"auto"` (defecto: HTTP/2 -> HTTP/1.1 por TCP), `"2"`,
  `"1.1"`, `"3"`/`"h3"`/`"http/3"` (prefiere HTTP/3 y cae a HTTP/2/1.1) y
  `"3only"` (solo HTTP/3, sin fallback). También por petición.
- `content=` (cuerpo crudo, alias de `data=bytes`), `referer=`, `max_redirects=`
  por petición o en `Session(max_redirects=...)`, `retries=`/`retry_delay=` como
  defaults de sesión, y mutar `session.headers` después de crear la sesión
  afecta a las siguientes peticiones.

### Subidas, auth, reintentos y redirecciones

```python
r = s.post("https://example.com/upload",
           data={"field": "value"},
           files={"doc": ("informe.pdf", pdf_bytes, "application/pdf")})
r = s.get("https://example.com/private", auth=("user", "pass"))
r = s.get("https://example.com/flaky", retries=2, retry_delay=0.5)
r = s.get("https://example.com/old")

print(r.history)      # respuestas 3xx seguidas, en orden
print(r.elapsed)      # tiempo total de la cadena
print(r.cookies)      # cookies que puso esta respuesta
```

- `files=` construye `multipart/form-data` (dict o lista de pares; valor
  `(nombre, datos[, content-type])`, un fichero abierto o `bytes`). Si no das
  content-type, se adivina por la extensión. Los ficheros se leen en trozos de
  64 KiB y viajan por una tubería nativa: no se cargan en memoria. Las fuentes
  seekable se rebobinan por intento (redirect 307/308 o llamada repetida); una
  fuente no seekable no se puede repetir y da `DamnedError` en vez de enviar
  bytes truncados.
- `timeout=` acepta un número (segundos) o `(connect, read)`. El connect cubre
  DNS/TCP/proxy/TLS (y el handshake QUIC); `read` es un timeout de inactividad:
  se reinicia con cada trozo de subida y con cada lectura del cuerpo. Una
  descarga o subida lenta pero activa no expira.
- `cancel_event=` (un `threading.Event`) aborta una petición en curso, incluso
  bloqueada esperando cabeceras o leyendo el cuerpo, y lanza
  `DamnedCancelled`; `AsyncSession` hace lo mismo al cancelar la tarea asyncio.
- `auth=(user, pass)` o `auth="user:pass"` → `Authorization: Basic ...`.
- `cookies=` añade cookies solo a esa petición; si una tiene el mismo nombre
  que una del jar, la de la petición gana. Una cabecera `cookie` explícita
  reemplaza al jar entero.
- `retries=` reintenta errores de conexión en cualquier método y timeouts solo
  en métodos idempotentes; `retry_delay` es la espera base (crece por intento).
- Las redirecciones se siguen en Python (301/302/303/307/308, con el cambio de
  método que hace un navegador), así `history` y `elapsed` son exactos. Las
  cookies que llegan en un salto (`Set-Cookie` con 302) se instalan antes del
  siguiente. Un salto `https -> http` se rechaza con `DamnedRedirectError`, y
  al cambiar de host se descartan `authorization` y `cookie` manuales.
- `max_redirects=` limita la cadena (10 por defecto).
- `default_headers=False` no envía las cabeceras del perfil: mandas solo las tuyas.

### Estilo curl_cffi

```python
from damned import requests

r = requests.get("https://tls.peet.ws/api/all", impersonate="chrome")
print(r.json()["tls"]["ja3_hash"])
```

Cada llamada abre y cierra su propia sesión (como `requests.api`); usa
`Session` si quieres reutilizar conexiones. Los nombres tipo curl_cffi también
valen: `chrome155`, `chrome120`, `chrome133`, `safari27_2`, `safari15_5`, `firefox155`, además de
`chrome`, `firefox`, `safari`, `ios`.

### HTTP/3

```python
with Session(impersonate="chrome_155", http_version="3") as s:
    r = s.get("https://cloudflare-quic.com/")
    print(r.http_version, r.conn_info["alpn"])   # "HTTP/3.0" "h3"

# Estricto: sin fallback TCP; error si no se negocia QUIC
with Session(impersonate="firefox_155", http_version="3only") as s:
    r = s.get("https://cloudflare-quic.com/")
```

Con `http_version="3"` se intenta QUIC y, si falla, se reintenta sobre
HTTP/2/1.1 por TCP (o por el mismo proxy). `"3only"` no hace fallback. Los
proxies `socks5://`/`socks5h://` con UDP ASSOCIATE transportan QUIC, y los
`http://`/`https://` lo hacen con MASQUE CONNECT-UDP sobre HTTP/2; si el proxy
no ofrece túnel, en modo `"3"` se cae a HTTP/2/1.1 sin filtrar UDP directo.

### Async

```python
import asyncio
from damned import AsyncSession

async def main():
    async with AsyncSession(impersonate="safari_27_0") as s:
        r = await s.get("https://example.com")
        print(r.status_code)

asyncio.run(main())
```

`AsyncSession` ejecuta la ABI bloqueante en `loop.run_in_executor` y comparte
cabeceras y cookies con su `Session` interna. Cancelar la tarea asyncio cancela
también la petición nativa y cualquier lectura de cuerpo en curso.

### Autodiagnóstico

```python
with Session(impersonate="chrome_155") as s:
    diag = s.diagnose()             # consulta https://tls.peet.ws/api/all
    print(diag.summary)             # {"OK": 9, "DIFF": 0, "SKIP": 2, "MISSING": 0}
    print(diag.verdict)
    print(diag.to_dict())
```

Usa los baselines incluidos en `damned/_data/baselines/`; puedes pasar otro
con `baseline=` (dict o ruta JSON) y otra URL con `url=`. En Chromium el JA3 se
marca `SKIP` porque el orden de extensiones varía por conexión; JA4 y el resto
sí se comparan. `Diagnosis.differences` / `.critical_differences` devuelven las
filas con `status`, `level`, `path`, `label`, `baseline`, `actual` y `note`.

### Errores

```python
from damned import (
    DamnedError, DamnedTimeout, DamnedConnectError, DamnedCancelled,
    DamnedTLSError, DamnedProxyError, DamnedRedirectError, HTTPError,
)

try:
    r = s.get("https://example.com")
    r.raise_for_status()
except HTTPError as exc:
    print(exc.response.status_code)
except DamnedTimeout:
    ...
```

La ABI reporta el error como JSON `{"kind": "...", "msg": "...", "url": "..."}`
(y también se aceptan cadenas planas por compatibilidad). El paquete traduce
`kind` a la excepción correspondiente (`timeout`, `connect`, `tls`, `proxy`,
`too_many_redirects`, `invalid_url`, `read`) y expone `msg`, `url` y `kind`
como atributos.

## Retos JS (Cloudflare y compañía)

D4MN3D pasa la inspección de fingerprint, pero un interstitial
`403 just a moment` o un Turnstile exige ejecutar JavaScript: eso no lo resuelve
ningún cliente HTTP. Para eso existe el hook `solver=`:

```python
from damned import Session

def solver(challenge):
    print("reto:", challenge.kind, challenge.status_code, challenge.url)
    return {"cookies": {"cf_clearance": "..."}}

with Session(impersonate="chrome_155", solver=solver) as s:
    r = s.get("https://sitio-protegido.com/")
```

- Se llama solo cuando la respuesta parece un reto (`cf-mitigated`, `just a
  moment`, DataDome, Akamai, PerimeterX, Incapsula, Kasada) y **nunca** con
  `stream=True`.
- La solución se instala (cookies en el jar, cabeceras en el reintento) y se
  reintenta **una vez**. Si el solver devuelve `None`, recibes el reto intacto.
- Acepta `Solution`, `{"cookies": ..., "headers": ...}`, un dict plano de
  cookies o `"a=1; b=2"`.

## Desarrollo

```bash
cd python
python -m pytest tests -q
```

Los tests usan un `.so` falso (`tests/mocklib.c`) que implementa las funciones
`damned_*`, así que no hace falta compilar el motor Go para probar la capa Python.

## Limitaciones (v1)

- Linux x86_64 (fuente portable; cada plataforma necesita su `.so`).
- HTTP/3 sobre proxy: `socks5://`/`socks5h://` con UDP ASSOCIATE, o
  `http://`/`https://` con MASQUE CONNECT-UDP (RFC 9298) sobre HTTP/2. Sin
  túnel UDP disponible se usa HTTP/2/1.1 por el mismo proxy; nunca se manda
  UDP directo.
- Los cuerpos `data=`/`content=` en memoria no hacen streaming; `files=` sí.
  Una fuente no seekable no se puede reproducir en redirects 307/308 ni en
  reintentos.
- La rotación de proxies es round-robin; no hay health-check ni reintento
  automático al siguiente proxy.
- El hook de solver no incluye ningún solver: se lo conectas tú.
- El paquete no está en PyPI; se instala desde el repo tras compilar el `.so`.
