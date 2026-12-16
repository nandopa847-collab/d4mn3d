<p align="center">
  <img src="assets/logo.png" alt="D4MN3D" width="360">
</p>

# D4MN3D

El proyecto se llama **D4MN3D**; el paquete Python se llama `damned`.

Cliente HTTP que se hace pasar por un navegador de verdad: no solo cambia el
`User-Agent`, también la **huella TLS** (JA3/JA4) y la **huella HTTP/2**. Eso es lo
que miran Cloudflare, Akamai, DataDome y PerimeterX para decidir si eres un bot.

```python
from damned import Session

with Session(impersonate="chrome_155") as s:
    r = s.get("https://tls.peet.ws/api/all")
    print(r.status_code, r.http_version)
    print(r.json()["tls"]["ja3_hash"])
```

## Por qué no basta con `requests`

`requests` usa el mismo handshake TLS siempre. Chrome, Firefox y Safari mandan
otra lista de cifrados, otro orden, otras extensiones y otro fingerprint HTTP/2.
Un sitio protegido compara eso contra el navegador que dices ser; si no coincide,
te bloquea aunque las cabeceras estén perfectas.

D4MN3D replica las tres capas a la vez:

| Capa | Qué se imita |
|---|---|
| TLS | ClientHello: cifrados, extensiones, curvas, ALPN → JA3/JA4 |
| HTTP/2 | SETTINGS y su orden, WINDOW_UPDATE, PRIORITY, orden de pseudo-cabeceras |
| HTTP/3 (QUIC) | ClientHello QUIC, parámetros de transporte, SETTINGS H3, GREASE, PRIORITY_UPDATE |
| HTTP | orden exacto de cabeceras y valores `sec-ch-ua`, `accept`, ... |

Medido contra `tls.peet.ws`, los perfiles salen distinguibles y coherentes con
los navegadores reales (por ejemplo `chrome_155` da
`1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p`, el mismo Akamai
fingerprint que Chrome).

## Arquitectura

```
Python (Session / AsyncSession)   ← API que usas
        │ ctypes
libdamned.so                    ← ABI C plana
        │
bridge/  (Go, c-shared)           ← JSON entra, bytes salen
        │
core/    (Go: utls + fhttp)       ← el motor de fingerprint
```

El motor es Go porque ahí viven `utls` (ClientHello por perfil) y `fhttp`
(fingerprint HTTP/2), los mismos componentes que usan las herramientas que hoy
funcionan contra Cloudflare. Se compila una vez a un `.so`; desde Python no hay
Go visible.

## Instalación

```bash
pip install damned
```

Se publican en PyPI ruedas `py3-none-<plataforma>` (sirven para Python 3.9+):

| plataforma | etiqueta de la rueda |
|---|---|
| Linux x86_64 | `manylinux1_x86_64.manylinux_2_28_x86_64.manylinux_2_5_x86_64` |
| Linux aarch64 | `manylinux2014_aarch64.manylinux_2_17_aarch64.manylinux_2_28_aarch64` |
| macOS Intel | `macosx_11_0_x86_64` |
| macOS Apple Silicon | `macosx_11_0_arm64` |
| Windows x64 | `win_amd64` |

En Linux `auditwheel` añade, además de `manylinux_2_28` (el suelo con el que se
construye), las etiquetas heredadas que el binario también cumple
(`manylinux1`/`manylinux_2_5` en x86_64, `manylinux2014`/`manylinux_2_17` en
aarch64). Las ruedas macOS llevan la arquitectura de su `.dylib` (no
`universal2`).

La rueda ya incluye el motor nativo (`libdamned.so` / `libdamned.dylib` /
`damned.dll`); no hace falta Go ni compilador. Para desarrollar, o para una
plataforma sin rueda, compila desde el repositorio: necesitas Go 1.27+ con cgo
y un compilador C (gcc/clang; en Windows, mingw-w64). El paquete Python no
tiene dependencias fuera de la stdlib.

```bash
git clone https://github.com/nandopa847-collab/d4mn3d.git && cd d4mn3d
python scripts/build.py     # compila y copia el motor a python/damned/_lib/
pip install ./python        # o: pip install -e python
```

`scripts/build.py` elige el sufijo según el sistema (`.so`, `.dylib`, `.dll`), así
que el mismo comando vale en las tres plataformas; `./scripts/build.sh` sigue
existiendo como envoltorio. El motor se compila una vez y viaja dentro del
paquete. `./scripts/check_wheel.sh` construye la rueda, la instala en un venv
limpio y ejecuta una petición local de humo; los workflows de CI y release hacen
lo mismo en cada plataforma. Los pasos para publicar (trusted publishing,
versión, tag) están en [`docs/RELEASING.md`](docs/RELEASING.md), y los comandos
de pruebas en `tests/README.md`.

## Perfiles

D4MN3D mantiene su propio catálogo de huellas en `core/catalog.go`, contrastado
con capturas reales y baselines empaquetados en `python/damned/_data/baselines/`:

```
chrome_155
firefox_144  firefox_147  firefox_148  firefox_153  firefox_154  firefox_155
safari_26_0  safari_26_0_1  safari_27_0  safari_27_2  safari_ios_27_0
```

Los nombres históricos de `tls-client v1.18.1` siguen disponibles como tabla de
compatibilidad vendorizada (`internal/legacyprofiles`, BSD-3, sin dependencia
del módulo `tls-client`):

```
chrome_133  chrome_131  chrome_120  chrome_152  chrome_154
firefox_120  safari_16_0  safari_ios_18_5  safari_ios_26_0  safari_ipad_15_6
opera_91     brave_146    zalando_android_mobile  nike_ios_mobile
```

`ProfileNames()` devuelve la unión completa. Alias: `chrome` → `chrome_155`,
`firefox` → `firefox_155`, `safari` → `safari_27_2`, `ios` → `safari_ios_27_0`,
`default` → `chrome_155`, además de `ipad`, `opera`, `brave`, `android`, y el
estilo curl_cffi (`chrome155`, `safari27_2`).

## Compatible con curl_cffi (y un poco más)

```python
from damned import requests          # misma forma que `from curl_cffi import requests`

r = requests.get("https://tls.peet.ws/api/all", impersonate="chrome")
print(r.json()["tls"]["ja3_hash"])
```

- Nombres de perfil al estilo curl_cffi (`chrome120`, `chrome133`, `safari15_5`)
  además de los canónicos (`chrome_155`) y las familias (`chrome`).
- API requests-like completa: `params`, `data`, `json`, `files` (multipart),
  `auth`, `cookies`, `headers`, `timeout` (número o `(connect, read)`),
  `allow_redirects`, `max_redirects`, `stream`, `iter_content`, `iter_lines`.
- `response.history` y `response.elapsed` reales: las redirecciones se siguen
  en Python, con las mismas reglas que un navegador (303 → GET, 307/308 conservan
  método y cuerpo, `https → http` rechazado).
- Jar de cookies con reglas de navegador (RFC 6265bis + PSL): domain/path,
  `__Host-`/`__Secure-`, borrado, orden de envío como Chromium; `Response.cookies`;
  persistencia en `cookies.txt` de Netscape (`save_cookies` / `load_cookies`).
- Reintentos (`retries=`, `retry_delay=`) y `default_headers=False`.
- `verify="/ruta/ca.pem"` (como `requests`), `impersonate=` por petición y por
  sesión, y `Session.diagnose()` para saber en qué capa te detectan.
- HTTP/2 sale del mismo `fhttp` con SETTINGS, orden, WINDOW_UPDATE, PRIORITY y
  pseudo-cabeceras del perfil; `curl_cffi` depende de un nghttp2 parcheado.

## HTTP/3 (QUIC)

D4MN3D incluye un motor QUIC/HTTP/3 con el fingerprint de cada familia:
ClientHello QUIC (cifrados, extensiones, ALPS, ECH GREASE, keyshares, ALPN
`h3`), parametros de transporte (ventanas, limites de streams, SCID, version
information, GREASE TP) y frames HTTP/3 (SETTINGS, orden, GREASE control frame,
PRIORITY_UPDATE y pseudo-cabeceras). Chrome y Firefox salen de capturas reales;
Safari usa un juego conservador documentado en `core/h3_specs.go` y
`SPEC.md`.

```python
from damned import Session

# Preferir HTTP/3; si el servidor/proxy no habla QUIC, cae a HTTP/2 -> HTTP/1.1
with Session(impersonate="chrome_155", http_version="3") as s:
    r = s.get("https://cloudflare-quic.com/")
    print(r.http_version, r.conn_info["alpn"])   # HTTP/3.0 h3

# Solo HTTP/3: falla si no se puede negociar QUIC (no hace fallback)
with Session(impersonate="firefox_155", http_version="3only") as s:
    r = s.get("https://cloudflare-quic.com/")
```

- Por defecto (`http_version="auto"`) se mantiene HTTP/2 -> HTTP/1.1 por TCP:
  solo ~42% de los sitios hablan HTTP/3, aunque en Cloudflare es ~21% de las
  peticiones y ~33% de las de un navegador real; importa para cuadrar huella,
  no como sustituto unico de un bypass.
- Alias aceptados: `"3"`, `"3.0"`, `"h3"`, `"http/3"`, `"http/3.0"`; estricto:
  `"3only"`, `"h3only"`, `"http/3only"`, `"http/3-only"`. Con `http://` solo
  hay HTTP/1.1/2 (el modo estricto devuelve `invalid_url`).
- **Proxies y HTTP/3:** `socks5://`/`socks5h://` que soporten UDP ASSOCIATE
  tunelizan QUIC por el relay SOCKS5. Los proxies `http://`/`https://` usan
  **MASQUE CONNECT-UDP** (RFC 9298) sobre HTTP/2: `http://` por h2c y `https://`
  por TLS con ALPN `h2`. El proxy debe anunciar
  `SETTINGS_ENABLE_CONNECT_PROTOCOL` (RFC 9220); si no lo hace, el túnel no se
  abre. Se usa un túnel por conexión QUIC (contexto 0 = destino) y **nunca se
  manda UDP directo**: en modo `"3"` se intenta QUIC y, si el proxy no ofrece
  túnel, se cae a HTTP/2/1.1 **por el mismo proxy**; en modo `"3only"` se
  devuelve error `proxy`. Un proxy que acepte UDP ASSOCIATE pero descarte los
  paquetes QUIC tampoco sirve; hace falta un SOCKS5-UDP o un MASQUE funcional.

## Cloudflare y los retos JS

Hay dos capas distintas:

1. **Fingerprint** (TLS + HTTP/2 + cabeceras). Esto ya lo resolvemos: contra
   `nowsecure.nl` o endpoints con TLS endurecido pasamos la inspección y
   `tls.peet.ws` confirma que no nos distingue de Chrome o Firefox.
2. **Interstitial JS** (`403 just a moment`, Turnstile). Ese reto **no se puede
   resolver por HTTP**: exige ejecutar JavaScript y resolver un captcha. Ningún
   cliente HTTP puro lo hace, ni `curl_cffi` ni `primp`. Quien te lo vende
   (FlareSolverr, 2Captcha, CapSolver) usa un navegador o un solver aparte.

D4MN3D no finge resolverlo. Expone un **hook**: si le pasas un `solver`, en
cuanto detecta un reto le entrega el `Challenge`, instala las cookies que
devuelva y reintenta **una sola vez**.

```python
from damned import Session

def solver(challenge):
    # Aquí llamas a tu servicio: 2Captcha, CapSolver, tu navegador headless...
    # Debe devolver las cookies del sitio (p.ej. cf_clearance).
    return {"cookies": {"cf_clearance": "...", "__cf_bm": "..."}}

with Session(impersonate="chrome_155", solver=solver) as s:
    r = s.get("https://sitio-protegido.com/")
```

Formas aceptadas de solución: `Solution(cookies=..., headers=...)`, un `dict`
`{"cookies": {...}, "headers": {...}}`, un `dict` plano de cookies, o una cadena
`"cf_clearance=...; __cf_bm=..."`. Si el solver devuelve `None`, la respuesta del
reto se devuelve tal cual: nunca inventamos una victoria.

También puedes inyectar cookies a mano (pegadas de tu navegador):

```python
s = Session(impersonate="chrome_155")
s.cookies.set("cf_clearance", "...", domain="sitio.com")
```

## Autodiagnóstico

`Session.diagnose()` pide a `https://tls.peet.ws/api/all` lo que el servidor ve
en el cable y lo compara con el baseline empaquetado del perfil:

```python
with Session(impersonate="chrome_155") as s:
    diag = s.diagnose()
    print(diag.summary)   # {'OK': 9, 'DIFF': 0, 'SKIP': 2, 'MISSING': 0}
    print(diag.verdict)   # OK: chrome_155 coincide con el baseline...
    for row in diag.critical_differences:
        print(row["path"], row["baseline"], row["actual"])
```

Para Chrome/Edge/Opera/Brave el orden de extensiones TLS cambia en cada
conexión (por eso JA3 varía y JA4 no), así que esa fila se marca `SKIP` con una
nota; el resto de capas (JA4, TLS, HTTP/2, cabeceras) sí se exige. También hay
`AsyncSession.diagnose()` y `diagnose_payload()` para comparar un JSON propio.

## Estado

- [x] Arquitectura y contratos entre capas (`SPEC.md`, `CONTRACTS.md`)
- [x] Motor Go (`core/`): TLS utls + HTTP/1.1 y HTTP/2 fhttp
- [x] Puente C (`bridge/`): ABI plana `damned_*`, handles numéricos
- [x] Paquete Python (`python/`): `Session`, `AsyncSession`, jar, solver hook
- [x] Verificación de fingerprints contra `tls.peet.ws` (`tests/` + baselines)
- [x] API requests-like: multipart, auth, cookies, redirecciones con `history`,
  reintentos, `damned.requests` estilo curl_cffi
- [x] Multipart por streaming (64 KiB), cuerpos grandes sin cargar el archivo
  entero, replay en 307/308 solo para fuentes seekable
- [x] Timeouts finos: connect separado, inactividad de cabeceras y timeout
  ocioso por lectura de cuerpo; `cancel_event` sincrónico y cancelación async
- [x] Rotación round-robin de proxies (lista por sesión o por petición)
- [x] `Session.diagnose()` con baselines empaquetados y reglas por navegador
- [x] Persistencia de cookies (`cookies.txt`, estilo curl) y `verify=<ruta CA>`
- [x] Pruebas: `go test ./...`, 147 tests Python con `.so` falso, 44 tests
  locales de integración sin red y tests de red (fingerprints + HTTP/3)
- [x] HTTP/3 (QUIC) con fingerprint de transporte por perfil — fase F2
- [x] HTTP/3 sobre proxies `http://`/`https://` con MASQUE CONNECT-UDP (con
  fallback H2/H1 por el mismo proxy, sin UDP directo)
- [x] Ruedas para Linux (x86_64/aarch64), macOS (Intel/arm64) y Windows x64,
  con publicación por trusted publishing desde un tag `v*` — fase F3
- [ ] Primera publicación en PyPI (`git tag v0.1.0`): requiere el *pending
  publisher* descrito en `docs/RELEASING.md`

## Licencia y contribución

MIT (`LICENSE`); los forks locales de `quic-go`/`utls` y el código adaptado de
`tls-client` tienen su atribución en `NOTICE` y sus licencias en `third_party/`.
Las guías de desarrollo, pruebas y actualización de baselines están en
`CONTRIBUTING.md`. Sin telemetría y sin llamadas a casa: el único
tráfico es el de tus peticiones (y el de `diagnose()` cuando lo invocas tú).
