# tlsforge

Cliente HTTP que se hace pasar por un navegador de verdad: no solo cambia el
`User-Agent`, también la **huella TLS** (JA3/JA4) y la **huella HTTP/2**. Eso es lo
que miran Cloudflare, Akamai, DataDome y PerimeterX para decidir si eres un bot.

```python
from tlsforge import Session

with Session(impersonate="chrome_133") as s:
    r = s.get("https://tls.peet.ws/api/all")
    print(r.status_code, r.http_version)
    print(r.json()["tls"]["ja3_hash"])
```

## Por qué no basta con `requests`

`requests` usa el mismo handshake TLS siempre. Chrome, Firefox y Safari mandan
otra lista de cifrados, otro orden, otras extensiones y otro fingerprint HTTP/2.
Un sitio protegido compara eso contra el navegador que dices ser; si no coincide,
te bloquea aunque las cabeceras estén perfectas.

`tlsforge` replica las tres capas a la vez:

| Capa | Qué se imita |
|---|---|
| TLS | ClientHello: cifrados, extensiones, curvas, ALPN → JA3/JA4 |
| HTTP/2 | SETTINGS y su orden, WINDOW_UPDATE, PRIORITY, orden de pseudo-cabeceras |
| HTTP | orden exacto de cabeceras y valores `sec-ch-ua`, `accept`, ... |

Medido contra `tls.peet.ws`, los perfiles salen distinguibles y coherentes con
los navegadores reales (por ejemplo `chrome_133` da
`1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p`, el mismo Akamai
fingerprint que Chrome).

## Arquitectura

```
Python (Session / AsyncSession)   ← API que usas
        │ ctypes
libtlsforge.so                    ← ABI C plana
        │
bridge/  (Go, c-shared)           ← JSON entra, bytes salen
        │
core/    (Go: utls + fhttp)       ← el motor de fingerprint
```

El motor es Go porque ahí viven `utls` (ClientHello por perfil) y `fhttp`
(fingerprint HTTP/2), los mismos componentes que usan las herramientas que hoy
funcionan contra Cloudflare. Se compila una vez a un `.so`; desde Python no hay
Go visible.

## Instalación (desarrollo)

```bash
cd ~/proyectos/tlsforge
./scripts/build.sh          # produce dist/libtlsforge.so y lo copia al paquete
cd python && pip install -e .
```

## Perfiles

Los nombres son los de `tls-client v1.18.1` (misma tabla que usa el motor):

```
chrome_133  chrome_131  chrome_120  chrome_152  chrome_154
firefox_148 firefox_147 firefox_135 firefox_120
safari_27_2 safari_16_0 safari_ios_18_5 safari_ios_26_0 safari_ipad_15_6
opera_91    brave_146   zalando_android_mobile  nike_ios_mobile
```

Alias: `chrome`, `firefox`, `safari`, `ios`, `ipad`, `opera`, `brave`,
`android`, `default`, y el estilo curl_cffi (`chrome120`, `safari15_5`).

## Compatible con curl_cffi (y un poco más)

```python
from tlsforge import requests          # misma forma que `from curl_cffi import requests`

r = requests.get("https://tls.peet.ws/api/all", impersonate="chrome")
print(r.json()["tls"]["ja3_hash"])
```

- Nombres de perfil al estilo curl_cffi (`chrome120`, `chrome133`, `safari15_5`)
  además de los canónicos (`chrome_133`) y las familias (`chrome`).
- API requests-like completa: `params`, `data`, `json`, `files` (multipart),
  `auth`, `cookies`, `headers`, `timeout` (número o `(connect, read)`),
  `allow_redirects`, `max_redirects`, `stream`, `iter_content`, `iter_lines`.
- `response.history` y `response.elapsed` reales: las redirecciones se siguen
  en Python, con las mismas reglas que un navegador (303 → GET, 307/308 conservan
  método y cuerpo, `https → http` rechazado).
- Jar de cookies con reglas de navegador (RFC 6265bis + PSL): domain/path,
  `__Host-`/`__Secure-`, borrado, orden de envío como Chromium; `Response.cookies`.
- Reintentos (`retries=`, `retry_delay=`) y `default_headers=False`.
- HTTP/2 sale del mismo `fhttp` con SETTINGS, orden, WINDOW_UPDATE, PRIORITY y
  pseudo-cabeceras del perfil; `curl_cffi` depende de un nghttp2 parcheado.

## Cloudflare y los retos JS

Hay dos capas distintas:

1. **Fingerprint** (TLS + HTTP/2 + cabeceras). Esto ya lo resolvemos: contra
   `nowsecure.nl` o endpoints con TLS endurecido pasamos la inspección y
   `tls.peet.ws` confirma que no nos distingue de Chrome o Firefox.
2. **Interstitial JS** (`403 just a moment`, Turnstile). Ese reto **no se puede
   resolver por HTTP**: exige ejecutar JavaScript y resolver un captcha. Ningún
   cliente HTTP puro lo hace, ni `curl_cffi` ni `primp`. Quien te lo vende
   (FlareSolverr, 2Captcha, CapSolver) usa un navegador o un solver aparte.

`tlsforge` no finge resolverlo. Expone un **hook**: si le pasas un `solver`, en
cuanto detecta un reto le entrega el `Challenge`, instala las cookies que
devuelva y reintenta **una sola vez**.

```python
from tlsforge import Session

def solver(challenge):
    # Aquí llamas a tu servicio: 2Captcha, CapSolver, tu navegador headless...
    # Debe devolver las cookies del sitio (p.ej. cf_clearance).
    return {"cookies": {"cf_clearance": "...", "__cf_bm": "..."}}

with Session(impersonate="chrome_133", solver=solver) as s:
    r = s.get("https://sitio-protegido.com/")
```

Formas aceptadas de solución: `Solution(cookies=..., headers=...)`, un `dict`
`{"cookies": {...}, "headers": {...}}`, un `dict` plano de cookies, o una cadena
`"cf_clearance=...; __cf_bm=..."`. Si el solver devuelve `None`, la respuesta del
reto se devuelve tal cual: nunca inventamos una victoria.

También puedes inyectar cookies a mano (pegadas de tu navegador):

```python
s = Session(impersonate="chrome_133")
s.cookies.set("cf_clearance", "...", domain="sitio.com")
```

## Estado

- [x] Arquitectura y contratos entre capas (`SPEC.md`, `CONTRACTS.md`)
- [x] Motor Go (`core/`): TLS utls + HTTP/1.1 y HTTP/2 fhttp
- [x] Puente C (`bridge/`): ABI plana `tf_*`, handles numéricos
- [x] Paquete Python (`python/`): `Session`, `AsyncSession`, jar, solver hook
- [x] Verificación de fingerprints contra `tls.peet.ws` (`tests/` + baselines)
- [x] API requests-like: multipart, auth, cookies, redirecciones con `history`,
  reintentos, `tlsforge.requests` estilo curl_cffi
- [x] Pruebas: `go test ./core/`, 61 tests Python con `.so` falso, 9 e2e locales,
  13 tests de red
- [ ] HTTP/3 (QUIC) — fase F2
- [ ] Persistencia de cookies en disco y multipart por streaming — F2
- [ ] Distribución (¿`.so` opaco? ¿instalador?)
