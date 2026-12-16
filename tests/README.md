# Verificación de fingerprints

Este directorio comprueba que D4MN3D se parece **de verdad** a un navegador:
no solo el `User-Agent`, también el ClientHello (JA3/JA4), el ALPN y el
fingerprint HTTP/2 (SETTINGS y su orden, WINDOW_UPDATE, PRIORITY, orden de
pseudo-cabeceras y de cabeceras).

Todo se mide contra `https://tls.peet.ws/api/all`, que devuelve lo que el
servidor vio en el cable.

```
tests/
  baselines/<perfil>.json   fingerprint de referencia de cada perfil
  fixtures/peet_all_example.json  respuesta real de peet.ws (anonimizada), para tests offline
  servers/echo_server.py    servidor HTTP local de eco (tests sin red)
  servers/ws_server.py      servidor WebSocket local RFC 6455 (ws:// y wss://)
  servers/proxy_server.py   proxy local HTTP CONNECT (con auth) y SOCKS5 (con/sin auth)
  fixtures/localhost-*.pem  certificado/clave de pruebas para wss:// local
  test_echo.py              tests del servidor de eco (urllib + sockets)
  test_client_local.py      cliente real contra echo_server (sin red externa)
  test_websocket_local.py   WebSockets reales contra ws_server (sin red externa)
  test_proxy_local.py       HTTP/WSS/AsyncSession a través de proxies locales
  test_stress_local.py      concurrencia, cuerpos grandes, WebSockets y limpieza
  test_world.py             controles contra servicios públicos (network)
  test_fingerprint.py       tests de normalización (offline) y contra peet.ws (network)
  conftest.py               deja importables echo_server y fingerprint_core
  pytest.ini                registra el marker `network`
scripts/
  fingerprint_core.py       wrapper de compatibilidad sobre damned.diagnose
  fingerprint_report.py     CLI: generar baseline / comparar
  cloudflare_check.py       CLI: probar endpoints con challenge
  stress.py                 runner de estrés local configurable (tabla/JSON)
  world_check.py            runner de mundo real (PASS/FAIL/SKIP, JSON)
python/damned/diagnose.py parser de peet.ws, normalización, comparación y reglas por perfil
```

## Requisitos

- Python 3.9+ (probado con 3.12).
- Para los tests de red: el paquete `damned` importable y `dist/libdamned.so`
  construido (o `DAMNED_LIB` apuntando al `.so`).
- Los tests locales (`test_echo.py`, normalización) **no** necesitan `damned`
  ni red.

Los scripts añaden `<repo>/python` a `sys.path` automáticamente, así que también
funcionan sin `pip install -e .`:

```bash
export PYTHONPATH="$PWD/python"   # alternativa explícita
```

## Generar / regenerar un baseline

```bash
# 1) pide el fingerprint del perfil y lo guarda normalizado
python scripts/fingerprint_report.py \
    --profile chrome_155 \
    --url https://tls.peet.ws/api/all \
    --out tests/baselines/chrome_155.json
```

La tabla que imprime resume `ja3_hash`, `ja4`, versión TLS, ALPN, número de
cifrados, `akamai_fingerprint`, `settings`, `window_update`, `priority`,
`pseudo_order` y `header_order`.

Regenerar **todos** los perfiles:

```bash
for p in chrome_155 \
         firefox_144 firefox_147 firefox_148 firefox_153 firefox_154 firefox_155 \
         safari_26_0 safari_26_0_1 safari_27_0 safari_27_2 safari_ios_27_0; do
  python scripts/fingerprint_report.py --profile "$p" \
      --out "tests/baselines/$p.json"
done
# y copia los cambios a python/damned/_data/baselines/ (los usa Session.diagnose)
```

> Un baseline generado con un cliente roto congela el error. Los perfiles
> propios (`core/catalog.go`) se contrastan contra capturas reales
> (`curl_cffi`/navegador vía peet.ws) antes de fijar su baseline; los de Firefox
> 153/155 mantienen cabeceras de navegación semánticamente reales
> (`upgrade-insecure-requests`, `sec-fetch-dest: document`) aunque el preset de
> `curl_cffi` emita las de un fetch. Revisa `git diff`: el JSON es texto legible.

## Comparar contra un baseline

```bash
python scripts/fingerprint_report.py \
    --profile chrome_155 \
    --compare tests/baselines/chrome_155.json
```

Imprime una tabla `campo | estado | baseline | actual` con `OK`, `DIFF`, `SKIP`
(no aplica, p. ej. HTTP/2 en un perfil HTTP/1.1) o `MISSING` (el campo falta en
uno de los dos JSON). Para listas (cifrados, settings) añade el **índice del
primer cambio** y las longitudes.

Códigos de salida, útiles en CI:

| código | significado |
|---|---|
| 0 | todo OK, o baseline generado |
| 1 | hay `DIFF` en algún campo **crítico** |
| 2 | falta `damned`, error de red o respuesta con formato inesperado |

Campos críticos: `ja3_hash`, `ja4`, `tls_version`, `alpn`, `settings_ids`,
`window_update`, `priority`, `pseudo_order` (en Chrome/Edge/Opera/Brave
`ja3_hash` se marca `SKIP` con nota porque el orden de extensiones TLS varía
por conexión; JA4 sigue siendo crítico).
Informativos (se muestran pero no rompen): `ciphers`, `akamai_fingerprint`,
`header_order`.

## Tests

```bash
# Sin red: servidores de eco/WebSocket/proxy locales, estrés y normalización
PYTHONPATH=python DAMNED_LIB="$PWD/dist/libdamned.so" pytest tests -m "not network"

# Todo (incluye peet.ws, Cloudflare trace, WebSockets reales y HTTP/3 directo)
PYTHONPATH=python DAMNED_LIB="$PWD/dist/libdamned.so" pytest tests

# Solo tests de red
PYTHONPATH=python DAMNED_LIB="$PWD/dist/libdamned.so" pytest tests -m network -v

# Un perfil concreto
PYTHONPATH=python DAMNED_LIB="$PWD/dist/libdamned.so" pytest tests -m network -k chrome_155 -v

# Estrés local configurable (escala y métricas; --json para guardar)
PYTHONPATH=python python scripts/stress.py --workers 8 --requests 50 --json /tmp/stress.json

# Escala de los tests de estrés de pytest
PYTHONPATH=python DAMNED_LIB="$PWD/dist/libdamned.so" DAMNED_STRESS_SCALE=4 pytest tests/test_stress_local.py -q

# Mundo real: 12 perfiles, WebSocket público, HTTP/3 y descarga
PYTHONPATH=python python scripts/world_check.py --json /tmp/world.json
```

`test_proxy_local.py` levanta proxies locales (HTTP CONNECT con Basic auth y
SOCKS5 con/sin usuario) y verifica HTTP y `wss://` a través de ellos, el mapa
`proxies`, round-robin, fallo de autenticación y `AsyncSession`. El estrés y
los tests de mundo real no ocultan errores: cada escenario cuenta sus fallos y
`stress.py` / `world_check.py` salen con código 1 si hay alguno.

`test_profile_matches_baseline` exige coincidencia exacta de `ja3_hash`, `ja4`
(si el baseline lo tiene), `tls_version`, `alpn`, `settings_ids` (ids y orden),
`window_update`, `priority` y `pseudo_order`. Un `SKIP` no falla: significa que
el campo no aplica o no está en el baseline.

Los tests locales arrancan `echo_server.py` y `ws_server.py` en puertos
efímeros y verifican método, path, query, cuerpo (incluido chunked y binario),
orden de cabeceras y WebSockets reales sin salir a internet. `test_client_local.py` cubre además:

- multipart por streaming de 512 KiB con fuente no seekable;
- replay de una fuente seekable tras 307 y error explícito con una no seekable;
- error de la fuente de subida propagado al llamador;
- timeout de cabeceras, timeout de cuerpo y semántica de inactividad (una
  descarga que gotea no expira);
- timeout de CONNECT contra un proxy que no responde;
- `cancel_event` sincrónico con cabeceras, cuerpo y subida bloqueada;
- cancelación de una tarea `AsyncSession`;
- WebSockets locales `ws://`/`wss://`: handshake con perfil/headers/cookies/origen/subprotocolo, eco texto/binario y mensajes grandes, fragmentación con ping, cierre del servidor, rechazo 403, subprotocolo no ofrecido y TLS verificado con el certificado de pruebas.

## Interpretar un DIFF

| síntoma | causa probable |
|---|---|
| `ja3_hash` distinto | perfil `utls` incorrecto, o `utls` actualizó el ClientHello del navegador. Revisa la versión de `utls` y el `ClientHelloID` del perfil. En Chromium no es crítico: solo cambia el orden de extensiones; mira `ja4`. |
| `ja3_hash` OK pero `settings_ids` distinto | el TLS está bien, el HTTP/2 no: `fhttp` con `HTTP2Spec` mal configurado (orden o valores de SETTINGS). |
| `settings_ids` OK pero `header_order` distinto | cabeceras por defecto del perfil (`DefaultHeaders`/`HeaderOrder`) o una cabecera añadida por la petición. |
| `alpn` distinto | `["h2"]` vs `["h2","http/1.1"]`: revisa el ALPN del perfil y si se forzó `http_version`. |
| `priority` distinto | Chrome manda PRIORITY; Firefox/Safari no. Muchos perfiles fallan aquí si `Priority` es `nil` cuando no toca. |
| `window_update` distinto | el valor inicial debe ser exactamente el del navegador (Chrome: `1048510465` = 0x3E800001). |
| todo `SKIP` | la respuesta no traía bloque `http2` (conexión HTTP/1.1 o endpoint distinto). |
| `MISSING` | el baseline se generó con otra versión del formato; regenera el baseline. |

## `cloudflare_check.py`

Prueba endpoints públicos con cada perfil y clasifica por heurística de
contenido:

```bash
python scripts/cloudflare_check.py                          # todos los perfiles
python scripts/cloudflare_check.py --profiles chrome_155 --timeout 10
python scripts/cloudflare_check.py --urls "https://nowsecure.nl/,peet=https://tls.peet.ws/api/tls"
python scripts/cloudflare_check.py --json /tmp/cf.json
```

Veredictos: `PASSED` (200 sin marcadores), `CHALLENGE` (interstitial/Turnstile
en el body), `BLOCKED` (403/429/503 con marcador), `REDIRECT`, `OTHER` (HTTP
inesperado), `ERROR` (excepción, timeout, perfil inexistente).

`nowsecure.nl` es el endpoint de referencia (200 con la página real = pasado).
Los demos (`nopecha.com/demo/cloudflare`, `scrapingcourse.com`) muestran el
widget a propósito: ahí `CHALLENGE` es lo esperado. `tls.peet.ws/api/tls` y
`www.cloudflare.com/cdn-cgi/trace` son controles (sin challenge).

## Campos que dependen del formato de peet.ws

`fingerprint_core.normalize_peet()` es el único punto que conoce el JSON de
peet.ws. Depende de estos nombres:

| campo en el baseline | origen en peet.ws |
|---|---|
| `tls.ja3`, `tls.ja3_hash` | `tls.ja3`, `tls.ja3_hash` |
| `tls.ja4`, `tls.ja4_r` | `tls.ja4`, `tls.ja4_r` |
| `tls.tls_version` | `tls.tls_version_negotiated` (772 → `TLS 1.3`), si falta `tls_version_record` |
| `tls.alpn` | extensión `application_layer_protocol_negotiation` (clave `protocols`); si no, el prefijo de `tls.ja4` (`t13d3013h2_…` → `["h2"]`); si no, `http_version` |
| `tls.ciphers` | `tls.ciphers` (lista, en orden) |
| `tls.extensions` / `extension_ids` | `tls.extensions[].name`, con el id entre paréntesis |
| `http2.settings_ids` | `http2.akamai_fingerprint` (parte `3:100;4:65536;2:0`); fallback `sent_frames[].settings` |
| `http2.window_update` | `http2.akamai_fingerprint` (2ª parte) o `sent_frames` `WINDOW_UPDATE.increment` |
| `http2.priority` | frames `PRIORITY` de `sent_frames`; fallback 3ª parte de `akamai_fingerprint` (`0` = sin prioridad) |
| `http2.pseudo_order` | `sent_frames` → `HEADERS.headers` (los que empiezan por `:`); fallback letras `m,s,a,p` de `akamai_fingerprint` |
| `http2.header_order` | `sent_frames` → `HEADERS.headers` (los que no son pseudo) |
| `http2.akamai_fingerprint` | tal cual |

Si peet.ws cambia de formato:

```bash
curl -s https://tls.peet.ws/api/all | python -m json.tool | less
```

y ajusta solo `normalize_peet()` en `scripts/fingerprint_core.py`. Después
regenera los baselines y actualiza `tests/fixtures/peet_all_example.json`.

## Sin `damned`

Los tests de red se saltan y los scripts salen con código 2 explicando cómo
instalarlo. Nunca verás un traceback por ese motivo:

```
$ python scripts/fingerprint_report.py --profile chrome_155 --out /tmp/x.json
error: la peticion fallo (LibError): Could not load the damned native library (libdamned.so).
damned no está listo para usarse (falta el paquete o la libreria nativa).
  1) compila la libreria:  ./scripts/build.sh
  ...
```
