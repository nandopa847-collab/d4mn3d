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
  test_echo.py              tests del servidor de eco (urllib + sockets)
  test_fingerprint.py       tests de normalización (offline) y contra peet.ws (network)
  conftest.py               deja importables echo_server y fingerprint_core
  pytest.ini                registra el marker `network`
scripts/
  fingerprint_core.py       wrapper de compatibilidad sobre damned.diagnose
  fingerprint_report.py     CLI: generar baseline / comparar
  cloudflare_check.py       CLI: probar endpoints con challenge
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
for p in chrome_155 chrome_152 chrome_154 chrome_131 chrome_133 chrome_120 \
         firefox_144 firefox_147 firefox_148 firefox_153 firefox_154 firefox_155 firefox_120 \
         safari_26_0 safari_26_0_1 safari_27_0 safari_27_2 safari_16_0 \
         safari_ios_18_5 safari_ios_26_0 safari_ios_27_0 safari_ipad_15_6 \
         opera_91 brave_146 zalando_android_mobile; do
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
# Sin red: servidor de eco + normalización del fixture
pytest tests -m "not network"

# Todo (los perfiles sin baseline se saltan; los demás piden a peet.ws)
pytest tests

# Solo fingerprints de red (incluye HTTP/3 directo a cloudflare-quic.com)
pytest tests -m network -v

# Un perfil concreto
pytest tests -m network -k chrome_155 -v
```

`test_profile_matches_baseline` exige coincidencia exacta de `ja3_hash`, `ja4`
(si el baseline lo tiene), `tls_version`, `alpn`, `settings_ids` (ids y orden),
`window_update`, `priority` y `pseudo_order`. Un `SKIP` no falla: significa que
el campo no aplica o no está en el baseline.

Los tests locales arrancan `echo_server.py` en un puerto efímero y verifican
método, path, query, cuerpo (incluido chunked y binario) y el **orden** de las
cabeceras. `test_client_local.py` cubre además:

- multipart por streaming de 512 KiB con fuente no seekable;
- replay de una fuente seekable tras 307 y error explícito con una no seekable;
- error de la fuente de subida propagado al llamador;
- timeout de cabeceras, timeout de cuerpo y semántica de inactividad (una
  descarga que gotea no expira);
- timeout de CONNECT contra un proxy que no responde;
- `cancel_event` sincrónico con cabeceras, cuerpo y subida bloqueada;
- cancelación de una tarea `AsyncSession`.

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
