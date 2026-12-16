# D4MN3D — especificación

Librería de cliente HTTP con **impersonación de navegador real** (TLS + HTTP/2 + orden de cabeceras),
pensada para pasar Cloudflare / Akamai / DataDome / PerimeterX sin ser detectada.
API en Python inspirada en `requests` / `curl_cffi`.

## Decisiones de arquitectura (cerradas)

| Pieza | Decisión | Motivo |
|---|---|---|
| Núcleo de red | **Go** con `github.com/bogdanfinn/utls` + `github.com/bogdanfinn/fhttp` | Son los forks mantenidos que hoy usan las herramientas que pasan Cloudflare. `utls` da ClientHello (JA3/JA4) por perfil; `fhttp` da fingerprint HTTP/2 (SETTINGS, WINDOW_UPDATE, PRIORITY, orden de pseudo-cabeceras y HPACK). |
| Puente | **c-shared** (`go build -buildmode=c-shared`) con ABI C plana | Sin C++ ni toolchain raro. Un `.so` por plataforma. |
| Consumo desde Python | **ctypes** (stdlib) | Cero dependencias de build para el usuario. |
| API Python | `Session` / `AsyncSession` estilo `requests`, `impersonate="chrome_155"` | Familiar y compatible mentalmente con `curl_cffi`. |
| Async | `loop.run_in_executor` sobre la ABI bloqueante | Simple, correcto y cancelable. |
| Plataforma | Linux x86_64 primero; macOS/Windows después | Es donde estamos. |

### No-objetivos de la v1
- Reemplazo literal de `requests` (no habrá `requests.adapters`).
- Descifrado TLS ni nada que requiera claves.
- Ejecutar JavaScript o resolver captchas dentro de la librería (hay hook
  `solver=` para conectar servicios externos).

## Capas

```
python/damned/          API pública (ctypes -> .so)
        │
   libdamned.so         ABI C: damned_session_new / damned_request / damned_response_read ...
        │
bridge/                   package main, //export, traducción JSON <-> Go
        │
core/                     motor: perfiles, sesión, transporte HTTP/1.1 y HTTP/2
```

## Perfiles soportados (v1)

`core/catalog.go` es el catálogo propio y tiene precedencia: define ClientHello,
HTTP/2 y cabeceras por defecto de navegadores actuales, verificados contra
capturas reales (JA3/JA4, SETTINGS, WINDOW_UPDATE, pseudo-cabeceras):

```
chrome_155
firefox_144  firefox_147  firefox_148  firefox_153  firefox_154  firefox_155
safari_26_0  safari_26_0_1  safari_27_0  safari_27_2  safari_ios_27_0
```

Los nombres históricos de `tls-client v1.18.1` se conservan en una tabla de
compatibilidad vendorizada (`internal/legacyprofiles`, BSD-3 con atribución),
sin importar el módulo `tls-client`. Principales:

```
chrome_133   chrome_131   chrome_120   chrome_152   chrome_154
firefox_120  safari_16_0  safari_ios_18_5  safari_ios_26_0  safari_ipad_15_6
opera_91     brave_146    zalando_android_mobile  nike_ios_mobile
```

(`ProfileNames()` devuelve la unión completa.)

Alias aceptados: `chrome` → `chrome_155`, `firefox` → `firefox_155`,
`safari` → `safari_27_2`, `ios` → `safari_ios_27_0`, `default` → `chrome_155`,
`ipad`, `opera`, `brave`, `android`, y variantes `chrome155`/`safari27_2`.
Cada perfil define, **de forma coherente entre sí**:
1. `utls.ClientHelloID` (ClientHello / JA3 / JA4).
2. ALPN.
3. Fingerprint HTTP/2: SETTINGS iniciales y su orden, WINDOW_UPDATE, PRIORITY, tamaño de frame, orden de pseudo-cabeceras, tabla HPACK.
4. Orden de cabeceras por defecto (`HeaderOrder`) y valores por defecto de `user-agent`, `sec-ch-ua`, `accept`, etc.
5. Si el perfil es HTTP/1.1-only (okhttp puede ir en h2; configurable).

## Qué hará a D4MN3D mejor que curl_cffi / primp

1. **HTTP/2 exacto, no aproximado.** SETTINGS y su orden, WINDOW_UPDATE, PRIORITY,
   orden de pseudo-cabeceras y tabla HPACK por perfil. Es el fallo más común de
   `curl_cffi` (nghttp2 parcheado a medias).
2. **Catálogo propio verificado, no una tabla ajena.** `core/catalog.go` define
   los perfiles actuales (Chrome 155, Firefox 155, Safari 27.x) a partir de
   capturas reales y los valida con `tests/baselines`; los nombres antiguos de
   `tls-client` quedan como compatibilidad vendorizada sin dependencia del
   módulo. Actualizar un navegador = añadir/ajustar su entrada y regenerar su
   baseline, sin esperar a un fork de terceros.
3. **Autodiagnóstico por capa.** `Session.diagnose()` pide a un endpoint de eco qué
   ven el servidor (JA3, JA4, SETTINGS, orden de cabeceras, protocolo) y lo compara
   con el baseline del perfil. Dice *en qué capa* te detectan, en vez de adivinar.
4. **HTTP/3 (QUIC)** con parámetros de transporte por perfil (F2, implementado).
   Ni `curl_cffi` lo tiene. Usa un fork local de `quic-go` + `utls` con
   ClientHello/TP/SETTINGS/GREASE/PRIORITY_UPDATE por familia; modo `"3"` con
   fallback a H2/H1 y `"3only"` estricto. Safari H3 usa supuestos conservadores
   (sin captura directa). Sobre proxies no se manda UDP directo: `http://`/
   `https://` usan MASQUE CONNECT-UDP sobre HTTP/2 y, si el proxy no ofrece túnel,
   se cae a H2/H1 por el mismo proxy o falla en estricto.
5. **Capa 4 enchufable.** Turnstile/JS **no se resuelve sin navegador**, y eso no es
   una limitación de esta librería sino del protocolo. Se expone
   `Session(solver=callable|url)` para conectar un solver externo (el que ya exista)
   cuando la respuesta sea un challenge; la librería nunca finge que lo resolvió.
6. **Abierta y sin telemetría.** Código público (MIT), sin llamadas a casa ni
   "actualización de perfiles" en runtime. El `.so` se compila local desde el
   código; el paquete Python solo usa la stdlib.

## Fases

- **F1 (hecha):** motor + puente + paquete Python + verificación de fingerprints.
  Verificado: `Session(impersonate="chrome_155").get("https://tls.peet.ws/api/all")`
  devuelve ja3/ja4/http2 coherentes con Chrome real, y los perfiles difieren entre sí.
- **F1.5 (hecha):** hook `solver=` y errores tipados de extremo a extremo;
  `Session.diagnose()` con baselines empaquetados y reglas por navegador (JA3
  `SKIP` en Chromium, GREASE normalizado); cookies persistentes en
  `cookies.txt`; `verify=<ruta CA>` también en HTTP/2; `impersonate=` por
  petición; coherencia de cabeceras por salto de redirección.
- **F2 (casi cerrada):** HTTP/3/QUIC con parámetros de transporte por perfil
  implementado (Chrome 155 / Firefox 144-155 capturados; Safari conservador;
  fallback H2/H1 y solo HTTPS estricto; proxy SOCKS5 UDP ASSOCIATE y MASQUE
  CONNECT-UDP sobre HTTP/2 para `http://`/`https://`, con rechazo explícito de
  UDP directo). También están hechos el multipart por streaming,
  los timeouts finos (connect separado, inactividad de cabeceras y timeout
  ocioso por lectura), la cancelación (`cancel_event`/tareas async) y la
  rotación round-robin de proxies. Queda health-check/reintento de proxy y
  validar MASQUE contra un proveedor real (los de prueba descartan QUIC o
  rechazan UDP ASSOCIATE).
- **F3 (en curso):** CI (`.github/workflows/ci.yml`) y release
  (`.github/workflows/release.yml`) con wheel `py3-none-manylinux_2_28_x86_64`
  que empaqueta `libdamned.so`, comprobación de tag/versión y smoke test;
  `./scripts/check_wheel.sh` para validar el wheel en local. Quedan la
  configuración del trusted publisher en PyPI y los wheels de otras
  plataformas (macOS/Windows/arm64).

## Riesgos conocidos

- `utls`/`fhttp` cambian de API entre versiones: pinear versiones y aislar en `core/profile.go`.
- HTTP/2: `fhttp2.Transport.DialTLS` no recibe el contexto de la petición, así que el `connect_timeout` por petición no llega al dial; en H2 se aplica el timeout de conexión de la sesión. En H1/H3 sí se respeta el de la petición.
- Los perfiles caducan (Chrome se actualiza cada 4 semanas): el catálogo y sus baselines se actualizan por separado; `internal/legacyprofiles` es una foto fija de compatibilidad y no debe recibir perfiles nuevos.
- Un fingerprint TLS correcto con HTTP/2 incoherente **también** se detecta. Por eso `fhttp` es obligatorio, no opcional.
- c-shared con cgo no permite `-race` ni `CGO_ENABLED=0`; documentar.
