# Benchmarks

Dos bancos de pruebas independientes:

| script | mide | necesita red |
|---|---|---|
| `perf.py` | rendimiento local (loopback) contra `curl_cffi`, `primp` y `requests` | no |
| `fingerprint.py` | huella TLS/HTTP2 real contra baselines y veredictos de Cloudflare | sí |

Ninguno de los dos "opina": devuelven cifras y las tablas de este documento se generan a partir de esas cifras. Si un cliente pierde, aparece perdiendo.

## `perf.py` — rendimiento local

El origen es `benchmarks/server` (Go): sirve `/small` (cuerpo fijo de 15 B), `/bytes/<n>` (stream) y `/stats`, por HTTP/1.1, por TLS con ALPN `h2` y por HTTP/3 sobre QUIC/UDP con ALPN `h3`. Corre en loopback a propósito: al eliminar la latencia de red, lo que se mide es el **coste propio del cliente** (puente Python, capa FFI, máquina de estados TLS/HTTP/QUIC, reciclado de conexiones), no el RTT.

```bash
python benchmarks/perf.py                       # todos los clientes, 3 pasadas
python benchmarks/perf.py --quick               # una pasada, menos peticiones
python benchmarks/perf.py --clients damned,curl_cffi --quick
python benchmarks/perf.py --repeat 3 --json benchmarks/results/perf.json
```

Cada escenario calienta el cliente antes de medir, hace N peticiones y reporta la **mediana** de las pasadas. `conns_per_req` sale de los contadores del origen (`/stats`), así que un keep-alive real se ve como `0.00` y uno roto no se puede disimular. Las versiones de cada cliente, la CPU y la versión de Python se imprimen con los resultados y quedan en el JSON (`meta`).

### Escenarios

| id | qué mide |
|---|---|
| `http_small_keepalive` | coste por petición con la conexión ya establecida |
| `http_small_fresh` | crear cliente + conectar por petición (peor caso) |
| `https_small_keepalive` | lo mismo sobre TLS con negociación ALPN |
| `https_small_fresh` | TLS completo por petición (handshake incluido) |
| `http_bytes_1m` | throughput de cuerpo grande (MB/s) |
| `http_concurrent8` | 8 hebras, una sesión por hebra |
| `h3_small_keepalive` | HTTP/3 (QUIC), 15 B, keep-alive |
| `h3_small_fresh` | cliente, socket UDP y handshake QUIC nuevos por petición |
| `h3_bytes_1m` | throughput HTTP/3 de cuerpo grande (MB/s) |

En los escenarios `h3_*` solo aparecen los clientes que **de verdad** negocian HTTP/3: antes de medir, `perf.py` hace un GET por h3 y exige que el cliente confirme el protocolo (`HTTP/3.0` en `damned`, `30` en `curl_cffi`); si no lo consigue, lo omite con un aviso. `damned` usa `http_version="3only"`; `curl_cffi` 0.17.0 trae libcurl con ngtcp2/nghttp3 y usa `http_version="v3only"`. `primp` 2.0.2 no expone HTTP/3 y `requests` no lo soporta, así que se omiten.

### Entorno de referencia

Las cifras de abajo se tomaron en:

- CPU: Intel Celeron N4120 @ 1.10 GHz (4 núcleos, máquina modesta y **compartida**)
- Kernel: Linux 7.3.6-arch1-2, glibc 2.44
- Python 3.12.16, Go 1.27.4
- `damned` 0.1.1 · `curl_cffi` 0.17.0 · `primp` 2.0.2 · `requests` 2.34.2
- Perfil: `chrome_155`

> **Aviso de ruido.** Es una CPU de 4 núcleos a 1.1 GHz; con el escritorio ocupado las cifras se mueven ±30% entre corridas. Para comparar versiones, corre los tres clientes en la misma invocación (lo hace `perf.py`) y en una máquina ociosa. Los números absolutos de este documento no son extrapolables a un servidor.

### Resultados

Corrida completa (`--repeat 3`), 2026-12-19, guardada en `benchmarks/results/perf.json`:

| escenario | damned | curl_cffi | primp | requests |
|---|---|---|---|---|
| HTTP/1.1, 15 B, keep-alive | 2035 req/s (p50 0.43 ms) | 1165 req/s (p50 0.74 ms) | **4051 req/s** (p50 0.23 ms) | 585 req/s (p50 1.55 ms) |
| HTTP/1.1, 15 B, cliente nuevo por petición | 1294 req/s (p50 0.72 ms) | 960 req/s (p50 0.90 ms) | **2051 req/s** (p50 0.45 ms) | 461 req/s (p50 2.06 ms) |
| HTTPS, 15 B, keep-alive | 1936 req/s (p50 0.48 ms) | 926 req/s (p50 0.90 ms) | **2309 req/s** (p50 0.39 ms) | 553 req/s (p50 1.63 ms) |
| HTTPS, 15 B, cliente y TLS nuevos por petición | 183 req/s (p50 5.35 ms) | 209 req/s (p50 4.52 ms) | **293 req/s** (p50 3.27 ms) | 54 req/s (p50 18.10 ms) |
| HTTP/1.1, 1 MiB, keep-alive | **422 MB/s** (p50 2.36 ms) | 366 MB/s (p50 2.58 ms) | 345 MB/s (p50 3.01 ms) | 193 MB/s (p50 5.07 ms) |
| HTTP/1.1, 15 B, 8 hebras | 2926 req/s (p50 2.34 ms) | 926 req/s (p50 8.06 ms) | **7898 req/s** (p50 0.83 ms) | 654 req/s (p50 8.65 ms) |
| HTTP/3, 15 B, keep-alive | **1033 req/s** (p50 0.79 ms) | 750 req/s (p50 1.16 ms) | - | - |
| HTTP/3, 15 B, cliente y QUIC nuevos por petición | 140 req/s (p50 6.94 ms) | **154 req/s** (p50 6.34 ms) | - | - |
| HTTP/3, 1 MiB, keep-alive | **95 MB/s** (p50 10.25 ms) | 73 MB/s (p50 13.40 ms) | - | - |

Los escenarios `h3_*` ya forman parte de la corrida completa y del JSON. Esta pasada salió bastante más rápida que la anterior en todos los clientes, así que los absolutos mejoraron; aun así, al ser loopback en una máquina compartida solo son comparables las relaciones dentro de la misma invocación.

Relativo a `damned` (más de 1.00 = más rápido que nosotros):

| escenario | curl_cffi | primp | requests |
|---|---|---|---|
| `http_small_keepalive` | x0.57 | x1.99 | x0.29 |
| `http_small_fresh` | x0.74 | x1.59 | x0.36 |
| `https_small_keepalive` | x0.48 | x1.19 | x0.29 |
| `https_small_fresh` | x1.14 | x1.60 | x0.29 |
| `http_bytes_1m` | x0.87 | x0.82 | x0.46 |
| `http_concurrent8` | x0.32 | x2.70 | x0.22 |
| `h3_small_keepalive` | x0.73 | - | - |
| `h3_small_fresh` | x1.10 | - | - |
| `h3_bytes_1m` | x0.77 | - | - |

Arranque en frío (crear cliente + primer GET HTTPS): `damned` 5.9 ms · `curl_cffi` 5.3 ms · `primp` 4.3 ms · `requests` 20.5 ms.

### Lectura honesta

**Ganamos a `curl_cffi`** en 5 de 6 escenarios HTTP/1.1 (keep-alive HTTP y HTTPS, cliente nuevo, 1 MiB y 8 hebras) y **perdemos** solo en `https_small_fresh` (x1.14), donde el handshake TLS por petición aún castiga más nuestro arranque. En HTTP/3 ganamos keep-alive (x0.73) y 1 MiB (x0.77); en QUIC nuevo por petición `curl_cffi` va x1.10 por delante.

**Ganamos a `primp`** solo en `http_bytes_1m` (`primp` x0.82). En peticiones pequeñas y TLS fresco `primp` va **1.2–2.7x por delante**, y en 8 hebras **2.7x**.

**Contra `requests`** ganamos en los seis escenarios HTTP/1.1 (`requests` x0.22–0.46), incluido `http_small_fresh`, donde no paga TLS ni impersonación pero sí el coste de su capa Python.

Por qué `primp` gana en peticiones de 15 B (desglose medido en la corrida de 0.1.0):

| capa | coste |
|---|---|
| Cliente HTTP/1.1 escrito a mano (1 write + 1 read, keep-alive) | ~113 µs |
| `net/http` / `fhttp` estándar | ~190–205 µs |
| Motor `damned` hoy (`Session.Do`, 15 B) | ~230 µs |
| Cruce fijo de la ABI `c-shared` desde un hilo externo a Go (ctypes) | ~40–48 µs |
| Lógica del wrapper Python (merge de headers, cookie jar, `Response`, parse de metadata) | ~100 µs |

`primp` hace ~209 µs de punta a punta porque su núcleo es Rust expuesto con PyO3: no paga travesía FFI por petición ni contención de GIL. `damned` es Go + `ctypes`, y esa arquitectura tiene un suelo más alto en peticiones minúsculas. Lo que sí escala es el cuerpo grande y el trabajo por debajo del GIL, y ahí vamos por delante.

Esto no afecta a corrección, huella ni función: afecta solo al techo de throughput cuando se piden **muchísimas respuestas pequeñas a latencia casi nula** (loopback o red local). Con RTT de internet el tiempo por petición lo domina la red y la diferencia se diluye.

### HTTP/3 en loopback

`benchmarks/server` escucha también en UDP (`-h3`, por defecto `127.0.0.1:0`), anuncia `h3` en su JSON de arranque junto a `http` y `https`, y sirve las mismas rutas con `http3.Server` de `quic-go-utls` y el certificado autofirmado con ALPN `h3`. `perf.py` incluye los tres escenarios `h3_*` en la corrida completa y en `--quick`; el esquema JSON (`meta.origin.h3`, `meta.h3_clients`) es compatible con el formato anterior.

Es loopback, como el resto: mide lo que cuesta al cliente abrir un QUIC nuevo y mover peticiones sobre él, no el RTT ni la congestión de una red real. Si un cliente no habla HTTP/3 (o su versión instalada no puede), su celda queda en `-` y el motivo se imprime en stderr.

### Medición en otras plataformas

`.github/workflows/bench.yml` (solo `workflow_dispatch`) compila la librería con `scripts/build.py` e instala los clientes de benchmark en Linux x86_64 (`ubuntu-latest`), macOS arm64 (`macos-15`), macOS x86_64 (`macos-15-intel`) y Windows x86_64 (`windows-2022`, con mingw-w64 como en `wheel.yml`). En cada plataforma ejecuta `python benchmarks/perf.py --quick --json benchmarks/results/perf-<plataforma>.json` y sube el JSON como artefacto `perf-<plataforma>`. No se ejecuta en esta máquina: queda pendiente de una corrida manual en GitHub Actions para tener cifras reales de macOS/Windows/arm64.

### Optimizaciones que produjeron estas cifras

- Metadata de respuesta en **binario v2** en `damned_response_meta`: headers y campos fijos como blobs separados por NUL, cuerpo pequeño inline y buffer reutilizado con `sync.Pool`; una travesía ABI para metadata + cuerpo.
- Transports H1/H2/H3 **lazy** por sesión (`ensureH1/ensureH2/ensureH3`): no se construyen los que no se usan.
- `headerPlan` por sesión/modo en `core/request.go`, con template reutilizable de headers por defecto y lookup directo de cabeceras.
- Fast path de JSON en Python (`_encode_fields`/`_encode_request`) para el payload habitual de `damned_request`, sin `json.dumps` ni dict extra.
- Símbolos ctypes resueltos una vez y buffers thread-local en `_ffi.py`.
- Fast paths en `Session.request`/`_request_once`/`CaseInsensitiveHeaders`/`Response` para headers, cookies y metadata ya normalizados.
- Prefetch del cuerpo cuando `stream=False`; lectura de `.content` en bloques de 1 MiB.
- ECH/HTTP3 conserva PSK/session cache al usar Encrypted Client Hello.
- `damned_request_meta`: request + metadata + cuerpo inline en **una sola** travesía ABI (antes eran dos).
- `_damnedfast`: extensión CPython opcional que decodifica el meta v2 sin ctypes ni `_decode_meta` (fallback transparente a ctypes si falta).

La ganancia se nota sobre todo en keep-alive y cuerpo grande: en esta corrida `http_small_keepalive` quedó en ~2035 req/s (p50 0.43 ms) y `http_bytes_1m` en ~422 MB/s. El suelo de Python+ctypes sigue limitando requests diminutos frente a `primp`.

## `fingerprint.py` — huella real

```bash
python benchmarks/fingerprint.py --profiles chrome_155,firefox_155,safari_27_2
python benchmarks/fingerprint.py --raw          # guarda la captura cruda de peet.ws
```

Compara la captura de `peet.ws` contra las baselines empaquetadas usando **la misma lógica que el usuario final** (`damned.diagnose.compare_fingerprints`), sin reglas privadas del benchmark. Campos críticos: `tls.peetprint_hash`, `tls.extensions`, `tls.ciphers`, `http2.*`, orden de headers. `tls.ja3_hash` es informativo: Chromium permuta el orden de extensiones a propósito.

Última corrida (2026-12-16, sujeta a cambios de peet.ws), guardada en `benchmarks/results/fingerprint.json`: `damned` 7/8 campos críticos en `chrome_155`, `firefox_155` y `safari_27_2`; `curl_cffi` 7/8 en `firefox_155` y 2/8 en `safari_27_0`; `primp` 6/8 en `chrome_155` (peetprint distinto) y 7/8 en `firefox_153`. `primp` 2.0.2 ya no acepta el perfil `safari_26_0`, así que ese caso se omite.

**`nowsecure.nl` ya no discrimina.** Hoy devuelve *challenge* a todos los clientes, incluido `curl_cffi` con su Chrome real. Un benchmark que lo use como prueba de "pasamos Cloudflare" está midiendo el endpoint, no el cliente. `fingerprint.py` lo reporta como contexto, no como veredicto.

## Limitaciones

- Solo hay mediciones publicadas en Linux x86_64; el workflow `bench.yml` está preparado para macOS arm64/x86_64 y Windows x86_64, pero no se ha ejecutado todavía.
- Loopback: mide coste de cliente, no rendimiento de red real ni CDN.
- `perf.py` no cubre proxies; HTTP/3 se mide solo en loopback, sin proveedor real.
- Máquina modesta y compartida: los valores absolutos sirven para comparar clientes en la misma corrida, no como promesa de throughput.
