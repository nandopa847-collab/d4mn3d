# Benchmarks

Dos bancos de pruebas independientes:

| script | mide | necesita red |
|---|---|---|
| `perf.py` | rendimiento local (loopback) contra `curl_cffi`, `primp` y `requests` | no |
| `fingerprint.py` | huella TLS/HTTP2 real contra baselines y veredictos de Cloudflare | sí |

Ninguno de los dos "opina": devuelven cifras y las tablas de este documento se generan a partir de esas cifras. Si un cliente pierde, aparece perdiendo.

## `perf.py` — rendimiento local

El origen es `benchmarks/server` (Go): sirve `/small` (cuerpo fijo de 15 B) y `/bytes/<n>` (stream), por HTTP/1.1 y por TLS con ALPN `h2`. Corre en loopback a propósito: al eliminar la latencia de red, lo que se mide es el **coste propio del cliente** (puente Python, capa FFI, máquina de estados TLS/HTTP, reciclado de conexiones), no el RTT.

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

### Entorno de referencia

Las cifras de abajo se tomaron en:

- CPU: Intel Celeron N4120 @ 1.10 GHz (4 núcleos, máquina modesta y **compartida**)
- Kernel: Linux 7.3.6-arch1-2, glibc 2.44
- Python 3.12.16, Go 1.27.4
- `damned` 0.1.0 · `curl_cffi` 0.17.0 · `primp` 2.0.2 · `requests` 2.34.2
- Perfil: `chrome_152` (el más cercano con equivalente en los tres clientes impersonados)

> **Aviso de ruido.** Es una CPU de 4 núcleos a 1.1 GHz; con el escritorio ocupado las cifras se mueven ±30% entre corridas. Para comparar versiones, corre los tres clientes en la misma invocación (lo hace `perf.py`) y en una máquina ociosa. Los números absolutos de este documento no son extrapolables a un servidor.

### Resultados

Corrida completa (`--repeat 3`), 2026-12-16, guardada en `benchmarks/results/perf.json`:

| escenario | damned | curl_cffi | primp | requests |
|---|---|---|---|---|
| HTTP/1.1, 15 B, keep-alive | **1508 req/s** (p50 0.54 ms) | 1040 (p50 0.84 ms) | 3080 (p50 0.25 ms) | 668 (p50 1.33 ms) |
| HTTP/1.1, 15 B, cliente nuevo | 809 req/s (p50 1.17 ms) | **866** (p50 1.04 ms) | 1359 (p50 0.58 ms) | 561 (p50 1.70 ms) |
| HTTPS, 15 B, keep-alive | **986 req/s** (p50 0.88 ms) | 855 (p50 0.99 ms) | 2367 (p50 0.38 ms) | 459 (p50 1.94 ms) |
| HTTPS, 15 B, TLS nuevo | 175 req/s (p50 5.44 ms) | 128 (p50 7.33 ms) | **193** (p50 4.18 ms) | 45 (p50 20.26 ms) |
| HTTP/1.1, 1 MiB | **558 MB/s** (p50 1.75 ms) | 201 (p50 4.65 ms) | 338 (p50 2.79 ms) | 164 (p50 6.20 ms) |
| HTTP/1.1, 15 B, 8 hebras | 2211 req/s (p50 2.93 ms) | 800 (p50 8.68 ms) | **7570** (p50 0.82 ms) | 447 (p50 13.44 ms) |

Relativo a `damned` (más de 1.00 = más rápido que nosotros):

| escenario | curl_cffi | primp | requests |
|---|---|---|---|
| `http_small_keepalive` | x0.69 | x2.04 | x0.44 |
| `http_small_fresh` | x1.07 | x1.68 | x0.69 |
| `https_small_keepalive` | x0.87 | x2.40 | x0.47 |
| `https_small_fresh` | x0.73 | x1.11 | x0.26 |
| `http_bytes_1m` | x0.36 | x0.61 | x0.29 |
| `http_concurrent8` | x0.36 | x3.42 | x0.20 |

Arranque en frío (crear cliente + primer GET HTTPS): `damned` 5.9 ms · `curl_cffi` 8.9 ms · `primp` 3.2 ms · `requests` 19.2 ms.

### Lectura honesta

**Ganamos a `curl_cffi`** en 5 de 6 escenarios (keep-alive HTTP y HTTPS, TLS nuevo, 1 MiB y 8 hebras) y **perdemos** en `http_small_fresh` (x1.07), donde crear cliente y conectar por petición castiga más nuestro arranque. La diferencia grande está en cuerpo grande (x2.8) y concurrencia (x2.8).

**Ganamos a `primp`** solo en `http_bytes_1m` (x1.65). En peticiones pequeñas `primp` va **2–2.4x por delante**, y en 8 hebras **3.4x**.

**Contra `requests`** ganamos en los seis escenarios (x1.4 a x4.9), incluido `http_small_fresh` (x0.69 para `requests`), donde no paga TLS ni impersonación pero sí el coste de su capa Python.

Por qué `primp` gana en peticiones de 15 B (medido, no supuesto):

| capa | coste |
|---|---|
| Cliente HTTP/1.1 escrito a mano (1 write + 1 read, keep-alive) | ~113 µs |
| `net/http` / `fhttp` estándar | ~190–205 µs |
| Motor `damned` hoy (`Session.Do`, 15 B) | ~230 µs |
| Cruce fijo de la ABI `c-shared` desde un hilo externo a Go (ctypes) | ~40–48 µs |
| Lógica del wrapper Python (merge de headers, cookie jar, `Response`, parse de metadata) | ~100 µs |

`primp` hace ~209 µs de punta a punta porque su núcleo es Rust expuesto con PyO3: no paga travesía FFI por petición ni contención de GIL. `damned` es Go + `ctypes`, y esa arquitectura tiene un suelo más alto en peticiones minúsculas. Lo que sí escala es el cuerpo grande y el trabajo por debajo del GIL, y ahí vamos por delante.

Esto no afecta a corrección, huella ni función: afecta solo al techo de throughput cuando se piden **muchísimas respuestas pequeñas a latencia casi nula** (loopback o red local). Con RTT de internet el tiempo por petición lo domina la red y la diferencia se diluye.

### Optimizaciones que produjeron estas cifras

- Metadata de respuesta en **binario** (antes JSON) en `damned_response_meta`: una travesía ABI para metadata + cuerpo pequeño.
- `headerPlan` por sesión en `core/request.go`: sin reconstruir mapas ni recanonizar nombres en cada petición.
- Prefetch del cuerpo cuando `stream=False`; lectura de `.content` en bloques de 1 MiB.
- Buffer de lectura por hilo y reutilizado en `_ffi.py`.
- Cookie jar sin parseo de URL cuando está vacío.

Efecto medido en `session.get().content` (15 B, loopback): 681 µs → 485 µs. En el puente C: 422 µs → 293 µs.

## `fingerprint.py` — huella real

```bash
python benchmarks/fingerprint.py --profiles chrome_155,firefox_155,safari_27_2
python benchmarks/fingerprint.py --raw          # guarda la captura cruda de peet.ws
```

Compara la captura de `peet.ws` contra las baselines empaquetadas usando **la misma lógica que el usuario final** (`damned.diagnose.compare_fingerprints`), sin reglas privadas del benchmark. Campos críticos: `tls.peetprint_hash`, `tls.extensions`, `tls.ciphers`, `http2.*`, orden de headers. `tls.ja3_hash` es informativo: Chromium permuta el orden de extensiones a propósito.

Última corrida (2026-12-15, sujeta a cambios de peet.ws): `damned` 7/8 campos críticos en `chrome_155`, `firefox_155` y `safari_27_2`; `curl_cffi` 7/8 en `chrome_152`/`firefox_155` y 2/8 en `safari_27_0` (mapea a Chrome 152); `primp` 6/8 en `chrome_155` (peetprint distinto) y 7/8 en `chrome_152`/`firefox_153`.

Dos notas que hay que decir en voz alta:

1. **`nowsecure.nl` ya no discrimina.** Hoy devuelve *challenge* a todos los clientes, incluido `curl_cffi` con su Chrome real. Un benchmark que lo use como prueba de "pasamos Cloudflare" está midiendo el endpoint, no el cliente. `fingerprint.py` lo reporta como contexto, no como veredicto.
2. **La baseline `chrome_152` empaquetada viene de una captura de `curl_cffi`**, no de un Chrome real (se refrescó en `99cc536`). utls produce el mismo hello que `chrome_155`, cuya baseline sí coincide; por eso `chrome_152` aparece como `peetprint` distinto. Es un artefacto de la baseline, no del motor, y está pendiente de regenerar.

## Limitaciones

- Solo Linux x86_64; no hay mediciones en macOS, Windows ni arm64.
- Loopback: mide coste de cliente, no rendimiento de red real ni CDN.
- `perf.py` no cubre HTTP/3 ni proxies; esa validación vive en los tests y necesita un proveedor real (ver `docs/`).
- Máquina modesta y compartida: los valores absolutos sirven para comparar clientes en la misma corrida, no como promesa de throughput.
