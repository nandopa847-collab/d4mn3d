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
- `damned` 0.1.1 · `curl_cffi` 0.17.0 · `primp` 2.0.2 · `requests` 2.34.2
- Perfil: `chrome_155`

> **Aviso de ruido.** Es una CPU de 4 núcleos a 1.1 GHz; con el escritorio ocupado las cifras se mueven ±30% entre corridas. Para comparar versiones, corre los tres clientes en la misma invocación (lo hace `perf.py`) y en una máquina ociosa. Los números absolutos de este documento no son extrapolables a un servidor.

### Resultados

Corrida completa (`--repeat 3`), 2026-12-16, guardada en `benchmarks/results/perf.json`:

| escenario | damned | curl_cffi | primp | requests |
|---|---|---|---|---|
| HTTP/1.1, 15 B, keep-alive | 1931 req/s (p50 0.48 ms) | 1441 (p50 0.68 ms) | **5343 req/s** (p50 0.18 ms) | 845 (p50 1.15 ms) |
| HTTP/1.1, 15 B, cliente nuevo por petición | 1166 req/s (p50 0.79 ms) | 1224 (p50 0.80 ms) | **2788 req/s** (p50 0.34 ms) | 679 (p50 1.45 ms) |
| HTTPS, 15 B, keep-alive | 1751 req/s (p50 0.54 ms) | 1112 (p50 0.83 ms) | **3088 req/s** (p50 0.32 ms) | 814 (p50 1.19 ms) |
| HTTPS, 15 B, cliente y TLS nuevos por petición | 216 req/s (p50 4.37 ms) | 254 (p50 3.85 ms) | **370 req/s** (p50 2.64 ms) | 61 (p50 16.16 ms) |
| HTTP/1.1, 1 MiB, keep-alive | **749 MB/s** (p50 1.33 ms) | 377 (p50 2.42 ms) | 447 (p50 2.19 ms) | 250 (p50 3.91 ms) |
| HTTP/1.1, 15 B, 8 hebras | 3616 req/s (p50 1.90 ms) | 1322 (p50 5.49 ms) | **12112 req/s** (p50 0.55 ms) | 803 (p50 5.84 ms) |

Relativo a `damned` (más de 1.00 = más rápido que nosotros):

| escenario | curl_cffi | primp | requests |
|---|---|---|---|
| `http_small_keepalive` | x0.75 | x2.77 | x0.44 |
| `http_small_fresh` | x1.05 | x2.39 | x0.58 |
| `https_small_keepalive` | x0.63 | x1.76 | x0.46 |
| `https_small_fresh` | x1.17 | x1.71 | x0.28 |
| `http_bytes_1m` | x0.50 | x0.60 | x0.33 |
| `http_concurrent8` | x0.37 | x3.35 | x0.22 |

Arranque en frío (crear cliente + primer GET HTTPS): `damned` 5.5 ms · `curl_cffi` 4.5 ms · `primp` 2.9 ms · `requests` 18.7 ms.

Esta corrida se hizo con la máquina más ociosa que la anterior: los valores absolutos subieron entre 25% y 40% en **todos** los clientes, `damned` incluido. Lo comparable son las relaciones de una misma invocación.

### Lectura honesta

**Ganamos a `curl_cffi`** en 4 de 6 escenarios (keep-alive HTTP y HTTPS, 1 MiB y 8 hebras) y **perdemos** en los dos de cliente nuevo: `http_small_fresh` (x1.05) y `https_small_fresh` (x1.17), donde crear cliente y conectar por petición castiga más nuestro arranque. La diferencia grande está en cuerpo grande (x2.0) y concurrencia (x2.7).

**Ganamos a `primp`** solo en `http_bytes_1m` (x1.67). En peticiones pequeñas `primp` va **1.7–2.8x por delante**, y en 8 hebras **3.35x**.

**Contra `requests`** ganamos en los seis escenarios (x1.7 a x4.5), incluido `http_small_fresh` (x0.58 para `requests`), donde no paga TLS ni impersonación pero sí el coste de su capa Python.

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

Última corrida (2026-12-16, sujeta a cambios de peet.ws), guardada en `benchmarks/results/fingerprint.json`: `damned` 7/8 campos críticos en `chrome_155`, `firefox_155` y `safari_27_2`; `curl_cffi` 7/8 en `firefox_155` y 2/8 en `safari_27_0`; `primp` 6/8 en `chrome_155` (peetprint distinto) y 7/8 en `firefox_153`. `primp` 2.0.2 ya no acepta el perfil `safari_26_0`, así que ese caso se omite.

**`nowsecure.nl` ya no discrimina.** Hoy devuelve *challenge* a todos los clientes, incluido `curl_cffi` con su Chrome real. Un benchmark que lo use como prueba de "pasamos Cloudflare" está midiendo el endpoint, no el cliente. `fingerprint.py` lo reporta como contexto, no como veredicto.

## Limitaciones

- Solo Linux x86_64; no hay mediciones en macOS, Windows ni arm64.
- Loopback: mide coste de cliente, no rendimiento de red real ni CDN.
- `perf.py` no cubre HTTP/3 ni proxies; esa validación vive en los tests y necesita un proveedor real (ver `docs/`).
- Máquina modesta y compartida: los valores absolutos sirven para comparar clientes en la misma corrida, no como promesa de throughput.
