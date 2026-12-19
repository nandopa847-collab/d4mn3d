# Desarrollo

## Estructura del repositorio

| Directorio | Contenido |
| --- | --- |
| `core/` | Motor Go: perfiles, TLS, HTTP/2, HTTP/3, WebSocket, cookies de red, Alt-Svc, ECH, cachés. |
| `bridge/` | ABI C exportada (`libdamned`) para Python y otras capas. |
| `python/damned/` | Paquete Python: `Session`, `AsyncSession`, `Response`, cookies, solver, diagnóstico. |
| `third_party/quic-go-utls/` | Fork local del stack QUIC/HTTP3 con uTLS. |
| `tests/` | Servidores locales de eco, WebSocket y proxies; tests de integración y de red. |
| `python/tests/` | Tests unitarios del paquete Python. |
| `scripts/` | Compilación, validación de versión/rueda y comprobaciones de estrés. |
| `docs/` y `mkdocs.yml` | Esta documentación (MkDocs Material). |

## Compilar

Requisitos: Go 1.27+ con cgo y `gcc`/`clang`.

```bash
python scripts/build.py
```

Genera `dist/libdamned.so` (o `.dylib` / `damned.dll`) y `dist/libdamned.h`, y copia la librería a `python/damned/_lib/`. En POSIX compila además `python/damned/_fast.c` como `_lib/_damnedfast.so`, la extensión opcional que acelera el camino caliente; si no se puede compilar, Python usa ctypes sin más.

Para editar el paquete en modo desarrollo:

```bash
pip install -e python
```

## Tests

```bash
PYTHONPATH=python python -m pytest python/tests -q
PYTHONPATH=python DAMNED_LIB="$PWD/dist/libdamned.so" python -m pytest tests -m "not network" -q
PYTHONPATH=python DAMNED_LIB="$PWD/dist/libdamned.so" python -m pytest tests -m network -q
go test ./core/ ./bridge/
```

`tests/` levanta servidores locales de eco HTTP, WebSocket (`ws://` y `wss://` con certificado de pruebas) y proxies HTTP CONNECT / SOCKS5. Los tests marcados `network` consultan servicios públicos (HTTPS, WebSockets, HTTP/3 y descargas).

Los fuzzers de `core/` cubren Alt-Svc, ECH/DoH, MASQUE, SOCKS5 UDP y WebSocket. Se ejecutan con `go test ./core/ -run='^$' -fuzz=FuzzDNSQueryHost -fuzztime=10s` (o el target `Fuzz*` que se quiera).

## Otras comprobaciones

```bash
PYTHONPATH=python python scripts/stress.py
PYTHONPATH=python python scripts/world_check.py
./scripts/check_wheel.sh
python scripts/check_version.py
```

`scripts/stress.py` mide concurrencia, cuerpos grandes y WebSockets en loopback con salida JSON opcional. `scripts/world_check.py` verifica HTTPS, WebSockets, HTTP/3 y descargas contra servicios públicos. `check_wheel.sh` construye la rueda y comprueba su contenido; `check_version.py` valida que las versiones de `python/pyproject.toml` y `python/damned/__init__.py` coinciden.

## Documentación

Esta documentación usa MkDocs Material. El contenido vive en `docs/` en Markdown y la navegación en `mkdocs.yml`. El workflow `.github/workflows/docs.yml` la publica en GitHub Pages al hacer push a `master`.

Para previsualizarla en local:

```bash
python -m pip install -r requirements-docs.txt
mkdocs serve
```

Para comprobar la build (trata los avisos como errores):

```bash
mkdocs build --strict
```

## Estilo

Los mensajes de commit siguen el formato convencional y el repositorio incluye `scripts/check_commit.py`; ver `CONTRIBUTING.md`.
