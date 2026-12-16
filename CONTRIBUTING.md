# Contribuir a D4MN3D

Gracias por ayudar. El proyecto es pequeño y directo: motor en Go (`core/`),
puente C (`bridge/`), API Python (`python/damned/`) y pruebas de
comportamiento (`python/tests/`, `tests/`).

## Entorno

Requisitos:

- Go 1.27+ con cgo habilitado y un compilador C (`gcc` o `clang`).
- Python 3.9+ (probado con 3.12) y `pytest` para las pruebas.

```bash
python scripts/build.py
pip install -e python
```

En Windows usa mingw-w64 (cgo no funciona con MSVC). `./scripts/build.sh` hace
lo mismo.

## Pruebas

```bash
# Motor Go y puente C
CGO_ENABLED=1 go vet ./core/ ./bridge/
CGO_ENABLED=1 go test ./core/ ./bridge/ -count=1

# Python con biblioteca nativa simulada (rápido, sin red ni .so)
PYTHONPATH=python python -m pytest python/tests -q

# Integración local con el .so real (eco, WebSockets y proxies, sin red)
PYTHONPATH=python DAMNED_LIB="$PWD/dist/libdamned.so" python -m pytest tests -m "not network" -q

# Estrés local y mundo real (opcional)
PYTHONPATH=python python scripts/stress.py
PYTHONPATH=python python scripts/world_check.py

# Red real: huellas, Cloudflare trace, WebSockets y HTTP/3
PYTHONPATH=python DAMNED_LIB="$PWD/dist/libdamned.so" python -m pytest tests -m network -q
```

`python/tests/conftest.py` sustituye la biblioteca nativa por `mocklib.c`, así
que no mezcles las dos suites en un mismo proceso de pytest.

## Cómo añadir o actualizar un perfil

Los perfiles actuales viven en `core/catalog.go` + `core/catalog_specs.go`
(ClientHello/HTTP2 propios) y `defaultsFor` en `core/profile.go` (cabeceras).
Cada perfil nuevo debe contrastarse con una captura real y añadir su baseline.

Para un perfil nuevo, añade también su nombre a `PROFILES` en
`tests/test_fingerprint.py` y regenera los baselines (desde captura real o desde
el cliente ya validado):

```bash
PYTHONPATH=python python scripts/fingerprint_report.py \
    --profile chrome_155 \
    --out tests/baselines/chrome_155.json
cp tests/baselines/chrome_155.json python/damned/_data/baselines/chrome_155.json
```

Los baselines de `tests/baselines/` y `python/damned/_data/baselines/` deben
ser idénticos (`diff -rq tests/baselines python/damned/_data/baselines`).

Compara el `git diff` antes de commitear: un baseline generado con un motor roto
congela el error. `Session.diagnose()` usa esos baselines empaquetados.

## Reglas del proyecto

- La API pública se consume solo desde Python (stdlib + `ctypes`); Go no se
  expone. Un cambio de ABI se documenta primero en `CONTRACTS.md`.
- Nada de resolver retos JavaScript dentro de la librería: el hook `solver=`
  conecta servicios externos y nunca inventa una victoria.
- Cero telemetría y cero llamadas a casa.
- Respeta el orden de cabeceras y los defaults de cada perfil: son parte de la
  huella.
- Añade una prueba para cada arreglo; los cambios de motor van con `go test` y
  con la suite local.

## Commits y PRs

- Un cambio lógico por commit, mensaje en imperativo (`fix: ...`, `feat: ...`).
  Asunto en minúscula de 72 caracteres como máximo; cuerpo solo si hace falta
  explicar el porqué, en pocas líneas. `scripts/check_commit.py` lo comprueba.
- Antes de abrir un PR: `gofmt -l core bridge` vacío, `go vet`, `go test` y las
  dos suites de pytest en verde.
- Los cambios solo de documentación no necesitan prueba.

## Empaquetado y release

```bash
./scripts/check_wheel.sh   # construye y prueba la rueda de esta plataforma
```

Las ruedas de Linux (x86_64/aarch64), macOS (x86_64/arm64) y Windows x64 se
construyen, prueban y publican en `.github/workflows/release.yml` al subir un tag
`v*` (trusted publishing de PyPI, entorno `pypi`). Antes, sube la versión en
`python/pyproject.toml` y `python/damned/__init__.py` (`scripts/check_version.py`
lo comprueba):

```bash
git tag v0.1.0 && git push origin v0.1.0
```

## Licencia

Al contribuir aceptas que tu aportación se publique bajo la licencia MIT del
repositorio (`LICENSE`).
