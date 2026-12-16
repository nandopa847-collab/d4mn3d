# Contribuir a D4MN3D

Gracias por ayudar. El proyecto es pequeño y directo: motor en Go (`core/`),
puente C (`bridge/`), API Python (`python/damned/`) y pruebas de
comportamiento (`python/tests/`, `tests/`).

## Entorno

Requisitos:

- Go 1.27+ con cgo habilitado y un compilador C (`gcc` o `clang`).
- Python 3.9+ (probado con 3.12) y `pytest` para las pruebas.

```bash
./scripts/build.sh                 # genera dist/libdamned.so y lo copia a python/damned/_lib/
pip install -e python              # opcional, para usar el paquete instalado
```

## Pruebas

```bash
# Motor Go
CGO_ENABLED=1 go vet ./core/ ./bridge/
CGO_ENABLED=1 go test ./core/ -count=1

# Python con biblioteca nativa simulada (rápido, sin red ni .so)
PYTHONPATH=python python -m pytest python/tests -q

# Integración local con el .so real (servidor de eco, sin red)
PYTHONPATH=python DAMNED_LIB="$PWD/dist/libdamned.so" python -m pytest tests -m "not network" -q

# Huellas reales contra tls.peet.ws (opcional, necesita red)
PYTHONPATH=python DAMNED_LIB="$PWD/dist/libdamned.so" python -m pytest tests -m network -q
```

`python/tests/conftest.py` sustituye la biblioteca nativa por `mocklib.c`, así
que no mezcles las dos suites en un mismo proceso de pytest.

## Cómo añadir o actualizar un perfil

Los perfiles actuales viven en `core/catalog.go` + `core/catalog_specs.go`
(ClientHello/HTTP2 propios) y `defaultsFor` en `core/profile.go` (cabeceras).
Cada perfil nuevo debe contrastarse con una captura real y añadir su baseline.
`internal/legacyprofiles` es una foto fija de `tls-client v1.18.1` solo para
nombres históricos; no añadas perfiles ahí ni reimportes el módulo
`tls-client`.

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
- Antes de abrir un PR: `gofmt -l core bridge` vacío, `go vet`, `go test` y las
  dos suites de pytest en verde.
- Los cambios solo de documentación no necesitan prueba.

## Empaquetado y release

El wheel incluye `damned/_lib/libdamned.so`, por eso es de plataforma
(`py3-none-manylinux_2_28_x86_64`) aunque el código Python sea puro.

```bash
./scripts/check_wheel.sh
```

Ese script compila el `.so`, genera el wheel con `python -m build`, comprueba el
tag `py3-none-*`, lo instala en un venv limpio y ejecuta `scripts/wheel_smoke.py`
(servidor HTTP local, sin red). Para un wheel realmente *manylinux* hay que
compilar dentro del contenedor `quay.io/pypa/manylinux_2_28_x86_64`, que es lo
que hace `.github/workflows/release.yml`: instala Go, construye, empaqueta y
ejecuta `auditwheel repair` para retaggear.

Para publicar:

1. Sube la versión en `python/pyproject.toml` (`project.version`).
2. Crea y sube el tag: `git tag v0.1.0 && git push origin v0.1.0`.
3. El workflow comprueba que el tag coincide con la versión, construye el wheel,
   lo prueba y lo publica en PyPI y en la GitHub Release.

La publicación usa *trusted publishing* (OIDC), sin tokens: en PyPI, configura
el publisher del proyecto `damned` con repositorio, workflow `release.yml` y
entorno `pypi`. El entorno `pypi` debe existir también en GitHub.

## Licencia

Al contribuir aceptas que tu aportación se publique bajo la licencia MIT del
repositorio (`LICENSE`).
