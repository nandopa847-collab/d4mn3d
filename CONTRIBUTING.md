# Contribuir a tlsforge

Gracias por ayudar. El proyecto es pequeño y directo: motor en Go (`core/`),
puente C (`bridge/`), API Python (`python/tlsforge/`) y pruebas de
comportamiento (`python/tests/`, `tests/`).

## Entorno

Requisitos:

- Go 1.27+ con cgo habilitado y un compilador C (`gcc` o `clang`).
- Python 3.9+ (probado con 3.12) y `pytest` para las pruebas.

```bash
./scripts/build.sh                 # genera dist/libtlsforge.so y lo copia a python/tlsforge/_lib/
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
PYTHONPATH=python TLSFORGE_LIB="$PWD/dist/libtlsforge.so" python -m pytest tests -m "not network" -q

# Huellas reales contra tls.peet.ws (opcional, necesita red)
PYTHONPATH=python TLSFORGE_LIB="$PWD/dist/libtlsforge.so" python -m pytest tests -m network -q
```

`python/tests/conftest.py` sustituye la biblioteca nativa por `mocklib.c`, así
que no mezcles las dos suites en un mismo proceso de pytest.

## Cómo añadir o actualizar un perfil

Los perfiles vienen de `github.com/bogdanfinn/tls-client` (`profiles.MappedTLSClients`).
Actualizar la dependencia en `go.mod` suele bastar para estrenar versiones de
navegador; los defaults de cabeceras viven en `core/profile.go`.

Si cambia el JSON de `tls.peet.ws` o quieres regenerar baselines:

```bash
PYTHONPATH=python python scripts/fingerprint_report.py \
    --profile chrome_133 \
    --out tests/baselines/chrome_133.json
cp tests/baselines/chrome_133.json python/tlsforge/_data/baselines/chrome_133.json
```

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

## Licencia

Al contribuir aceptas que tu aportación se publique bajo la licencia MIT del
repositorio (`LICENSE`).
