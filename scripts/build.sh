#!/usr/bin/env bash
#
# Compila el puente c-shared de D4MN3D y publica los artefactos donde los
# busca el paquete Python (dist/ + python/damned/_lib/).
#
# El trabajo real lo hace scripts/build.py, que es multiplataforma y elige el
# sufijo según el sistema (.so, .dylib o .dll). Este wrapper existe para no
# romper los comandos y la documentación que ya usan ./scripts/build.sh.
#
# Requisitos: Go 1.27+ con cgo habilitado y un compilador de C (gcc/clang).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if command -v python3 >/dev/null 2>&1; then
	PY=python3
elif command -v python >/dev/null 2>&1; then
	PY=python
else
	echo "error: no se encontró 'python3' ni 'python' en PATH." >&2
	exit 1
fi

exec "$PY" "$ROOT/scripts/build.py" "$@"
