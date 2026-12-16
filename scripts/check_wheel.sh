#!/usr/bin/env bash
#
# Construye el wheel, comprueba que es un wheel de plataforma (py3-none-*),
# lo instala en un venv limpio y ejecuta scripts/wheel_smoke.py sin red.
#
# Uso: ./scripts/check_wheel.sh
#   PYTHON=python3.12 ./scripts/check_wheel.sh
#
# Esto valida la plataforma actual. Las ruedas manylinux, macOS y Windows las
# construye .github/workflows/wheel.yml en runners nativos (lo llama CI a mano
# y release.yml en cada tag).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PYTHON="${PYTHON:-python3}"
OUT="$ROOT/dist/wheelcheck"
VENV="$(mktemp -d "${TMPDIR:-/tmp}/damned-wheel-XXXXXX")"
trap 'rm -rf "$VENV"' EXIT

"$ROOT/scripts/build.sh"

"$PYTHON" -m venv "$VENV"
"$VENV/bin/pip" install --quiet --upgrade pip setuptools build

rm -rf "$OUT" "$ROOT/python/build"
mkdir -p "$OUT"
"$VENV/bin/python" -m build --wheel --no-isolation --outdir "$OUT" "$ROOT/python"

WHEEL="$(ls "$OUT"/damned-*.whl 2>/dev/null | head -n 1 || true)"
[[ -n "$WHEEL" ]] || { echo "error: no se generó ningún wheel en $OUT" >&2; exit 1; }

case "$(basename "$WHEEL")" in
*-py3-none-*) ;;
*)
	echo "error: el wheel no tiene tag py3-none-*: $(basename "$WHEEL")" >&2
	exit 1
	;;
esac

"$VENV/bin/pip" install --quiet --force-reinstall "$WHEEL"

# From /tmp so the repository copy of the package cannot shadow the wheel.
(
	cd /tmp
	"$VENV/bin/python" "$ROOT/scripts/wheel_smoke.py"
)

echo "==> wheel listo: $WHEEL"
