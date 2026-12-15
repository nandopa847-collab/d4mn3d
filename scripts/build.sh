#!/usr/bin/env bash
#
# Compila el puente c-shared de tlsforge y publica los artefactos donde los
# busca el paquete Python (dist/ + Python/tlsforge/_lib/).
#
# Requisitos: Go 1.27+ con cgo habilitado y un compilador C (gcc/clang).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

DIST="$ROOT/dist"
PYLIB="$ROOT/python/tlsforge/_lib"
SO_NAME="libtlsforge.so"
H_NAME="libtlsforge.h"

die() {
	echo "error: $*" >&2
	exit 1
}

# --- Toolchain -----------------------------------------------------------
command -v go >/dev/null 2>&1 ||
	die "no se encontró 'go' en PATH. Instala Go (https://go.dev/dl/) y vuelve a intentarlo."

GO_VERSION="$(go env GOVERSION 2>/dev/null || true)"
[[ -n "$GO_VERSION" ]] || die "'go env' falló; la instalación de Go está rota."

if [[ "$(go env CGO_ENABLED)" != "1" ]]; then
	die "cgo está deshabilitado (CGO_ENABLED=0). c-shared lo necesita: exporta CGO_ENABLED=1."
fi

CC_BIN="$(go env CC 2>/dev/null || echo cc)"
if ! command -v "$CC_BIN" >/dev/null 2>&1 && ! command -v cc >/dev/null 2>&1; then
	die "no se encontró compilador C ('$CC_BIN'). Instala gcc o clang (p. ej. 'apt install build-essential')."
fi

[[ -d "$ROOT/bridge" ]] || die "falta el directorio bridge/ (¿repo incompleto?)."

# --- Versión -------------------------------------------------------------
VERSION="${TLSFORGE_VERSION:-}"
if [[ -z "$VERSION" ]]; then
	VERSION="$(git -C "$ROOT" describe --tags --always --dirty 2>/dev/null || echo dev)"
fi

# --- Build ---------------------------------------------------------------
mkdir -p "$DIST" "$PYLIB"

echo "==> go build -buildmode=c-shared (version $VERSION)"
CGO_ENABLED=1 go build \
	-buildmode=c-shared \
	-trimpath \
	-ldflags "-X main.Version=$VERSION" \
	-o "$DIST/$SO_NAME" \
	./bridge

[[ -f "$DIST/$SO_NAME" ]] || die "el build terminó pero no se generó $DIST/$SO_NAME."
[[ -f "$DIST/$H_NAME" ]] || die "el build terminó pero no se generó $DIST/$H_NAME."

cp -f "$DIST/$SO_NAME" "$DIST/$H_NAME" "$PYLIB/"

echo "==> artefactos:"
echo "    $DIST/$SO_NAME"
echo "    $DIST/$H_NAME"
echo "    $PYLIB/$SO_NAME"
echo "    $PYLIB/$H_NAME"
