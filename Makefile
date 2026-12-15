SHELL := /bin/bash
PYTHON ?= python3

DIST  := dist
LIB   := $(DIST)/libtlsforge.so
HDR   := $(DIST)/libtlsforge.h
PYLIB := python/tlsforge/_lib

.PHONY: all build test python-test clean

all: build

## Compila dist/libtlsforge.so + .h y los copia a python/tlsforge/_lib/
build:
	@./scripts/build.sh

## Vet del puente y tests Go del repo
test:
	CGO_ENABLED=1 go vet ./bridge
	CGO_ENABLED=1 go test ./...

## Suite Python (compila la .so antes)
python-test: build
	PYTHONPATH=python $(PYTHON) -m pytest -q tests

## Artefactos generados (no toca fuentes)
clean:
	rm -f $(LIB) $(HDR) $(PYLIB)/libtlsforge.so $(PYLIB)/libtlsforge.h
