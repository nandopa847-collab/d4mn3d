SHELL := /bin/bash
PYTHON ?= python3

DIST  := dist
LIB   := $(DIST)/libdamned.so
HDR   := $(DIST)/libdamned.h
PYLIB := python/damned/_lib

.PHONY: all build test python-test clean

all: build

## Compila dist/libdamned.so + .h y los copia a python/damned/_lib/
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
	rm -f $(LIB) $(HDR) $(PYLIB)/libdamned.so $(PYLIB)/libdamned.h
