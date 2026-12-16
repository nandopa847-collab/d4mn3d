SHELL := /bin/bash
PYTHON ?= python3

DIST  := dist
PYLIB := python/damned/_lib

.PHONY: all build test python-test clean

all: build

## Compila la librería nativa de esta plataforma (.so/.dylib/.dll) y la copia
## a python/damned/_lib/
build:
	@$(PYTHON) scripts/build.py

## Vet del puente y tests Go del repo
test:
	CGO_ENABLED=1 go vet ./bridge
	CGO_ENABLED=1 go test ./...

## Suite Python (compila la librería antes)
python-test: build
	PYTHONPATH=python $(PYTHON) -m pytest -q tests

## Artefactos generados (no toca fuentes)
clean:
	rm -f $(DIST)/libdamned.so $(DIST)/libdamned.dylib $(DIST)/libdamned.h
	rm -f $(PYLIB)/libdamned.so $(PYLIB)/libdamned.dylib $(PYLIB)/damned.dll
	rm -f $(PYLIB)/libgcc_s_seh-1.dll $(PYLIB)/libwinpthread-1.dll
	rm -f $(PYLIB)/libdamned.h
