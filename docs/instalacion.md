# Instalación

## Desde PyPI

```bash
pip install damned
```

Ruedas disponibles:

| Plataforma | Arquitectura |
| --- | --- |
| Linux | `x86_64`, `aarch64` (manylinux_2_28) |
| macOS | `x86_64`, `arm64` (macOS 11+) |
| Windows | `win_amd64` |

Python 3.9 o superior. La rueda ya incluye la librería nativa; no se necesita Go, compilador ni dependencias externas de Python.

## Desde el repositorio

Para desarrollar o compilar en una plataforma sin rueda necesitas Go 1.27+ con cgo y `gcc`/`clang`:

```bash
git clone https://github.com/nandopa847-collab/d4mn3d.git
cd d4mn3d
python scripts/build.py
pip install -e python
```

`python scripts/build.py` compila el motor Go en `dist/libdamned.so` (o `.dylib` / `damned.dll`) y lo copia a `python/damned/_lib/`.

El paquete busca la librería nativa en este orden:

1. Variable de entorno `DAMNED_LIB`.
2. Directorio `dist/`.
3. Directorio `python/damned/_lib/`.
4. Rutas del sistema.

## Comprobar la instalación

```python
import damned

with damned.Session(impersonate="chrome_155") as s:
    r = s.get("https://example.com")
    print(r.status_code, r.http_version, r.conn_info.get("profile"))
```

Para verificar la huella contra un endpoint de eco:

```python
with damned.Session(impersonate="chrome_155") as s:
    d = s.diagnose()
    print(d.verdict)
```

## Extra de pruebas

```bash
pip install "damned[test]"
```

Instala `pytest` para ejecutar la suite.
