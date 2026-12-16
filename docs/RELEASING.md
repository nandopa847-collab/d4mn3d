# Publicar D4MN3D en PyPI

Esto es lo que hay que hacer **una vez** y lo que se repite en cada versión. El
paquete se llama `damned`; el proyecto es D4MN3D.

## Una sola vez: PyPI

El workflow `.github/workflows/release.yml` publica con *trusted publishing*
(OIDC): no hay tokens en el repositorio ni en los secretos de GitHub. PyPI tiene
que conocer de antemano quién va a publicar:

1. Crea la cuenta en <https://pypi.org> (y en <https://test.pypi.org> si vas a
   ensayar primero).
2. Ve a **Your projects → Publishing → Add a pending publisher** y rellena:
   - Publisher: `GitHub`
   - Owner: tu usuario u organización de GitHub
   - Repository: el nombre del repositorio
   - Workflow name: `release.yml`
   - Environment: `pypi`
3. En GitHub: **Settings → Environments → New environment** → nombre `pypi`.
   (Opcional: añade reglas de protección, por ejemplo exigir revisión manual
   antes de publicar.)
4. Sube el repositorio a GitHub. No hace falta configurar ningún secreto.

El nombre `damned` está libre en PyPI a día de hoy (comprobado el 2026-12-16:
`/pypi/damned/json` devuelve 404). Si alguien lo registra antes de tu primera
publicación, el *pending publisher* falla y habría que cambiar de nombre en
`python/pyproject.toml` y en `python/damned/__init__.py`.

## Ensayar sin publicar

Antes de etiquetar nada, compila las cinco ruedas en GitHub y compruébalas:

1. **Actions → CI → Run workflow** (rama `master`).
2. El job **Wheels (todas las plataformas)** compila, sin publicar:
   - Linux x86_64 (manylinux_2_28)
   - Linux aarch64 (manylinux_2_28)
   - macOS x86_64
   - macOS arm64
   - Windows x86_64
3. Cada rueda se instala en un venv limpio y pasa `scripts/wheel_smoke.py`
   (servidor HTTP local, sin red).

Si alguna plataforma falla, ese job se pone en rojo y no se publica nada. Las
ruedas quedan como artefactos descargables del run.

En local solo se puede comprobar la plataforma actual:

```bash
./scripts/check_wheel.sh    # compila, empaqueta, instala en venv y prueba
```

## Cada versión

1. **Sube la versión en los dos sitios** (tienen que coincidir):
   - `python/pyproject.toml`: `version = "0.1.0"`
   - `python/damned/__init__.py`: `__version__ = "0.1.0"`

   CI falla si no coinciden, y `release.yml` falla si el tag no coincide con
   `pyproject.toml`.

2. **Commit y tag**:
   ```bash
   git add -A
   git commit -m "release: v0.1.0"
   git tag v0.1.0
   git push origin master --tags
   ```

3. El tag dispara `release.yml`:
   - `wheel` (reusable) compila y prueba las cinco ruedas.
   - `publish` espera a que **todas** pasen; luego sube los `.whl` a PyPI con
     OIDC y crea el GitHub Release adjuntándolos.

4. Verifica:
   ```bash
   pip install --no-cache-dir damned==0.1.0
   python -c "import damned; print(damned.__version__)"
   ```

## Etiquetas y plataformas

Las ruedas llevan el tag `py3-none-<plataforma>`: no dependen de la ABI de
CPython (la librería se carga con `ctypes`), así que una sola rueda sirve para
Python 3.9+. Los nombres que produce el workflow son:

| plataforma | etiqueta de la rueda |
|---|---|
| Linux x86_64 | `manylinux1_x86_64.manylinux_2_28_x86_64.manylinux_2_5_x86_64` |
| Linux aarch64 | `manylinux2014_aarch64.manylinux_2_17_aarch64.manylinux_2_28_aarch64` |
| macOS Intel | `macosx_11_0_x86_64` |
| macOS Apple Silicon | `macosx_11_0_arm64` |
| Windows x64 | `win_amd64` |

`auditwheel` añade varias etiquetas cuando el binario satisface varias
políticas (el suelo de compilación es `manylinux_2_28`; además declara las
heredadas que el `.so` cumple); pip elige la compatible con la glibc del
sistema.

Si quieres soportar una glibc más antigua, baja la imagen de manylinux
(`manylinux_2_17_x86_64`, etc.) en `.github/workflows/wheel.yml`. El proyecto
usa Go, así que el mínimo práctico lo marca la toolchain y no el paquete Python.

## Notas por plataforma

- **macOS**: `MACOSX_DEPLOYMENT_TARGET=11.0`. El Python de `setup-python` es
  `universal2`, pero el `.dylib` se compila solo para la arquitectura del
  runner; `python/setup.py` etiqueta la rueda con `platform.machine()`
  (`macosx_11_0_x86_64` o `macosx_11_0_arm64`), no con `universal2`. El `.dylib`
  se carga con `ctypes.CDLL`; no hace falta `install_name_tool` porque no enlaza
  bibliotecas externas fuera de las del sistema.
- **Windows**: cgo no funciona con MSVC. El workflow instala `mingw-w64` con
  Chocolatey y localiza `gcc.exe` (la ruta del paquete cambia entre versiones).
  El `.dll` enlaza contra `libgcc_s_seh-1.dll` y `libwinpthread-1.dll`, que
  Windows no trae: el workflow los copia a `python/damned/_lib/` para que viajen
  dentro de la rueda, y `_ffi.py` registra ese directorio con
  `os.add_dll_directory()` antes de cargar `damned.dll`.
- **Linux**: `auditwheel repair` retaguea la rueda a manylinux. Solo depende de
  libc/libpthread, así que no debería empaquetar nada. El job corre dentro del
  contenedor manylinux como root, así que marca el checkout como
  `safe.directory` (git y Go lo necesitan) y descarga Go con el Python de la
  imagen en vez de `curl`.

## Si algo sale mal

- **«invalid-publisher» / 403 en PyPI**: el *pending publisher* no coincide con
  owner/repo/workflow/environment. Corrígelo en PyPI; no hace falta reetiquetar.
- **Una rueda falla y ya publicaste**: PyPI no permite reemplazar archivos.
  Sube una versión nueva (`0.1.1`) o borra la release y el tag y vuelve a
  empezar antes de que nadie la instale. Para retirar una versión:
  ```bash
  pip install twine
  twine yank damned 0.1.0
  ```
- **Quieres probar el flujo completo sin ensuciar PyPI**: crea un *pending
  publisher* en <https://test.pypi.org> con el mismo workflow y cambia
  temporalmente `pypi` por `testpypi` en el `environment` y la URL. Acuérdate de
  revertirlo.
