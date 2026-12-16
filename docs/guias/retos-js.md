# Retos JavaScript

La huella de red y las cabeceras no resuelven challenges JavaScript (`403 just a moment`, Turnstile, interstitials de DataDome, PerimeterX, Akamai, Incapsula o Kasada). D4MN3D no ejecuta JavaScript ni abre navegador dentro de la librería. En su lugar ofrece un hook `solver=`.

```python
def solver(challenge):
    return {"cookies": {"cf_clearance": "..."}}

with Session(impersonate="chrome_155", solver=solver) as s:
    r = s.get("https://example.com/")
```

## Cómo funciona

Al recibir una respuesta con pinta de reto (estado 403/429/503 y marcadores del proveedor, o cabecera `cf-mitigated`), la librería construye un `Challenge`:

| Campo | Descripción |
| --- | --- |
| `url` | URL del reto. |
| `status_code` | Código HTTP. |
| `headers` | Cabeceras de la respuesta. |
| `body` | Cuerpo en bytes. |
| `text` | El cuerpo decodificado en UTF-8. |
| `kind` | Proveedor detectado: `cloudflare`, `akamai`, `datadome`, `perimeterx`, `incapsula`, `kasada`. |

El `solver` puede ser una función `solver(challenge)` o un objeto con `.solve(challenge)`. Lo que devuelva se normaliza a `Solution(cookies, headers)` y se instala: las cookies se añaden al jar para el dominio del reto y las cabeceras se aplican a la petición. Después se reintenta **una vez**.

Formatos de retorno aceptados:

```python
from damned.solver import Solution

# Solution(cookies, headers)
return Solution(cookies={"cf_clearance": "..."}, headers={"x-test": "1"})
# dict con claves "cookies" y "headers"
return {"cookies": {"cf_clearance": "..."}, "headers": {}}
# dict de cookies directo
return {"cf_clearance": "..."}
# cadena tipo cabecera Cookie
return "cf_clearance=...; otra=1"
# None: se entrega la respuesta del reto tal cual
return None
```

`Challenge` y `Solution` están en `damned.solver` y `as_solver()` normaliza el argumento. La detección no se ejecuta con `stream=True`: en streaming la respuesta se devuelve tal cual. El reintento no se repite más allá de una vez; si vuelve a fallar, recibes la respuesta que devuelva el servidor.
