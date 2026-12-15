# tlsforge

Cliente HTTP que se hace pasar por un navegador de verdad: no solo cambia el
`User-Agent`, también la **huella TLS** (JA3/JA4) y la **huella HTTP/2**. Eso es lo
que miran Cloudflare, Akamai, DataDome y PerimeterX para decidir si eres un bot.

```python
from tlsforge import Session

with Session(impersonate="chrome_133") as s:
    r = s.get("https://tls.peet.ws/api/all")
    print(r.status_code, r.http_version)
    print(r.json()["tls"]["ja3_hash"])
```

## Por qué no basta con `requests`

`requests` usa el mismo handshake TLS siempre. Chrome, Firefox y Safari mandan
otra lista de cifrados, otro orden, otras extensiones y otro fingerprint HTTP/2.
Un sitio protegido compara eso contra el navegador que dices ser; si no coincide,
te bloquea aunque las cabeceras estén perfectas.

`tlsforge` replica las tres capas a la vez:

| Capa | Qué se imita |
|---|---|
| TLS | ClientHello: cifrados, extensiones, curvas, ALPN → JA3/JA4 |
| HTTP/2 | SETTINGS y su orden, WINDOW_UPDATE, PRIORITY, orden de pseudo-cabeceras |
| HTTP | orden exacto de cabeceras y valores `sec-ch-ua`, `accept`, ... |

## Arquitectura

```
Python (Session / AsyncSession)   ← API que usas
        │ ctypes
libtlsforge.so                    ← ABI C plana
        │
bridge/  (Go, c-shared)           ← JSON entra, bytes salen
        │
core/    (Go: utls + fhttp)       ← el motor de fingerprint
```

El motor es Go porque ahí viven `utls` (ClientHello por perfil) y `fhttp`
(fingerprint HTTP/2), los mismos componentes que usan las herramientas que hoy
funcionan contra Cloudflare.

## Instalación (desarrollo)

```bash
cd ~/proyectos/tlsforge
./scripts/build.sh          # produce dist/libtlsforge.so y lo copia al paquete
cd python && pip install -e .
```

## Perfiles

`chrome_133`, `chrome_131`, `chrome_120`, `chrome_115_pq`, `firefox_148`,
`firefox_120`, `safari_26_3`, `safari_16_0`, `ios_16_0`, `edge_106`,
`opera_91`, `okhttp_android_11`. Alias: `chrome`, `firefox`, `safari`, `ios`,
`edge`, `opera`, `okhttp`.

## Estado

- [x] Arquitectura y contratos entre capas (`SPEC.md`, `CONTRACTS.md`)
- [ ] Motor Go (`core/`)
- [ ] Puente C (`bridge/`)
- [ ] Paquete Python (`python/`)
- [ ] Verificación de fingerprints contra `tls.peet.ws` (`tests/`)
