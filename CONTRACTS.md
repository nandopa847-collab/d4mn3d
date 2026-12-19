# Contratos entre capas (NO romper sin actualizar este archivo)

Todo el trabajo paralelo se apoya en estos contratos. Si algo no se puede cumplir,
**se cambia este archivo primero** y se avisa; no se inventa una firma distinta.

---

## 1. Paquete Go `damned/core`

```go
package core

// ---------- Perfiles ----------
type Profile struct {
    Name              string            // "chrome_155"
    Family, Version   string            // "chrome", "155"
    Platform          string            // "Linux" | "macOS" | "iOS" | ...
    ClientHello       utls.ClientHelloID
    ALPN              []string          // ["h2","http/1.1"]
    HTTP2             *HTTP2Spec        // nil => solo HTTP/1.1
    HTTP3             *HTTP3Spec        // nil => HTTP/3 no disponible para el perfil
    HeaderOrder       []string          // orden canónico de cabeceras
    DefaultHeaders    [][2]string       // pares por defecto (user-agent, sec-ch-ua, ...)
    ShuffleExtensions bool              // Chromium >=106 permuta extensiones por conexión
}

type HTTP2Spec struct {
    Settings          []HTTP2Setting // en el orden exacto del wire
    WindowUpdate      uint32         // WINDOW_UPDATE inicial (0 = no enviar)
    Priorities        []HTTP2Priority
    PseudoOrder       []string       // [":method",":authority",":scheme",":path"]
    HeaderTableSize   uint32
    InitialWindowSize uint32
    HeaderPriority    *HTTP2Priority
    InitialStreamID   uint32
    MaxFrameSize      uint32
}

type HTTP2Setting struct{ ID uint16; Value uint32 }
type HTTP2Priority struct{ StreamID, StreamDep uint32; Weight uint8; Exclusive bool }

type HTTP3Spec struct {
    Settings               map[uint64]uint64 // SETTINGS extra (sin 0x6/0x33)
    SettingsOrder          []uint64          // orden wire de SETTINGS
    PriorityParam          uint32            // PRIORITY_UPDATE (Chrome 984832; Firefox/Safari 0)
    PseudoOrder            []string          // orden de pseudo-cabeceras H3
    SendGreaseFrames       bool
    MaxResponseHeaderBytes int               // -1 = no enviar SETTINGS_MAX_FIELD_SECTION_SIZE
    EnableDatagrams        bool              // H3_DATAGRAM (0x33)
    EnableExtendedConnect  bool              // ENABLE_CONNECT_PROTOCOL (0x8)
    GreaseSetting          bool              // setting GREASE aleatorio (Chrome)
    ConnectionIDLength     int               // 0 = SCID vacío (Chrome); 3 Firefox; 8 Safari
}

// Perfiles propios (core/catalog.go):
//   chrome_155
//   firefox_144 firefox_147 firefox_148 firefox_153 firefox_154 firefox_155
//   safari_26_0 safari_26_0_1 safari_27_0 safari_27_2 safari_ios_27_0
// Alias: chrome firefox safari ios default
// ProfileNames() devuelve el catálogo completo.
func ProfileByName(name string) (*Profile, error) // acepta alias
func ProfileNames() []string
func ResolveAlias(name string) string

// ---------- Sesión ----------
type SessionConfig struct {
    Profile         string      `json:"profile"`
    Proxy           string      `json:"proxy"`
    TimeoutMS       int         `json:"timeout_ms"`
    ConnectTimeoutMS int        `json:"connect_timeout_ms"`
    Verify          *bool       `json:"verify"`
    DefaultHeaders  [][2]string `json:"default_headers"`
    HeaderOrder     []string    `json:"header_order"`
    JA3             string      `json:"ja3"`      // opcional: JA3 crudo, gana sobre profile
    ALPN            []string    `json:"alpn"`
    HTTPVersion     string      `json:"http_version"` // "auto"|"1.1"|"2"|"3"|"3only" (alias: "1", "1.1", "http/1.1", "h1", "2", "2.0", "http/2", "http/2.0", "h2", "3", "3.0", "http/3", "http/3.0", "h3"; estricto: "3only", "h3only", "http/3only", "http/3-only")
    DisableHTTP2    bool        `json:"disable_http2"`
    DisableDefaultHeaders bool  `json:"disable_default_headers"` // solo las cabeceras del usuario
    CACertFile      string      `json:"ca_cert"` // PEM de CA (verify="ruta.pem"); "" = raíces del sistema
    ECH             bool        `json:"ech"`        // Encrypted Client Hello (perfiles Chrome/Firefox)
    DOH             string      `json:"doh"`        // endpoint DoH para resolver HTTPS/SVCB; "" = Cloudflare
    ECHConfigB64    string      `json:"ech_config_b64"` // ECHConfigList base64; evita DoH
}

func NewSession(cfg SessionConfig) (*Session, error)
func (s *Session) Do(req Request) (*Response, error) // bloqueante
func (s *Session) Close() error

// ---------- Petición ----------
type Request struct {
    Method           string      `json:"method"`
    URL              string      `json:"url"`
    Headers          [][2]string `json:"headers"`       // orden del usuario; se respeta
    BodyB64          string      `json:"body_b64"`      // base64 estándar, "" = sin cuerpo
    TimeoutMS        int         `json:"timeout_ms"`    // 0 = el de la sesión
    ConnectTimeoutMS int         `json:"connect_timeout_ms"` // 0 = el de la sesión
    AllowRedirects   *bool       `json:"allow_redirects"`
    MaxRedirects     int         `json:"max_redirects"`
    Proxy            string      `json:"proxy"`         // sobrescribe el de la sesión
    HTTPVersion      string      `json:"http_version"`
    Stream           bool        `json:"stream"`
    CancelID         string      `json:"cancel_id"`     // damned_request_cancel desde otro hilo
    ContentLength    int64       `json:"content_length"` // 0 = desconocido (chunked)
    BodyStream       io.ReadCloser `json:"-"`           // tubería de subida del puente
    OmitHeaders      []string    `json:"omit_headers"`  // defaults del perfil a suprimir
    Mode             string      `json:"mode"`          // navigate (por defecto), fetch, image, script
    ClientHints      string      `json:"client_hints"`  // all, none, o tokens separados por coma
}

// ---------- Respuesta ----------
type Response struct {
    Status  int
    Headers [][2]string
    Body    io.ReadCloser   // el llamador cierra
    FinalURL string
    Proto   string          // "HTTP/3.0" | "HTTP/2.0" | "HTTP/1.1"
    ConnInfo ConnInfo
    Size    int64           // bytes del cuerpo YA descomprimido; -1 si no se conoce
}

type ConnInfo struct {
    TLSVersion  string `json:"tls_version"`  // "TLS 1.3"
    CipherSuite string `json:"cipher_suite"`
    ALPN        string `json:"alpn"`
    ServerName  string `json:"server_name"`
    JA3         string `json:"ja3"`          // calculado del ClientHello real, si es posible
    Profile     string `json:"profile"`      // perfil canónico resuelto ("chrome_155" para "chrome")
    Resumed     bool   `json:"resumed"`      // handshake TLS reanudado con PSK/ticket
    ECH         bool   `json:"ech"`          // servidor aceptó Encrypted Client Hello
}

// ---------- WebSocket (RFC 6455, HTTP/1.1) ----------
type WebSocketConfig struct {
    URL              string      `json:"url"`                // ws:// o wss://
    Headers          [][2]string `json:"headers"`
    TimeoutMS        int         `json:"timeout_ms"`
    ConnectTimeoutMS int         `json:"connect_timeout_ms"`
    Proxy            string      `json:"proxy"`
    ProxyOverride    bool        `json:"proxy_override"`     // true: Proxy manda, aunque sea ""
    OmitHeaders      []string    `json:"omit_headers"`
    Compression      *bool       `json:"compression"`        // nil/true: ofrece permessage-deflate
}

type WebSocketInfo struct {
    Status      int         `json:"status"`   // 101
    Headers     [][2]string `json:"headers"`
    URL         string      `json:"url"`
    Conn        ConnInfo    `json:"conn"`
    Compression bool        `json:"compression"`
    Extensions  []string    `json:"extensions,omitempty"`
}

func (s *Session) DialWebSocket(ctx context.Context, cfg WebSocketConfig) (*WebSocket, error)
func (w *WebSocket) Info() WebSocketInfo
func (w *WebSocket) Send(ctx context.Context, opcode byte, data []byte, timeout time.Duration) error
func (w *WebSocket) Recv(ctx context.Context, timeout time.Duration) (opcode byte, data []byte, err error)
func (w *WebSocket) Close(code int, reason string) error
```

Reglas:
- `Do` es seguro para llamarse en concurrencia sobre la misma `Session`.
- Redirects: 301/302/303 → GET y sin cuerpo; 307/308 → mismo método y cuerpo.
  Nunca seguir un redirect que cambie de esquema `https`→`http`.
  El core los soporta, pero **el paquete Python los sigue por su cuenta**
  (manda `allow_redirects=false`) para poder rellenar `Response.history`.
- Cookies: **no hay jar en Go**. Python parsea `Set-Cookie` con
  `damned/cookies.py` (RFC 6265bis, reglas de Chromium), mantiene el jar y
  manda un solo `cookie` por petición; un jar en Go duplicaría cada cookie.
  `Set-Cookie` múltiple se conserva: `flattenHeaders` emite una entrada por
  valor, no las une con comas.
- Descompresión: `gzip`, `deflate`, `br`, `zstd` según `Accept-Encoding` enviado.
- Cabeceras por modo: `navigate`/`document` (defecto) mantiene los defaults del perfil; `fetch`/`xhr`/`api`, `image` y `script` ajustan `Accept`, `Sec-Fetch-*`, `Priority` y quitan `Upgrade-Insecure-Requests`/`Sec-Fetch-User`/`Cache-Control` según el tipo. Una cabecera del usuario gana siempre. Los Client Hints de alta entropía (`Sec-CH-UA-*`) solo existen en Chromium: `client_hints="all"` o lista de tokens; vacío aplica lo recordado por origen desde `Accept-CH`; `"none"` los desactiva; en otros perfiles un valor no vacío da error.
- Encrypted Client Hello: `ech=true` solo aplica a perfiles con extensión ECH (Chrome y Firefox). Resuelve HTTPS/SVCB mediante DoH (`doh` debe ser `https://`; por defecto Cloudflare), lee el SvcParam `ech` (clave 5), valida y compone la `ECHConfigList`, y la cachea por host/sesión según el TTL. `ech_config_b64` evita la consulta DoH. Si el servidor rechaza ECH, reintenta una vez con la `RetryConfigList` recibida si es válida; si no, conecta sin ECH (en HTTP/3 la causa del rechazo se conserva hasta el cliente para hacer el mismo reintento). Las conexiones con ECH no usan cache de reanudación TLS. Aplica a TCP (HTTP/1.1, HTTP/2 y WebSocket seguro) y a HTTP/3.
- Alt-Svc: solo en modo `auto`; la sesión cachea por origen (`scheme://host:port`) las alternativas `h3` del mismo host y puerto que el origen, con tope de 24 h (`ma`). `ma=0` ignora la entrada y `Alt-Svc: clear` la borra. Las peticiones al origen usan HTTP/3 y llevan `Alt-Used: host:port` al final del orden de cabeceras; si el intento HTTP/3 falla se borra la entrada y se sigue por TCP. Los modos explícitos `"1.1"`, `"2"` y `"3"` no se alteran.
- TLS: cada `Session` mantiene una cache de sesiones TLS (`ClientSessionCache`) por SNI y la usa en HTTP/1.1, HTTP/2 y HTTP/3. Los ClientHello de los perfiles ofrecen reanudación con PSK (extensión `pre_shared_key` al final, omitida si la cache está vacía) y, cuando el perfil la lleva, `session_ticket`. `ConnInfo.Resumed` refleja `DidResume`. En HTTP/3, los `GET`/`HEAD` sin cuerpo pueden viajar en 0-RTT (`DialEarly` + extensión `early_data`) si hay ticket en cache y el servidor lo admite; si el servidor rechaza 0-RTT, la petición se reintenta sin early data. En TCP no se usa 0-RTT.
- Cabeceras: se envía en el orden canónico del perfil; un valor del usuario
  sustituye al default **en su mismo sitio**; las cabeceras que el perfil no
  conoce se añaden al final, en el orden del usuario. Los nombres viajan en
  Title-Case por HTTP/1.1 y en minúsculas por HTTP/2 (fhttp lo normaliza).
- HTTP/3: `"3"` intenta QUIC en URLs `https` y, si falla, cae a HTTP/2/1.1 (por el mismo proxy TCP si aplica); `"3only"` no hace fallback y rechaza `http://` con `invalid_url`. `"auto"` sigue siendo H2/H1 sobre TCP. Proxies `socks5://`/`socks5h://` usan UDP ASSOCIATE; `http://`/`https://` usan MASQUE CONNECT-UDP (RFC 9298) sobre HTTP/2 — h2c para `http://`, TLS con ALPN `h2` para `https://` — y exigen que el proxy anuncie `SETTINGS_ENABLE_CONNECT_PROTOCOL` (RFC 9220). Un túnel por conexión QUIC, con el contexto 0 apuntando siempre al destino. Nunca se manda UDP directo: si el proxy no ofrece túnel, `"3only"` devuelve error `proxy` y `"3"` cae a H2/H1 **por el mismo proxy**.
- Timeouts: `timeout_ms` es inactividad, no duración total. Cubre la espera de cabeceras (se reinicia con cada avance de subida) y cada lectura del cuerpo; una transferencia lenta pero activa no expira. `connect_timeout_ms` cubre DNS/TCP/proxy/TLS/handshake QUIC. En HTTP/2 el dial de `fhttp2.Transport` no recibe el contexto de la petición: ahí se aplica el `ConnectTimeoutMS` de la sesión (limitación conocida).
- Cancelación: `damned_request_cancel(s, cancel_id)` aborta una petición en vuelo (cabeceras, cuerpo o subida) y `Do` devuelve `Kind: "cancelled"`. Python mapea ese kind a `DamnedCancelled`.
- Subida en streaming: Python crea la tubería con `damned_upload_new`, la escribe con `damned_upload_write`, y cierra con `damned_upload_close` (o `damned_upload_fail` si la fuente falla); el JSON lleva `body_upload` y, si se conoce, `content_length`. `damned_request` transfiere la propiedad del lector al handle de respuesta: se libera en `damned_response_close` (o en el propio `damned_request` si falla). Python **nunca** llama `damned_upload_release` tras un `damned_request` correcto; solo en el camino de error antes de transferir.
- Errores: `*core.Error{Kind: "timeout"|"connect"|"tls"|"proxy"|"too_many_redirects"|"invalid_url"|"read"|"cancelled"|"unknown", Msg: "...", URL: "..."}` e implementa `error`.
- WebSocket: handshake HTTP/1.1 con las cabeceras y el perfil de la sesión, TLS con huella del perfil y ALPN `http/1.1`, y el mismo proxy de la sesión (HTTP/HTTPS CONNECT o SOCKS5). Tramas RFC 6455: máscara de cliente obligatoria, ping/pong automático, mensajes fragmentados, cierre y límite de 64 MiB por mensaje. `Recv` devuelve el mensaje completo (texto/binario) o un frame de cierre; los ping/pong se atienden internamente. `proxy_override` distingue un proxy vacío explícito del proxy de la sesión. No hay reintentos ni redirecciones en el handshake.
- WebSocket comprimido: con `Compression` nil/true se ofrece `permessage-deflate; client_max_window_bits` salvo que el usuario traiga `Sec-WebSocket-Extensions`; la respuesta se valida estricta (RFC 7692: parámetros conocidos, bits 8..15, `server_max_window_bits`/`client_max_window_bits` solo si se ofrecieron) y se rechaza cualquier extensión desconocida. `RSV1` solo se acepta en el primer frame de datos de un mensaje comprimido; los frames de control nunca se comprimen; `RSV2`/`RSV3` siempre fallan. Los payloads vacíos no se comprimen. La ventana deslizante es de 32 KiB, con contexto o sin él según lo negociado, y el límite de 64 MiB se aplica al mensaje descomprimido.
- Cero `panic` que cruce la ABI: todo se recupera dentro de `Do` y en cada export WebSocket.

---

## 2. ABI C (bridge/, genera `dist/libdamned.so` + `dist/libdamned.h`)

Todas las funciones son `//export`. Prefijo `damned_`.
**Toda `char*` devuelta se libera con `damned_free_string`.** Nunca devolver `NULL`
donde el contrato diga `char*`: devolver `""`.

```c
char*  damned_version(void);
char*  damned_last_error(void);                       // último error de CUALQUIER export, JSON {"kind","msg","url"}

void*  damned_session_new(const char* config_json);   // NULL si error
void   damned_session_free(void* s);
char*  damned_session_error(void* s);                 // último error, "" si no hay
char*  damned_session_id(void* s);                    // uuid corto, para debug

void*  damned_request(void* s, const char* request_json); // NULL si error
void   damned_request_cancel(void* s, const char* cancel_id); // aborta una petición en vuelo
// Petición bloqueante + metadata en UNA travesía (opcional; libs viejas no la tienen):
// [u64 len_meta][meta][u64 handle][cuerpo inline]. handle = id para response_read/close.
char*  damned_request_meta(void* s, const char* request_json, long long* total);

void*  damned_upload_new(void);                        // tubería de subida (lector nativo)
long long damned_upload_write(void* u, const char* buf, long long len); // escritos o -1
void   damned_upload_close(void* u);                   // EOF; solo cierra el escritor
void   damned_upload_fail(void* u, const char* msg);   // error de la fuente -> lector
void   damned_upload_release(void* u);                 // libera el handle (lado lector)

int    damned_response_status(void* r);
char*  damned_response_headers(void* r);   // JSON: [["name","value"], ...] en orden
char*  damned_response_url(void* r);
char*  damned_response_proto(void* r);     // "HTTP/2.0"
char*  damned_response_conn(void* r);      // JSON ConnInfo
// Una sola travesía: [u64 len_meta][meta binaria][cuerpo, si entero y <= 64 KiB]
char*  damned_response_meta(void* r, long long* total);
long long damned_response_read(void* r, char* buf, long long cap); // >0 bytes, 0 EOF, -1 error
char*  damned_response_error(void* r);     // error de lectura, "" si no
void   damned_response_close(void* r);

void*  damned_ws_open(void* s, const char* config_json); // NULL si error (session_error/last_error)
char*  damned_ws_info(void* w);              // JSON {status,headers,url,conn,compression,extensions}
char*  damned_ws_error(void* w);             // último error del socket, "" si no
long long damned_ws_send(void* w, int opcode, const char* data, long long len, long long timeout_ms); // len o -1
// buffer con [payload] (terminado en NUL tras len), liberar con damned_free_string; NULL si error
char*  damned_ws_recv(void* w, long long timeout_ms, int* opcode, long long* out_len);
void   damned_ws_close(void* w, int code, const char* reason); // envía cierre y cierra
void   damned_ws_free(void* w);              // libera el handle (cierra si sigue abierto)

void   damned_free_string(char* p);
```

**Envoltorio de error:** lo que devuelven `damned_session_error`, `damned_response_error` y
`damned_last_error` es JSON: `{"kind":"...","msg":"...","url":"..."}`. Cuando el error es
una redirección no seguida (`kind:"redirect"`) puede llevar además `"status"` y `"location"`.
**Sin error devuelven la cadena vacía `""`** (nunca un JSON con `kind:""`): así lo
implementa el puente y así debe esperarlo Python. Una cadena plana NO es válida
cuando hay error. `damned_last_error` cubre el caso en que `damned_session_new`
devuelve `NULL` (sin sesión no hay dónde consultar el error) y es global con mutex.

### Metadata binaria: `damned_response_meta` y `damned_request_meta`

`damned_request_meta` es la variante fusionada para el camino caliente: ejecuta
la petición bloqueante y devuelve en una sola reserva
`[u64 len_meta][meta][u64 handle][cuerpo]` — la misma metadata binaria que
`damned_response_meta`, seguida del id del handle de respuesta (para
`damned_response_read`/`damned_response_close` cuando el cuerpo no cupo entero)
y el prefijo de cuerpo inline. Si la petición falla devuelve `NULL` y el error
queda en `damned_session_error`/`damned_last_error`, igual que `damned_request`.
Python la usa solo en su fast path y hace fallback a `damned_request` +
`damned_response_meta` con librerías antiguas.

`damned_response_meta` es el camino caliente de Python: devuelve estado, headers, URL final, protocolo,
`ConnInfo` y —si el cuerpo entero cupo— el propio cuerpo, en **una** reserva y
**una** travesía de la ABI. `damned_response_status/headers/url/proto/conn` siguen
existiendo para quien prefiera ir campo a campo (y para el modo streaming).

```
[8 bytes, u64 LE: longitud de la metadata][metadata][cuerpo]
```

Metadata actual (formato v2, little endian):

| campo | tipo |
|---|---|
| flags | u8 — bit0: cuerpo completo incluido, bit1: hay error, bit2: formato v2 |
| status | i32 |
| headers | u32 largo del blob + `nombre\0valor\0nombre\0valor...` (bytes crudos, latin-1; `\0` separa nombre de valor y también separa pares) |
| campos fijos | u32 largo del blob + 8 cadenas separadas por `\0`: url final, proto, tls_version, cipher_suite, alpn, server_name, ja3, profile (UTF-8) |
| resumed | u8 (0/1) |
| ech | u8 (0/1) |
| error | u32 largo + UTF-8 (solo si flags bit1) |

El formato v1 (sin bit2) usaba `u32 nº de headers` y cada string con `u32 largo + bytes`;
Python todavía lo acepta al leer metadata de librerías antiguas, pero el puente actual
siempre emite v2.

El cuerpo solo viaja con la metadata cuando la petición vino con `stream: false`
y `Content-Length` es conocido y <= 64 KiB: así una respuesta de streaming nunca
se queda bloqueada esperando bytes que no han llegado. Con `total == NULL` la
función devuelve `NULL`.

Notas de implementación obligatorias:
- Los handles son `uintptr` de un `sync.Map` (no punteros Go directos): `damned_session_new` devuelve un `id` y se resuelve con `handles.Load(id)`. Si no, el GC mueve objetos y ctypes se rompe.
- `damned_response_read` debe funcionar con `buf == NULL && cap == 0` devolviendo el tamaño total conocido (-1 si no se conoce).
- Un `damned_request` bloqueante por hilo. Sin estado global mutable salvo un contador de handles.
- Recuperar `panic` en cada export y convertirlo en error de sesión.

---

## 3. JSON de petición (lo que manda Python)

```json
{
  "method": "GET",
  "url": "https://tls.peet.ws/api/all",
  "headers": [["accept", "*/*"], ["accept-language", "es-ES,es;q=0.9"]],
  "body_b64": "",
  "timeout_ms": 30000,
  "connect_timeout_ms": 10000,
  "allow_redirects": true,
  "max_redirects": 10,
  "proxy": "",
  "http_version": "auto",   // "auto" | "1.1" | "2" | "3" | "3only" (o alias)
  "stream": false,
  "cancel_id": "",          // id opaco de la petición para damned_request_cancel
  "body_upload": "",        // handle decimal de damned_upload_new, "" = sin streaming
  "content_length": 0,      // 0 = desconocido -> chunked
  "omit_headers": ["sec-fetch-user"],
  "mode": "navigate",       // navigate | fetch | image | script
  "client_hints": ""        // "" (Accept-CH recordado) | all | none | tokens
}
```

`stream: false` (lo habitual desde Python) autoriza al puente a devolver un cuerpo
pequeño junto con la metadata; `stream: true` obliga a leerlo con
`damned_response_read` (respuestas grandes o de duración desconocida).

## 4. JSON de configuración de sesión

```json
{
  "profile": "chrome_155",
  "proxy": "",
  "timeout_ms": 30000,
  "connect_timeout_ms": 10000,
  "verify": true,
  "default_headers": [["user-agent", "..."], ["sec-ch-ua", "..."]],
  "header_order": ["user-agent", "accept", "..."],
  "ja3": "",
  "alpn": ["h2", "http/1.1"],
  "http_version": "auto",
  "disable_http2": false,
  "disable_default_headers": false,
  "ca_cert": "",
  "ech": false,
  "doh": "",
  "ech_config_b64": ""
}
```

Campos desconocidos se ignoran (forward-compat).

`damned_ws_open` recibe el mismo estilo de JSON:

```json
{
  "url": "wss://example.com/socket",
  "headers": [["user-agent", "..."], ["origin", "https://example.com"]],
  "timeout_ms": 30000,
  "connect_timeout_ms": 10000,
  "proxy": "",
  "proxy_override": true,
  "omit_headers": ["sec-fetch-user"],
  "compression": true,
  "follow_redirects": false,
  "max_redirects": 10
}
```

---

## 5. Paquete Python `damned`

```python
from damned import Session, AsyncSession, Response

s = Session(impersonate="chrome_155", proxy=None, timeout=30, verify=True)
r = s.get("https://tls.peet.ws/api/all")
r.status_code, r.headers, r.text, r.content, r.url, r.http_version, r.conn_info  # conn_info["resumed"] y conn_info["ech"]

with Session(impersonate="firefox_155") as s: ...
s.close()

async with AsyncSession(impersonate="safari_27_0") as s:
    r = await s.get("https://example.com")
```

Requisitos:
- `damned/_ffi.py`: carga del `.so` (busca en `DAMNED_LIB`, luego `dist/`, luego junto al paquete), declara `argtypes/restype`, envuelve strings y handles.
- `Response`: `.status_code`, `.headers` (case-insensitive, multi-valor), `.content` (bytes), `.text` (decodifica por charset del header o utf-8), `.json()`, `.url`, `.http_version`, `.conn_info`, `.ok`, `.raise_for_status()`, `.iter_content(chunk_size)`, `.iter_lines()`, `.cookies`, `.history`, `.elapsed`, `.close()`, y de contexto.
- Errores: `DamnedError` base; `DamnedTimeout`, `DamnedConnectError`, `DamnedTLSError`, `DamnedProxyError`, `DamnedRedirectError`, `DamnedCancelled`, `WebSocketClosed` (con `.code` y `.reason`); `raise_for_status` lanza `HTTPError` con `.response`. Con `kind="redirect"`, `DamnedRedirectError` expone `.status` y `.location`.
- WebSocket: `Session.websocket(url, ...)` y `AsyncSession.websocket(url, ...)` (`ws://`/`wss://`) devuelven `WebSocket` y `AsyncWebSocket`. Heredan headers/cookies/`proxy=`/`proxies=`/timeout de la sesión; aceptan `headers=`, `origin=` (por defecto `http(s)://host[:puerto]`, `""` lo omite), `subprotocols=`, `cookies=`, `proxy=`, `proxies=`, `timeout=`, `impersonate=`, `omit_headers=`, `compression=` (bool, por defecto `True`), `allow_redirects=` y `max_redirects=`. Validan el subprotocolo elegido por el servidor y aplican los `Set-Cookie` del handshake al jar. En `proxies=` un mapa `https` cubre `wss://` y `http` cubre `ws://`. Al cerrar la sesión se cierran los sockets abiertos. Métodos: `send`/`send_text`/`send_bytes`/`send_json`/`ping`/`pong`/`recv`/`recv_frame`/`recv_json`/`close`, iteración, context managers, `.status_code`, `.headers`, `.raw_headers`, `.conn_info`, `.subprotocol`, `.compression`, `.extensions`, `.closed`, `.close_code`, `.close_reason`.
- `Session.request(method, url, headers=..., data=..., json=..., content=..., params=..., auth=..., cookies=..., files=..., retries=..., retry_delay=..., max_redirects=..., referer=..., proxy=..., proxies=..., impersonate=..., timeout=..., cancel_event=..., mode=..., client_hints=..., **kw)` + atajos `get/post/put/patch/delete/head/options`. `Session` acepta además `proxies=`, `max_redirects=`, `retries=`, `retry_delay=`, `cookies=`, `impersonate=` por petición, `ech=`, `doh=`, `ech_config=` y cabeceras de sesión mutables (`session.headers` se fusiona bajo las de la petición en cada envío).
- `params` → query string con `urllib.parse`; `json=` → body + `content-type: application/json`; `data=` dict → `application/x-www-form-urlencoded`; bytes/str → tal cual; `files=` → `multipart/form-data` (content-type adivinado por extensión si no se da).
- Streaming de subida: `files=` y `data=<fichero/iterable>` se envían por trozos de 64 KiB a través de la tubería nativa (`body_upload`), sin cargar el archivo en memoria. Las fuentes seekable se rebobinan por intento (reintento o 307/308); una fuente no seekable no se puede repetir y lanza `DamnedError` en vez de enviar bytes truncados. Los bytes de `data=`/`content=` sí van en `body_b64`.
- `timeout=` acepta segundos o `(connect, read)`. `connect` cubre DNS/TCP/proxy/TLS y el handshake QUIC; `read` es inactividad: se reinicia con cada avance de subida y con cada lectura del cuerpo. `cancel_event=` (`threading.Event`) aborta una petición en vuelo (cabeceras, cuerpo o subida) y lanza `DamnedCancelled`; cancelar una tarea de `AsyncSession` hace lo mismo.
- `auth=` → `Authorization: Basic ...`; `cookies=` añade cookies a esa petición encima del jar.
- `headers` se preserva **en orden** (dict de Python conserva inserción). El orden importa: es parte del fingerprint. `default_headers=False` desactiva los defaults del perfil.
- Cookies: **las posee Python** (`damned/cookies.py`), no Go. El core no lleva `cookiejar` (si lo llevara, cada cookie viajaría dos veces). El jar replica reglas de navegador: parser propio de `Set-Cookie` (valores entrecomillados, `=` dentro del valor, varias cabeceras, fechas RFC 6265), cookie host-only vs domain, path por defecto y matching de path, `Secure`, `Expires`/`Max-Age` (con borrado), `HttpOnly`, `SameSite`, prefijos `__Host-`/`__Secure-`, rechazo de `Domain` que sea sufijo público (PSL incluida en `_data/public_suffix_list.dat.gz`) o que cruce de host, reemplazo conservando el orden de creación, orden de envío por path más largo y luego creación (como Chromium), límites por dominio (180) y globales (3000) con desalojo LRU. `Response.cookies` usa el mismo parser. API tipo `curl_cffi`: `set/get/get_dict/update/delete/clear`, dict-like; `cookies=` por petición sobrescribe cookies del jar con el mismo nombre; un rango `Set-Cookie` en un salto de redirección se aplica antes del siguiente salto. En redirecciones a otro host se eliminan `authorization`, `proxy-authorization` y una cabecera `cookie` manual.
- Redirecciones: **las sigue Python**, no Go (el puente recibe siempre `allow_redirects=false`). Así `history`/`elapsed` son exactos y cada salto actualiza el jar. Reglas: 303 y 301/302 con POST → GET sin cuerpo; 307/308 conservan método y cuerpo; `https -> http` se rechaza; `max_redirects` (10 por defecto).
- Reintentos: `retries=` reintenta `connect` en cualquier método y `timeout` solo en métodos idempotentes; `retry_delay` es la espera base, multiplicada por intento.
- `damned.requests`: fachada estilo curl_cffi (`get/post/...` con `impersonate=`, sesión efímera por llamada) para migrar scripts sin cambios.
- Alias de perfil: nombre canónico (`chrome_155`), familia (`chrome`), y estilo curl_cffi (`chrome155`, `safari27_2`).
- Retos JS: `Session(solver=...)` acepta un callable `solver(challenge) -> solución` o un objeto con `.solve(challenge)`. El módulo `damned.solver` detecta Cloudflare/Akamai/DataDome/PerimeterX/Incapsula/Kasada, entrega un `Challenge` (`url`, `status_code`, `headers`, `body`, `kind`) y normaliza la respuesta a `Solution(cookies, headers)`; se reintenta **una vez**. Sin solver, o con `None`, el reto se devuelve intacto. `stream=True` nunca invoca al solver.
- Diagnóstico: `Session.diagnose(url=..., profile=None, baseline=None)` y `AsyncSession.diagnose(...)` devuelven un `Diagnosis` (o `diagnose_payload(payload, profile, url, baseline)`) comparando el JSON de peet.ws contra los baselines de `damned/_data/baselines/`. Normaliza GREASE y marca `tls.ja3_hash` como `SKIP`/informativo en perfiles Chromium (orden de extensiones variable); `ja4` y el resto de campos críticos siguen siendo bloqueantes.
- Cookies en disco: `CookieJar.save/load` y `Session/AsyncSession.save_cookies/load_cookies` usan formato Netscape `cookies.txt` (cabecera `#HttpOnly_` para HttpOnly, expiradas ignoradas). `Session(..., cookies={...})` siembra el jar. `verify` acepta `bool` o ruta PEM (`Session.ca_cert`).
- `impersonate=` por petición en `Session.request(...)` usa handles alternativos cacheados en la sesión (se cierran con `close()`); en cada salto de redirección se recalculan `referer`, `sec-fetch-site`, `sec-fetch-user` (se omite con `omit_headers`) y `origin`, y en cambio de origen se descartan `authorization`, `proxy-authorization`, `cookie` y `host`.
