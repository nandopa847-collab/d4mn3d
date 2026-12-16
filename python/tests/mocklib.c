/*
 * mocklib.c — fake libdamned for the Python test suite.
 *
 * Implements the damned_* functions of CONTRACTS.md §2 with fixed, deterministic
 * responses.  It is NOT the real engine; it only exercises the ctypes layer.
 *
 * Behavior:
 *   - damned_session_new: returns a handle unless config contains "fail_session";
 *     on failure it sets damned_last_error() to a JSON payload.
 *   - damned_request: NULL + session error when the request JSON contains one of
 *     "mock-timeout", "mock-connect", "mock-tls", "mock-proxy",
 *     "mock-redirect", "mock-invalid-url" or "mock-read".
 *   - Error strings (session_error, response_error, last_error) are JSON
 *     {"kind","msg","url"}; "" means no error.
 *   - response body: request JSON itself when the URL contains "/echo",
 *     "not found" for 4xx/5xx, "hola mundo" otherwise.
 *   - response status: parsed from "/status/<code>" in the URL, else 200.
 *   - response headers always include two "x-multi" values and a Set-Cookie.
 */

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char *error;
    char *id;
} MockSession;

typedef struct {
    int status;
    char *url;
    char *body;
    long long body_len;
    long long offset;
    char *error;
    int is_echo;
    int read_error;
    int prefetch;
} MockResponse;

static char *g_last_error = NULL;

static char *mock_strdup(const char *value) {
    const char *source = value ? value : "";
    size_t length = strlen(source) + 1;
    char *copy = (char *)malloc(length);
    if (copy) {
        memcpy(copy, source, length);
    }
    return copy;
}

static void mock_set_error(MockSession *session, const char *message) {
    if (!session) {
        return;
    }
    free(session->error);
    session->error = mock_strdup(message);
}

/* Build {"kind","msg","url"} with fixed, quote-free values. */
static char *mock_error_json(const char *kind, const char *msg, const char *url) {
    const char *k = kind ? kind : "";
    const char *m = msg ? msg : "";
    const char *u = url ? url : "";
    size_t length = strlen(k) + strlen(m) + strlen(u) + 64;
    char *buffer = (char *)malloc(length);
    if (!buffer) {
        return NULL;
    }
    snprintf(
        buffer,
        length,
        "{\"kind\":\"%s\",\"msg\":\"%s\",\"url\":\"%s\"}",
        k,
        m,
        u);
    return buffer;
}

static void mock_raise(MockSession *session, const char *kind, const char *msg) {
    char *payload = mock_error_json(kind, msg, "");
    if (!payload) {
        return;
    }
    if (session) {
        free(session->error);
        session->error = mock_strdup(payload);
    }
    free(g_last_error);
    g_last_error = payload;
}

/* Minimal extractor for a top-level JSON string field. */
static char *json_get_string(const char *json, const char *key) {
    if (!json || !key) {
        return mock_strdup("");
    }
    char pattern[128];
    snprintf(pattern, sizeof(pattern), "\"%s\"", key);

    const char *cursor = strstr(json, pattern);
    if (!cursor) {
        return mock_strdup("");
    }
    cursor += strlen(pattern);
    while (*cursor == ' ' || *cursor == '\t' || *cursor == '\n' || *cursor == '\r') {
        cursor++;
    }
    if (*cursor != ':') {
        return mock_strdup("");
    }
    cursor++;
    while (isspace((unsigned char)*cursor)) {
        cursor++;
    }
    if (*cursor != '"') {
        return mock_strdup("");
    }
    cursor++;

    size_t capacity = strlen(cursor) + 1;
    char *out = (char *)malloc(capacity);
    if (!out) {
        return NULL;
    }
    size_t written = 0;
    while (*cursor && *cursor != '"') {
        if (*cursor == '\\' && cursor[1]) {
            cursor++;
            switch (*cursor) {
                case 'n': out[written++] = '\n'; break;
                case 'r': out[written++] = '\r'; break;
                case 't': out[written++] = '\t'; break;
                default: out[written++] = *cursor; break;
            }
            cursor++;
        } else {
            out[written++] = *cursor++;
        }
    }
    out[written] = '\0';
    return out;
}

char *damned_version(void) {
    return mock_strdup("0.1.0-mock");
}

char *damned_last_error(void) {
    return mock_strdup(g_last_error ? g_last_error : "");
}

void *damned_session_new(const char *config_json) {
    if (config_json && strstr(config_json, "fail_session")) {
        mock_raise(NULL, "tls", "mock session creation failed");
        return NULL;
    }
    MockSession *session = (MockSession *)calloc(1, sizeof(MockSession));
    if (!session) {
        return NULL;
    }
    session->error = mock_strdup("");
    session->id = mock_strdup("mock-session-0001");
    return session;
}

void damned_session_free(void *handle) {
    MockSession *session = (MockSession *)handle;
    if (!session) {
        return;
    }
    free(session->error);
    free(session->id);
    free(session);
}

char *damned_session_error(void *handle) {
    MockSession *session = (MockSession *)handle;
    if (!session) {
        return mock_strdup("");
    }
    return mock_strdup(session->error);
}

char *damned_session_id(void *handle) {
    MockSession *session = (MockSession *)handle;
    if (!session) {
        return mock_strdup("");
    }
    return mock_strdup(session->id);
}

void *damned_request(void *handle, const char *request_json) {
    MockSession *session = (MockSession *)handle;
    if (!session) {
        return NULL;
    }

    static const struct {
        const char *needle;
        const char *kind;
        const char *message;
    } failures[] = {
        {"mock-timeout", "timeout", "mock request timed out"},
        {"mock-connect", "connect", "mock connection refused"},
        {"mock-tls", "tls", "mock handshake failure"},
        {"mock-proxy", "proxy", "mock proxy unreachable"},
        {"mock-redirect", "too_many_redirects", "mock redirect loop"},
        {"mock-invalid-url", "invalid_url", "mock invalid URL"},
        {"mock-read", "read", "mock read failure"},
    };
    if (request_json) {
        size_t index;
        for (index = 0; index < sizeof(failures) / sizeof(failures[0]); index++) {
            if (strstr(request_json, failures[index].needle)) {
                mock_raise(session, failures[index].kind, failures[index].message);
                return NULL;
            }
        }
    }

    MockResponse *response = (MockResponse *)calloc(1, sizeof(MockResponse));
    if (!response) {
        return NULL;
    }
    response->status = 200;
    response->url = json_get_string(request_json, "url");
    response->error = mock_strdup("");
    response->is_echo = request_json && strstr(request_json, "/echo") != NULL;
    response->prefetch =
        !(request_json &&
          (strstr(request_json, "\"stream\": true") ||
           strstr(request_json, "\"stream\":true")));
    response->read_error =
        request_json && strstr(request_json, "mock-body-error") != NULL;
    if (response->read_error) {
        free(response->error);
        response->error =
            mock_error_json("read", "mock body read failed", "");
    }

    if (request_json) {
        const char *marker = strstr(request_json, "/status/");
        if (marker) {
            int status = atoi(marker + strlen("/status/"));
            if (status >= 100 && status < 600) {
                response->status = status;
            }
        }
    }

    if (response->is_echo) {
        response->body = mock_strdup(request_json);
    } else if (response->status >= 400) {
        response->body = mock_strdup("not found");
    } else {
        response->body = mock_strdup("hola mundo");
    }
    response->body_len = response->body ? (long long)strlen(response->body) : 0;

    mock_set_error(session, "");
    return response;
}

int damned_response_status(void *handle) {
    MockResponse *response = (MockResponse *)handle;
    return response ? response->status : 0;
}

char *damned_response_headers(void *handle) {
    MockResponse *response = (MockResponse *)handle;
    const char *content_type =
        (response && response->is_echo) ? "application/json; charset=utf-8"
                                        : "text/plain; charset=utf-8";
    char buffer[512];
    snprintf(
        buffer,
        sizeof(buffer),
        "[[\"content-type\",\"%s\"],[\"x-multi\",\"a\"],[\"x-multi\",\"b\"],"
        "[\"set-cookie\",\"session=abc123; Path=/\"],[\"x-mock\",\"1\"]]",
        content_type);
    return mock_strdup(buffer);
}

char *damned_response_url(void *handle) {
    MockResponse *response = (MockResponse *)handle;
    if (!response || !response->url) {
        return mock_strdup("");
    }
    return mock_strdup(response->url);
}

char *damned_response_proto(void *handle) {
    (void)handle;
    return mock_strdup("HTTP/2.0");
}

char *damned_response_conn(void *handle) {
    (void)handle;
    return mock_strdup(
        "{\"tls_version\":\"TLS 1.3\","
        "\"cipher_suite\":\"TLS_AES_128_GCM_SHA256\","
        "\"alpn\":\"h2\","
        "\"server_name\":\"example.test\","
        "\"ja3\":\"771,4865-4866-4867,0-23-65281-10-11-35-16-5-51,29-23-24,0\"}");
}

/* ---- binary metadata helpers (mirror bridge/response.go) ---------------- */

static unsigned char *meta_u32(unsigned char *dst, unsigned int value) {
    dst[0] = (unsigned char)(value & 0xff);
    dst[1] = (unsigned char)((value >> 8) & 0xff);
    dst[2] = (unsigned char)((value >> 16) & 0xff);
    dst[3] = (unsigned char)((value >> 24) & 0xff);
    return dst + 4;
}

static unsigned char *meta_str(unsigned char *dst, const char *text) {
    size_t len = text ? strlen(text) : 0;
    dst = meta_u32(dst, (unsigned int)len);
    if (len > 0 && text) {
        memcpy(dst, text, len);
        dst += len;
    }
    return dst;
}

char *damned_response_meta(void *handle, long long *total) {
    MockResponse *response = (MockResponse *)handle;
    static const char *header_names[] = {"content-type", "x-multi", "x-multi",
                                         "set-cookie", "x-mock"};
    static const char *header_values[] = {"", "a", "b",
                                          "session=abc123; Path=/", "1"};
    const char *content_type;
    const char *values[5];
    long long body_len = 0;
    long long remaining;
    char *body_start = NULL;
    unsigned char *meta;
    unsigned char *cursor;
    unsigned char *out;
    unsigned long long length;
    unsigned long long meta_len;
    unsigned char flags = 0;
    int index;

    if (total) {
        *total = 0;
    }
    if (!response) {
        return NULL;
    }
    content_type = response->is_echo ? "application/json; charset=utf-8"
                                     : "text/plain; charset=utf-8";
    for (index = 0; index < 5; index++) {
        values[index] = header_values[index];
    }
    values[0] = content_type;

    if (response->read_error) {
        if (response->prefetch) {
            flags |= 2;
        }
    } else if (response->prefetch) {
        remaining = response->body_len - response->offset;
        if (remaining <= 65536) {
            body_len = remaining;
            body_start = response->body + response->offset;
            response->offset = response->body_len;
            flags |= 1;
        }
    }

    meta = (unsigned char *)malloc(4096);
    if (!meta) {
        return NULL;
    }
    cursor = meta;
    *cursor++ = flags;
    cursor = meta_u32(cursor, (unsigned int)response->status);
    cursor = meta_u32(cursor, 5);
    for (index = 0; index < 5; index++) {
        cursor = meta_str(cursor, header_names[index]);
        cursor = meta_str(cursor, values[index]);
    }
    cursor = meta_str(cursor, response->url ? response->url : "");
    cursor = meta_str(cursor, "HTTP/2.0");
    cursor = meta_str(cursor, "TLS 1.3");
    cursor = meta_str(cursor, "TLS_AES_128_GCM_SHA256");
    cursor = meta_str(cursor, "h2");
    cursor = meta_str(cursor, "example.test");
    cursor = meta_str(cursor, "771,4865-4866-4867,0-23-65281-10-11-35-16-5-51,29-23-24,0");
    cursor = meta_str(cursor, "mock");
    *cursor++ = 0; /* resumed */
    *cursor++ = 0; /* ech */
    if (flags & 2) {
        cursor = meta_str(cursor, response->error);
    }
    meta_len = (unsigned long long)(cursor - meta);

    length = 8 + meta_len + (unsigned long long)body_len;
    out = (unsigned char *)malloc((size_t)length);
    if (!out) {
        free(meta);
        return NULL;
    }
    {
        unsigned long long value = meta_len;
        for (index = 0; index < 8; index++) {
            out[index] = (unsigned char)(value >> (8 * index));
        }
    }
    memcpy(out + 8, meta, (size_t)meta_len);
    if (body_len > 0 && body_start) {
        memcpy(out + 8 + meta_len, body_start, (size_t)body_len);
    }
    free(meta);
    if (total) {
        *total = (long long)length;
    }
    return (char *)out;
}

long long damned_response_read(void *handle, char *buffer, long long capacity) {
    MockResponse *response = (MockResponse *)handle;
    if (!response) {
        return -1;
    }
    if (response->read_error) {
        return -1;
    }
    if (!buffer || capacity <= 0) {
        /* Contract: report the total known size. */
        return response->body_len;
    }
    if (response->offset >= response->body_len) {
        return 0;
    }
    long long remaining = response->body_len - response->offset;
    long long count = capacity < remaining ? capacity : remaining;
    memcpy(buffer, response->body + response->offset, (size_t)count);
    response->offset += count;
    return count;
}

char *damned_response_error(void *handle) {
    MockResponse *response = (MockResponse *)handle;
    if (!response) {
        return mock_strdup("");
    }
    return mock_strdup(response->error);
}

void damned_response_close(void *handle) {
    MockResponse *response = (MockResponse *)handle;
    if (!response) {
        return;
    }
    free(response->url);
    free(response->body);
    free(response->error);
    free(response);
}

typedef struct {
    char *data;
    size_t len;
    size_t cap;
    int closed;
} MockUpload;

void *damned_upload_new(void) {
    MockUpload *upload = (MockUpload *)calloc(1, sizeof(MockUpload));
    return upload;
}

long long damned_upload_write(void *handle, const char *buffer, long long length) {
    MockUpload *upload = (MockUpload *)handle;
    if (!upload || upload->closed || !buffer || length < 0) {
        return -1;
    }
    if (length == 0) {
        return 0;
    }
    size_t needed = upload->len + (size_t)length;
    if (needed > upload->cap) {
        size_t cap = upload->cap ? upload->cap : 256;
        while (cap < needed) {
            cap *= 2;
        }
        char *grown = (char *)realloc(upload->data, cap);
        if (!grown) {
            return -1;
        }
        upload->data = grown;
        upload->cap = cap;
    }
    memcpy(upload->data + upload->len, buffer, (size_t)length);
    upload->len += (size_t)length;
    return length;
}

void damned_upload_close(void *handle) {
    MockUpload *upload = (MockUpload *)handle;
    if (!upload) {
        return;
    }
    upload->closed = 1;
}

void damned_upload_fail(void *handle, const char *message) {
    (void)message;
    damned_upload_close(handle);
}

void damned_upload_release(void *handle) {
    MockUpload *upload = (MockUpload *)handle;
    if (!upload) {
        return;
    }
    free(upload->data);
    free(upload);
}

void damned_request_cancel(void *handle, const char *cancel_id) {
    (void)handle;
    (void)cancel_id;
}

void damned_free_string(char *pointer) {
    free(pointer);
}
