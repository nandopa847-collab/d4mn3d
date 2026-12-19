/* _damnedfast: compiled fast path over libdamned.so.
 *
 * Wraps the fused damned_request_meta export and decodes the v2 binary
 * metadata straight into Python objects, skipping ctypes marshaling and
 * the Python-side _decode_meta pass on the hot request path.
 *
 * The module is optional: _ffi falls back to ctypes when it is missing.
 */

#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef char *(*request_meta_fn)(void *, const char *, long long *);
typedef char *(*str_fn)(void *);
typedef char *(*void_fn)(void);
typedef void (*free_fn)(void *);

static void *h_lib;
static request_meta_fn fn_request_meta;
static str_fn fn_session_error;
static void_fn fn_last_error;
static free_fn fn_free_string;

static int fast_ready = 0;

static uint32_t rd32(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t rd64(const unsigned char *p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}
static int32_t rdi32(const unsigned char *p) {
    return (int32_t)rd32(p);
}

/* Decode one NUL-separated blob into a Python list of strings. */
static PyObject *blob_strs(const unsigned char *p, uint32_t len, const char *encoding) {
    PyObject *list = PyList_New(0);
    if (!list) return NULL;
    const unsigned char *end = p + len;
    while (p < end) {
        const unsigned char *nul = memchr(p, 0, (size_t)(end - p));
        if (!nul) nul = end;
        PyObject *s = PyUnicode_Decode(p, (Py_ssize_t)(nul - p), encoding, "replace");
        if (!s) { Py_DECREF(list); return NULL; }
        if (PyList_Append(list, s) < 0) { Py_DECREF(s); Py_DECREF(list); return NULL; }
        Py_DECREF(s);
        p = nul + 1;
    }
    return list;
}

/* Parse the v2 metadata blob; returns a new dict or NULL with an exception. */
static PyObject *decode_meta_v2(const unsigned char *m, size_t mlen) {
    if (mlen < 5) {
        PyErr_SetString(PyExc_ValueError, "damned_request_meta: short metadata");
        return NULL;
    }
    unsigned char flags = m[0];
    int32_t status = rdi32(m + 1);
    size_t off = 5;
    PyObject *headers = NULL;
    if (!(flags & 4)) {
        PyErr_SetString(PyExc_ValueError, "damned_request_meta: expected v2 metadata");
        return NULL;
    }
    /* headers blob */
    if (off + 4 > mlen) goto truncated;
    uint32_t hlen = rd32(m + off); off += 4;
    if (off + hlen > mlen) goto truncated;
    PyObject *hparts = blob_strs(m + off, hlen, "latin-1");
    if (!hparts) return NULL;
    off += hlen;
    headers = PyList_New(0);
    if (!headers) { Py_DECREF(hparts); return NULL; }
    Py_ssize_t hn = PyList_GET_SIZE(hparts);
    for (Py_ssize_t i = 0; i + 1 < hn; i += 2) {
        PyObject *pair = PyTuple_Pack(2, PyList_GET_ITEM(hparts, i), PyList_GET_ITEM(hparts, i + 1));
        if (!pair || PyList_Append(headers, pair) < 0) {
            Py_XDECREF(pair); Py_DECREF(hparts); Py_DECREF(headers);
            return NULL;
        }
        Py_DECREF(pair);
    }
    Py_DECREF(hparts);
    /* fixed fields blob: url, proto, tls, cipher, alpn, server, ja3, profile */
    if (off + 4 > mlen) goto truncated;
    uint32_t flen = rd32(m + off); off += 4;
    if (off + flen > mlen) goto truncated;
    PyObject *fields = blob_strs(m + off, flen, "utf-8");
    if (!fields) { Py_DECREF(headers); return NULL; }
    off += flen;
    if (off + 2 > mlen) goto truncated;
    int resumed = m[off] != 0;
    int ech = m[off + 1] != 0;
    off += 2;
    /* optional error string */
    PyObject *error = Py_None;
    Py_INCREF(error);
    if (flags & 2) {
        if (off + 4 > mlen) goto truncated2;
        uint32_t elen = rd32(m + off); off += 4;
        if (off + elen > mlen) goto truncated2;
        Py_DECREF(error);
        error = PyUnicode_Decode((const char *)(m + off), elen, "utf-8", "replace");
        if (!error) { Py_DECREF(fields); Py_DECREF(headers); return NULL; }
        off += elen;
    }

    PyObject *meta = PyDict_New();
    if (!meta) goto fail;
    if (PyDict_SetItemString(meta, "status", PyLong_FromLong(status)) < 0) goto fail;
    if (PyDict_SetItemString(meta, "headers", headers) < 0) goto fail;
    if (PyDict_SetItemString(meta, "url", PyList_GET_SIZE(fields) > 0 ? PyList_GET_ITEM(fields, 0) : PyUnicode_FromString("")) < 0) goto fail;
    if (PyDict_SetItemString(meta, "proto", PyList_GET_SIZE(fields) > 1 ? PyList_GET_ITEM(fields, 1) : PyUnicode_FromString("")) < 0) goto fail;
    PyObject *conn = PyDict_New();
    if (!conn) goto fail;
    static const char *keys[] = {"tls_version", "cipher_suite", "alpn", "server_name", "ja3", "profile"};
    for (int i = 0; i < 6; i++) {
        PyObject *v = (PyList_GET_SIZE(fields) > 2 + i) ? PyList_GET_ITEM(fields, 2 + i) : PyUnicode_FromString("");
        if (PyDict_SetItemString(conn, keys[i], v) < 0) { Py_DECREF(conn); goto fail; }
    }
    if (PyDict_SetItemString(conn, "resumed", resumed ? Py_True : Py_False) < 0) { Py_DECREF(conn); goto fail; }
    if (PyDict_SetItemString(conn, "ech", ech ? Py_True : Py_False) < 0) { Py_DECREF(conn); goto fail; }
    Py_INCREF(conn);
    if (PyDict_SetItemString(meta, "conn", conn) < 0) { Py_DECREF(conn); goto fail; }
    Py_DECREF(conn);
    if (PyDict_SetItemString(meta, "eof", (flags & 1) ? Py_True : Py_False) < 0) goto fail;
    if (flags & 2) {
        if (PyDict_SetItemString(meta, "error", error) < 0) goto fail;
    }
    Py_DECREF(fields);
    Py_DECREF(headers);
    Py_DECREF(error);
    return meta;

truncated2:
    Py_DECREF(error); Py_DECREF(fields); Py_DECREF(headers);
    PyErr_SetString(PyExc_ValueError, "damned_request_meta: truncated metadata");
    return NULL;
truncated:
    Py_XDECREF(headers);
    PyErr_SetString(PyExc_ValueError, "damned_request_meta: truncated metadata");
    return NULL;
fail:
    Py_DECREF(meta); Py_DECREF(fields); Py_DECREF(headers); Py_DECREF(error);
    return NULL;
}

static PyObject *fast_request_meta(PyObject *self, PyObject *args) {
    unsigned long long sess;
    Py_buffer payload;
    if (!PyArg_ParseTuple(args, "Ky*", &sess, &payload)) return NULL;

    long long total = 0;
    char *buf;
    Py_BEGIN_ALLOW_THREADS
    buf = fn_request_meta((void *)(uintptr_t)sess, payload.buf, &total);
    Py_END_ALLOW_THREADS
    PyBuffer_Release(&payload);
    if (!buf) {
        /* Return the session error JSON; Python raises error_from_payload. */
        char *err = fn_session_error ? fn_session_error((void *)(uintptr_t)sess) : NULL;
        if (!err && fn_last_error) err = fn_last_error();
        if (err) {
            PyObject *s = PyUnicode_DecodeUTF8(err, (Py_ssize_t)strlen(err), "replace");
            if (fn_free_string) fn_free_string(err);
            return s ? s : Py_None;
        }
        Py_RETURN_NONE;
    }

    const unsigned char *raw = (const unsigned char *)buf;
    if ((size_t)total < 16) {
        if (fn_free_string) fn_free_string(buf);
        PyErr_SetString(PyExc_ValueError, "damned_request_meta: short buffer");
        return NULL;
    }
    uint64_t meta_len = rd64(raw);
    if (16 + meta_len > (uint64_t)total) {
        if (fn_free_string) fn_free_string(buf);
        PyErr_SetString(PyExc_ValueError, "damned_request_meta: truncated buffer");
        return NULL;
    }
    uint64_t handle = rd64(raw + 8 + meta_len);
    const unsigned char *body = raw + 16 + meta_len;
    size_t body_len = (size_t)total - 16 - (size_t)meta_len;

    PyObject *meta = decode_meta_v2(raw + 8, (size_t)meta_len);
    if (!meta) { if (fn_free_string) fn_free_string(buf); return NULL; }
    PyObject *body_obj = PyBytes_FromStringAndSize((const char *)body, (Py_ssize_t)body_len);
    if (fn_free_string) fn_free_string(buf);
    if (!body_obj) { Py_DECREF(meta); return NULL; }

    PyObject *result = PyTuple_Pack(3, meta, PyLong_FromUnsignedLongLong(handle), body_obj);
    Py_DECREF(meta);
    Py_DECREF(body_obj);
    return result;
}

static PyObject *fast_init(PyObject *self, PyObject *args) {
    const char *path;
    if (!PyArg_ParseTuple(args, "s", &path)) return NULL;
    if (h_lib) { PyErr_SetString(PyExc_RuntimeError, "_damnedfast already initialized"); return NULL; }
    h_lib = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!h_lib) {
        PyErr_Format(PyExc_OSError, "dlopen(%s): %s", path, dlerror());
        return NULL;
    }
    fn_request_meta = (request_meta_fn)dlsym(h_lib, "damned_request_meta");
    fn_session_error = (str_fn)dlsym(h_lib, "damned_session_error");
    fn_last_error = (void_fn)dlsym(h_lib, "damned_last_error");
    fn_free_string = (free_fn)dlsym(h_lib, "damned_free_string");
    if (!fn_request_meta || !fn_session_error || !fn_last_error || !fn_free_string) {
        PyErr_SetString(PyExc_ImportError, "libdamned.so lacks required symbols for _damnedfast");
        return NULL;
    }
    fast_ready = 1;
    Py_RETURN_NONE;
}

static PyObject *fast_ready_fn(PyObject *self, PyObject *args) {
    return PyBool_FromLong(fast_ready);
}

static PyMethodDef methods[] = {
    {"init", fast_init, METH_VARARGS, "dlopen libdamned.so and resolve symbols"},
    {"request_meta", fast_request_meta, METH_VARARGS, "fused request+meta decode"},
    {"ready", fast_ready_fn, METH_NOARGS, "whether init succeeded"},
    {NULL, NULL, 0, NULL}
};

static struct PyModuleDef module = {PyModuleDef_HEAD_INIT, "_damnedfast", NULL, -1, methods};

PyMODINIT_FUNC PyInit__damnedfast(void) {
    return PyModule_Create(&module);
}
