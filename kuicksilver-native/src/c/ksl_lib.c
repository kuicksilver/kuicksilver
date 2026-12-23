/* Copyright 2026 The Kuicksilver Authors
 * SPDX-License-Identifier: Apache-2.0 */
/* Library lifecycle and the error model: errors are copied into the owning object inside the same call. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1 /* clock_gettime, CLOCK_BOOTTIME under -std=c11 on glibc */
#endif
#include "ksl_internal.h"
#include <stdio.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <time.h>
#endif

int ksl_system_openssl_version_ok(unsigned long num, unsigned max_major) {
    return num >= 0x30500000UL && (num >> 28) <= max_major;
}

#ifdef KSL_SYSTEM_OPENSSL
#include <dlfcn.h>
/* System libssl (Linux only): version floor 3.5, ceiling KSL_SYSTEM_OPENSSL_MAX_MAJOR (ksl_internal.h), the QUIC TLS API must exist, and a keylog environment is refused outright
 * because a distribution libssl may have been built with enable-sslkeylog, and key logging goes only through the explicit KeylogSink. */
static int check_system_openssl(void) {
    if (!ksl_system_openssl_version_ok(OpenSSL_version_num(), KSL_SYSTEM_OPENSSL_MAX_MAJOR))
        return KSL_INIT_VERSION;
    if (!dlsym(RTLD_DEFAULT, "SSL_set_quic_tls_cbs"))
        return KSL_INIT_MISSING_SYMBOL;
    const char *k = getenv("SSLKEYLOGFILE");
    if (k && *k)
        return KSL_INIT_KEYLOG_ENV;
    return KSL_OK;
}
#endif
#ifdef _WIN32
int ksl_win_sockets_init(void); /* ksl_udp_win.c: WSAStartup once */
#endif
int ksl_init(void) {
#ifdef _WIN32
    ksl_win_sockets_init(); /* address lookups (getaddrinfo) need Winsock before any socket exists */
#endif
#ifdef KSL_SYSTEM_OPENSSL
    int rc = check_system_openssl();
    if (rc != KSL_OK)
        return rc;
#endif
    return OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG | OPENSSL_INIT_NO_ATEXIT, NULL) ? KSL_OK : KSL_ERROR;
}
/* The shim is versioned by its ABI (as the JVM library file names are), not by the Maven version it ships in: the same
 * libksl serves every release of one ABI and stays byte-identical across them (tools/check/double-build.sh). */
const char *ksl_version(void) {
    static char buf[128];
    snprintf(buf, sizeof buf, "ksl abi %u / %s", (unsigned)KSL_ABI_VERSION, OpenSSL_version(OPENSSL_VERSION));
    return buf;
}
uint32_t ksl_abi_version(void) {
    return KSL_ABI_VERSION;
}

int64_t ksl_boot_nanos(void) {
#ifdef _WIN32
    /* the performance counter goes on through sleep and hibernation; whole seconds apart, so the product cannot overflow */
    LARGE_INTEGER f, t;
    if (!QueryPerformanceFrequency(&f) || !QueryPerformanceCounter(&t) || f.QuadPart <= 0)
        return -1;
    return t.QuadPart / f.QuadPart * 1000000000LL + t.QuadPart % f.QuadPart * 1000000000LL / f.QuadPart;
#else
#ifdef __APPLE__
    const clockid_t id =
        CLOCK_MONOTONIC_RAW; /* mach_continuous_time; CLOCK_UPTIME_RAW is the one that stops in sleep */
#else
    const clockid_t id = CLOCK_BOOTTIME; /* CLOCK_MONOTONIC plus the time suspended */
#endif
    struct timespec ts;
    if (clock_gettime(id, &ts) != 0)
        return -1;
    return (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
#endif
}

/* 32-bit cells: 64-bit atomics would need libatomic on some 32-bit Android ABIs; no build holds 2^31 live objects */
static int32_t live[KSL_LIVE_COUNT];
void ksl_live_add(int which, int delta) {
    if (which >= 0 && which < KSL_LIVE_COUNT)
        __atomic_add_fetch(&live[which], delta, __ATOMIC_RELAXED);
}
int ksl_live_objects(int64_t *out, size_t n) {
    for (size_t i = 0; out && i < n && i < KSL_LIVE_COUNT; i++)
        out[i] = __atomic_load_n(&live[i], __ATOMIC_RELAXED);
    return KSL_LIVE_COUNT;
}

uint32_t ksl_pack_openssl_error(unsigned long e) {
    return ((uint32_t)ERR_GET_LIB(e) << 16) | (uint32_t)(ERR_GET_REASON(e) & 0xffff);
}
/* The codes only ksl itself decides: a call in the wrong state or past its time, a bound of its own, an allocation of its own.
   None of them is ever the fallback of an OpenSSL call that failed, so an OpenSSL error still queued on the thread (left by an
   earlier call) is not the reason and must not replace them: the callers classify by the code (the Kotlin side takes
   KSL_E_NOT_PAUSED for a call in the wrong state and an OpenSSL code for a protocol failure). KSL_E_BAD_ARG and
   KSL_E_NOT_SUPPORTED are not here: they also name the call when OpenSSL refused it, and then OpenSSL's code is the report. */
static int own_decision(uint32_t code) {
    switch (code) {
    case KSL_E_NO_VERIFY_NAME:
    case KSL_E_SERVER_PAUSE_FORBIDDEN:
    case KSL_E_NOT_PAUSED:
    case KSL_E_CTX_FROZEN:
    case KSL_E_TOO_LATE:
    case KSL_E_CRYPTO_LEVEL:
    case KSL_E_NO_MEMORY:
        return 1;
    default:
        return 0;
    }
}
static void capture(uint32_t *code, char *msg, uint32_t fallback, const char *text) {
    unsigned long e = own_decision(fallback) ? 0 : ERR_peek_last_error();
    if (e) {
        *code = ksl_pack_openssl_error(e);
        ERR_error_string_n(e, msg, KSL_MSG);
    } else {
        *code = fallback;
        snprintf(msg, KSL_MSG, "%s", text ? text : "ksl error");
    }
    ERR_clear_error();
}
void ksl_ctx_set_error(ksl_ctx *c, uint32_t fallback, const char *msg) {
    capture(&c->last_err, c->last_msg, fallback, msg);
}
void ksl_ssl_set_error(ksl_ssl *s, uint32_t fallback, const char *msg) {
    capture(&s->last_err, s->last_msg, fallback, msg);
}
int ksl_ssl_fail(ksl_ssl *s, uint32_t code, const char *msg) {
    s->fatal = 1;
    ERR_clear_error();
    s->last_err = code;
    snprintf(s->last_msg, KSL_MSG, "%s", msg);
    return KSL_ERROR;
}
int ksl_ctx_last_error(ksl_ctx *c, uint32_t *packed, char *buf, size_t len) {
    if (packed)
        *packed = c->last_err;
    if (buf && len)
        snprintf(buf, len, "%s", c->last_msg);
    return KSL_OK;
}
int ksl_ssl_last_error(ksl_ssl *s, uint32_t *packed, int *alert, char *buf, size_t len) {
    if (packed)
        *packed = s->last_err;
    if (alert)
        *alert = (s->last_alert & 0x1ff) | ((s->verify_err & 0x7fff) << 16);
    if (buf && len)
        snprintf(buf, len, "%s", s->last_msg);
    return KSL_OK;
}
