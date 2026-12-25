/* Copyright 2026 The Kuicksilver Authors
 * SPDX-License-Identifier: Apache-2.0 */
/* ksl_resolve and ksl_addr_info: one family per query, arguments checked before any lookup, answers bounded by cap, and the
 * loopback addresses every host has (no network needed). */
#if defined(__linux__) && !defined(__ANDROID__)
#define _GNU_SOURCE /* as ksl_net.c, which is included below */
#endif
#include "test_common.h"
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN 1
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netdb.h>
#endif

/* ksl_net.c once more, under other names and with a system resolver that answers fed_list: how many addresses a real name has
   is the host's business, and no name has more than one everywhere */
static struct addrinfo *fed_list;
static int fed_freed;
static int fed_getaddrinfo(const char *name, const char *service, const struct addrinfo *hints, struct addrinfo **res) {
    (void)name;
    (void)service;
    (void)hints;
    *res = fed_list;
    return 0;
}
static void fed_freeaddrinfo(struct addrinfo *list) {
    fed_freed += list == fed_list;
}
#undef getaddrinfo
#undef freeaddrinfo
#define getaddrinfo fed_getaddrinfo
#define freeaddrinfo fed_freeaddrinfo
#define ksl_resolve fed_resolve
#define ksl_nat64_synthesize fed_nat64_synthesize
#define ksl_addr_info fed_addr_info
#include "ksl_net.c"
#undef getaddrinfo
#undef freeaddrinfo
#undef ksl_resolve
#undef ksl_nat64_synthesize
#undef ksl_addr_info

/* whether out (len bytes of entries) holds the address a of the family */
static int net_has(const uint8_t *out, size_t len, int family, const uint8_t *a, size_t alen) {
    for (size_t p = 0; p + KSL_RESOLVE_ENTRY_LEN <= len; p += KSL_RESOLVE_ENTRY_LEN)
        if (out[p] == family && memcmp(out + p + 1, a, alen) == 0)
            return 1;
    return 0;
}

static void resolve_one_family(void) {
    uint8_t out[KSL_RESOLVE_ENTRY_LEN * 32];
    size_t len = 0;
    static const uint8_t lo4[4] = {127, 0, 0, 1};
    int r = ksl_resolve("127.0.0.1", KSL_ADDR_V4, out, sizeof out, &len);
    CHECK(r == KSL_OK && len == KSL_RESOLVE_ENTRY_LEN && net_has(out, len, KSL_ADDR_V4, lo4, 4),
          "an IPv4 literal, as IPv4");
    r = ksl_resolve("localhost", KSL_ADDR_V4, out, sizeof out, &len);
    CHECK(r == KSL_OK && len >= KSL_RESOLVE_ENTRY_LEN && len % KSL_RESOLVE_ENTRY_LEN == 0, "localhost has IPv4");
    int only_v4 = 1;
    for (size_t p = 0; p < len; p += KSL_RESOLVE_ENTRY_LEN)
        only_v4 &= out[p] == KSL_ADDR_V4;
    CHECK(only_v4, "an A query answers IPv4 only");
    len = 7;
    r = ksl_resolve("127.0.0.1", KSL_ADDR_V6, out, sizeof out, &len);
    CHECK((r == KSL_DNS_NOT_FOUND || r == KSL_ERROR) && len == 0, "an IPv4 literal has no IPv6 address");
    static const uint8_t lo6[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    r = ksl_resolve("::1", KSL_ADDR_V6, out, sizeof out, &len);
    CHECK(r == KSL_OK && len == KSL_RESOLVE_ENTRY_LEN && net_has(out, len, KSL_ADDR_V6, lo6, 16),
          "an IPv6 literal, as IPv6");
}

static void resolve_bad_arguments(void) {
    uint8_t out[KSL_RESOLVE_ENTRY_LEN * 4];
    size_t len = 9;
    CHECK(ksl_resolve(NULL, KSL_ADDR_V4, out, sizeof out, &len) == KSL_ERROR && len == 0, "no name");
    CHECK(ksl_resolve("a b.example", KSL_ADDR_V4, out, sizeof out, &len) == KSL_ERROR, "a bad name is refused");
    CHECK(ksl_resolve("a..example", KSL_ADDR_V6, out, sizeof out, &len) == KSL_ERROR, "an empty label is refused");
    CHECK(ksl_resolve("localhost", 5, out, sizeof out, &len) == KSL_ERROR, "an unknown family");
    CHECK(ksl_resolve("localhost", KSL_ADDR_V4, NULL, 64, &len) == KSL_ERROR, "no buffer");
    CHECK(ksl_resolve("localhost", KSL_ADDR_V4, out, sizeof out, NULL) == KSL_ERROR, "no length");
    len = 9;
    CHECK(ksl_resolve("127.0.0.1", KSL_ADDR_V4, out, KSL_RESOLVE_ENTRY_LEN - 1, &len) == KSL_ERROR && len == 0,
          "a buffer below one entry is refused");
}

/* a name with two addresses: a buffer for one entry and a bit takes the first and nothing is written behind that entry; one for two
   takes both */
static void resolve_more_addresses_than_fit(void) {
    static const uint8_t ip[2][4] = {{192, 0, 2, 1}, {192, 0, 2, 2}};
    struct sockaddr_in sa[2];
    struct addrinfo ai[2];
    memset(sa, 0, sizeof sa);
    memset(ai, 0, sizeof ai);
    for (int i = 0; i < 2; i++) {
        sa[i].sin_family = AF_INET;
        memcpy(&sa[i].sin_addr, ip[i], 4);
        ai[i].ai_family = AF_INET;
        ai[i].ai_addr = (struct sockaddr *)&sa[i];
        ai[i].ai_addrlen = sizeof sa[i];
    }
    ai[0].ai_next = &ai[1];
    fed_list = &ai[0];
    fed_freed = 0;
    for (size_t fit = 1; fit <= 2; fit++) {
        uint8_t out[KSL_RESOLVE_ENTRY_LEN * 4]; /* longer than the cap given, so that a write past it is seen */
        size_t len = 0, end = fit * KSL_RESOLVE_ENTRY_LEN;
        memset(out, 0xa5, sizeof out);
        int r = fed_resolve("two.test", KSL_ADDR_V4, out, end + 3, &len);
        CHECK(r == KSL_OK && len == end,
              fit == 1 ? "more addresses than fit: the first one" : "two addresses fit: both");
        for (size_t i = 0; i < fit; i++)
            CHECK(out[i * KSL_RESOLVE_ENTRY_LEN] == KSL_ADDR_V4 &&
                      memcmp(out + i * KSL_RESOLVE_ENTRY_LEN + 1, ip[i], 4) == 0,
                  "the addresses in the resolver's order");
        int clean = 1;
        for (size_t i = end; i < sizeof out; i++)
            clean &= out[i] == 0xa5;
        CHECK(clean, "nothing written behind the last entry");
    }
    CHECK(fed_freed == 2, "the resolver's list is freed");
    fed_list = NULL;
}

static void addr_info_loopback(void) {
    static const uint8_t lo4[4] = {127, 0, 0, 1};
    int plen = 0, flags = -1;
    int r = ksl_addr_info(lo4, 4, 0, &plen, &flags);
    CHECK(r == KSL_OK && plen == 8 && !(flags & KSL_ADDR_TUNNEL) && !(flags & KSL_ADDR_DEPRECATED),
          "127.0.0.1 is 127/8");
    static const uint8_t doc4[4] = {192, 0, 2, 1};
    plen = 0;
    CHECK(ksl_addr_info(doc4, 4, 0, &plen, &flags) == KSL_DNS_NOT_FOUND && plen == -1 && flags == 0,
          "an address of no interface is not found");
    static const uint8_t doc6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    CHECK(ksl_addr_info(doc6, 16, 0, &plen, &flags) == KSL_DNS_NOT_FOUND, "an IPv6 address of no interface");
    CHECK(ksl_addr_info(lo4, 5, 0, &plen, &flags) == KSL_ERROR, "an address of 5 bytes");
    CHECK(ksl_addr_info(NULL, 4, 0, &plen, &flags) == KSL_ERROR, "no address");
    CHECK(ksl_addr_info(lo4, 4, 0, NULL, &flags) == KSL_ERROR, "no prefix length");
}

static void nat64_synthesize_off_nat64(void) {
    static const uint8_t v4[4] = {192, 0, 2, 33};
    uint8_t out[64];
    size_t len = 7;
    int r = ksl_nat64_synthesize(v4, out, sizeof out, &len);
#if defined(__APPLE__)
    /* this host is on no NAT64 network: nothing is synthesized */
    CHECK(r == KSL_DNS_NOT_FOUND && len == 0, "no NAT64 here, no synthesis");
#else
    CHECK(r == KSL_DNS_NOT_SUPPORTED && len == 0, "no platform synthesis here");
#endif
    CHECK(ksl_nat64_synthesize(v4, out, 15, &len) == KSL_ERROR, "a buffer below one address");
    CHECK(ksl_nat64_synthesize(NULL, out, sizeof out, &len) == KSL_ERROR, "no address");
}

void run_net(void) {
    SECTION("net");
    resolve_one_family();
    resolve_bad_arguments();
    resolve_more_addresses_than_fit();
    addr_info_loopback();
    nat64_synthesize_off_nat64();
    END();
}
