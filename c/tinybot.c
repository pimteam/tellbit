/* libtinybot - C port of stream/tinybot_stream.py. See tinybot.h for the contract.
 * Portable C11, no x86/ARM specifics (aarch64 and x86_64). */
#define _POSIX_C_SOURCE 200809L
#include "tinybot.h"

#include <ctype.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tb_tables.h"

#define DAY_SECONDS 86400
#define PURGE_INTERVAL 300
#define MAX_K 64
#define NUM_BUF 64

/* ------------------------------------------------------------------------------------ */
/* memory + hashing                                                                      */
/* ------------------------------------------------------------------------------------ */
/* Allocation never aborts: a failed allocation returns NULL and is counted. `a` may be NULL.
 * Test hook: every fail_every-th allocation fails (tb_debug_fail_allocs). */
typedef struct { uint32_t fail_every, count; uint64_t failures; } AllocCtx;

static int alloc_injected(AllocCtx *a) {
    if (a && a->fail_every && ++a->count % a->fail_every == 0) { a->failures++; return 1; }
    return 0;
}
static void *amalloc(AllocCtx *a, size_t n) {
    if (alloc_injected(a)) return NULL;
    void *p = malloc(n ? n : 1);
    if (!p && a) a->failures++;
    return p;
}
static void *acalloc(AllocCtx *a, size_t n, size_t m) {
    if (alloc_injected(a)) return NULL;
    void *p = calloc(n ? n : 1, m ? m : 1);
    if (!p && a) a->failures++;
    return p;
}
static void *arealloc(AllocCtx *a, void *q, size_t n) {
    if (alloc_injected(a)) return NULL;
    void *p = realloc(q, n ? n : 1);
    if (!p && a) a->failures++;
    return p;
}
static char *astrndup(AllocCtx *a, const char *s, size_t n) {
    char *p = amalloc(a, n + 1);
    if (!p) return NULL;
    memcpy(p, s, n);
    p[n] = 0;
    return p;
}

static uint64_t mix64(uint64_t x) {
    x ^= x >> 30; x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27; x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return x;
}
static uint64_t hash_bytes(const void *p, size_t n, uint64_t seed) {
    const unsigned char *b = p;
    uint64_t h = seed ^ 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < n; i++) { h ^= b[i]; h *= 0x100000001b3ULL; }
    return mix64(h ^ (uint64_t)n);
}

/* SHA-256 (FIPS 180-4), used only to key the shipped path table: the first 8 bytes of the digest as a
 * big-endian u64. Self-contained, no allocation. Test vectors: tb_selftest_sha256 (test_flood.c). */
static const uint32_t SHA_K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
#define ROR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
static void sha256_block(uint32_t st[8], const unsigned char *b) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++)
        w[i] = (uint32_t)b[4*i] << 24 | (uint32_t)b[4*i+1] << 16 | (uint32_t)b[4*i+2] << 8 | b[4*i+3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROR32(w[i-15], 7) ^ ROR32(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = ROR32(w[i-2], 17) ^ ROR32(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a = st[0], bb = st[1], c = st[2], d = st[3], e = st[4], f = st[5], g = st[6], h = st[7];
    for (int i = 0; i < 64; i++) {
        uint32_t t1 = h + (ROR32(e, 6) ^ ROR32(e, 11) ^ ROR32(e, 25)) + ((e & f) ^ (~e & g)) + SHA_K[i] + w[i];
        uint32_t t2 = (ROR32(a, 2) ^ ROR32(a, 13) ^ ROR32(a, 22)) + ((a & bb) ^ (a & c) ^ (bb & c));
        h = g; g = f; f = e; e = d + t1; d = c; c = bb; bb = a; a = t1 + t2;
    }
    st[0] += a; st[1] += bb; st[2] += c; st[3] += d; st[4] += e; st[5] += f; st[6] += g; st[7] += h;
}
/* full digest into out[32] */
static void sha256_digest(const void *data, size_t n, unsigned char out[32]) {
    uint32_t st[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    const unsigned char *p = data;
    size_t full = n / 64;
    for (size_t i = 0; i < full; i++) sha256_block(st, p + 64 * i);
    unsigned char tail[128] = {0};
    size_t rem = n - full * 64;
    memcpy(tail, p + full * 64, rem);
    tail[rem] = 0x80;
    size_t tl = rem < 56 ? 64 : 128;
    uint64_t bits = (uint64_t)n * 8;
    for (int i = 0; i < 8; i++) tail[tl - 1 - i] = (unsigned char)(bits >> (8 * i));
    sha256_block(st, tail);
    if (tl == 128) sha256_block(st, tail + 64);
    for (int i = 0; i < 8; i++) {
        out[4*i] = (unsigned char)(st[i] >> 24); out[4*i+1] = (unsigned char)(st[i] >> 16);
        out[4*i+2] = (unsigned char)(st[i] >> 8); out[4*i+3] = (unsigned char)st[i];
    }
}
static uint64_t sha256_key(const void *data, size_t n) {
    unsigned char d[32];
    sha256_digest(data, n, d);
    uint64_t k = 0;
    for (int i = 0; i < 8; i++) k = k << 8 | d[i];
    return k;
}
/* exported for the self test only */
int tb_debug_sha256(const void *data, size_t n, unsigned char out[32]) { sha256_digest(data, n, out); return 0; }

/* open addressing map pointer-valued, backward-shift deletion */
typedef struct { uint64_t h; void *v; } Slot;
typedef struct { Slot *s; size_t cap, n; } Map;
typedef int (*EqFn)(const void *entry, const void *key);

static void map_insert(Map *m, uint64_t h, void *v) { /* room is guaranteed */
    size_t mask = m->cap - 1, i = h & mask;
    while (m->s[i].v) i = (i + 1) & mask;
    m->s[i].h = h; m->s[i].v = v; m->n++;
}
static int map_grow(AllocCtx *a, Map *m) {
    size_t nc = m->cap ? m->cap * 2 : 16;
    Slot *ns = acalloc(a, nc, sizeof(Slot));
    if (!ns) return -1;
    Slot *old = m->s;
    size_t oc = m->cap;
    m->s = ns;
    m->cap = nc;
    m->n = 0;
    for (size_t i = 0; i < oc; i++)
        if (old[i].v) map_insert(m, old[i].h, old[i].v);
    free(old);
    return 0;
}
/* 0 = inserted, -1 = out of memory (the map is unchanged) */
static int map_put(AllocCtx *a, Map *m, uint64_t h, void *v) {
    if ((m->n + 1) * 2 > m->cap && map_grow(a, m)) return -1;
    map_insert(m, h, v);
    return 0;
}
static void *map_get(const Map *m, uint64_t h, EqFn eq, const void *key) {
    if (!m->cap) return NULL;
    size_t mask = m->cap - 1, i = h & mask;
    while (m->s[i].v) {
        if (m->s[i].h == h && eq(m->s[i].v, key)) return m->s[i].v;
        i = (i + 1) & mask;
    }
    return NULL;
}
static void map_del(Map *m, uint64_t h, void *v) {
    size_t mask = m->cap - 1, i = h & mask;
    while (m->s[i].v != v) i = (i + 1) & mask;
    size_t j = i;
    for (;;) {
        j = (j + 1) & mask;
        if (!m->s[j].v) break;
        size_t k = m->s[j].h & mask;
        if (i <= j ? (i < k && k <= j) : (i < k || k <= j)) continue;
        m->s[i] = m->s[j];
        i = j;
    }
    m->s[i].v = NULL;
    m->n--;
}
static void map_free(Map *m) { free(m->s); m->s = NULL; m->cap = m->n = 0; }

/* set of 64-bit hashes (0 reserved) */
typedef struct { uint64_t *s; size_t cap, n; } U64Set;
static int set_has(const U64Set *st, uint64_t h) {
    if (!h) h = 1;
    if (!st->cap) return 0;
    size_t mask = st->cap - 1, i = h & mask;
    while (st->s[i]) { if (st->s[i] == h) return 1; i = (i + 1) & mask; }
    return 0;
}
static void set_insert(U64Set *st, uint64_t h) { /* room is guaranteed, h not present */
    size_t mask = st->cap - 1, i = h & mask;
    while (st->s[i]) i = (i + 1) & mask;
    st->s[i] = h; st->n++;
}
static int set_grow(AllocCtx *a, U64Set *st) {
    size_t nc = st->cap ? st->cap * 2 : 8;
    uint64_t *ns = acalloc(a, nc, sizeof(uint64_t));
    if (!ns) return -1;
    uint64_t *old = st->s;
    size_t oc = st->cap;
    st->s = ns; st->cap = nc; st->n = 0;
    for (size_t i = 0; i < oc; i++) if (old[i]) set_insert(st, old[i]);
    free(old);
    return 0;
}
/* 0 = present or added, -1 = out of memory (the set is unchanged) */
static int set_add(AllocCtx *a, U64Set *st, uint64_t h) {
    if (!h) h = 1;
    if (set_has(st, h)) return 0;
    if ((st->n + 1) * 2 > st->cap && set_grow(a, st)) return -1;
    set_insert(st, h);
    return 0;
}

/* ------------------------------------------------------------------------------------ */
/* string helpers (paths are lower-cased ASCII, NUL-terminated)                          */
/* ------------------------------------------------------------------------------------ */
static int starts_with(const char *p, size_t n, const char *pre) {
    size_t m = strlen(pre);
    return n >= m && memcmp(p, pre, m) == 0;
}
static int ends_with(const char *p, size_t n, const char *suf) {
    size_t m = strlen(suf);
    return n >= m && memcmp(p + n - m, suf, m) == 0;
}
static int ends_with_any(const char *p, size_t n, const char *const *list, size_t cnt) {
    for (size_t i = 0; i < cnt; i++) if (ends_with(p, n, list[i])) return 1;
    return 0;
}
static int contains(const char *p, const char *sub) { return strstr(p, sub) != NULL; }

static int is_benign_404(const char *p, size_t n) {
    for (size_t i = 0; i < TB_BENIGN_404_EXACT_N; i++)
        if (strlen(TB_BENIGN_404_EXACT[i]) == n && memcmp(p, TB_BENIGN_404_EXACT[i], n) == 0) return 1;
    return starts_with(p, n, "/.well-known/") || ends_with(p, n, ".map") ||
           contains(p, "apple-touch-icon");
}
static int is_wp_asset(const char *p, size_t n) {
    return (starts_with(p, n, "/wp-content/") || starts_with(p, n, "/wp-includes/")) &&
           ends_with_any(p, n, TB_NON_PROBE_SUFFIXES, TB_NON_PROBE_SUFFIXES_N);
}
static int is_sensitive(const char *p, size_t n) {
    if (ends_with_any(p, n, TB_NON_PROBE_SUFFIXES, TB_NON_PROBE_SUFFIXES_N)) return 0;
    for (size_t i = 0; i < TB_SENSITIVE_SUBSTRINGS_N; i++)
        if (contains(p, TB_SENSITIVE_SUBSTRINGS[i])) return 1;
    if (ends_with_any(p, n, TB_SENSITIVE_SUFFIXES, TB_SENSITIVE_SUFFIXES_N)) return 1;
    return ends_with_any(p, n, TB_BACKUP_SUFFIXES, TB_BACKUP_SUFFIXES_N) &&
           !starts_with(p, n, "/wp-content/uploads/");
}
enum { PK_NONE, PK_PHP, PK_STATIC, PK_NOEXT, PK_OTHER_EXT };
static int path_kind(const char *p, size_t n) {
    if (!n) return PK_NONE;
    const char *last = strrchr(p, '/');
    last = last ? last + 1 : p;
    if (ends_with(p, n, ".php")) return PK_PHP;
    if (ends_with_any(p, n, TB_NON_PROBE_SUFFIXES, TB_NON_PROBE_SUFFIXES_N)) return PK_STATIC;
    if (!strchr(last, '.')) return PK_NOEXT;
    return PK_OTHER_EXT;
}
static int is_html_page(int mkind, const char *p, size_t n) {
    if (mkind != 1 || !n) return 0;
    for (size_t i = 0; i < TB_HTML_EXCLUDED_PREFIXES_N; i++)
        if (starts_with(p, n, TB_HTML_EXCLUDED_PREFIXES[i])) return 0;
    if (contains(p, "/feed") || contains(p, "sitemap")) return 0;
    if (n == 11 && memcmp(p, "/robots.txt", 11) == 0) return 0;
    int k = path_kind(p, n);
    return k == PK_NOEXT || k == PK_PHP || ends_with(p, n, ".html") || ends_with(p, n, ".htm");
}

/* ------------------------------------------------------------------------------------ */
/* parsing                                                                               */
/* ------------------------------------------------------------------------------------ */
typedef struct {
    const char *host; size_t hlen;
    const char *ip; size_t iplen;
    const char *ua; size_t ualen;
    int64_t t;
    int mkind; uint64_t mhash;
    const char *path; size_t plen;
    int32_t status; double rt; int64_t bytes; int rtype;
} Rec;

enum { RT_HTTP_VALID, RT_MALFORMED, RT_TLS, RT_OTHER };

static int64_t days_from_civil(int64_t y, int m, int d) {
    y -= m <= 2;
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    int64_t yoe = y - era * 400;
    int64_t doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}
static int two(const char *s) {
    if (!isdigit((unsigned char)s[0]) || !isdigit((unsigned char)s[1])) return -1;
    return (s[0] - '0') * 10 + (s[1] - '0');
}
/* "%d/%b/%Y:%H:%M:%S %z" -> epoch; 0 on success */
static int parse_time(const char *s, size_t n, int64_t *out) {
    static const char *const months[12] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                           "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    if (n != 26) return -1;
    if (s[2] != '/' || s[6] != '/' || s[11] != ':' || s[14] != ':' || s[17] != ':' ||
        s[20] != ' ' || (s[21] != '+' && s[21] != '-'))
        return -1;
    int day = two(s), hh = two(s + 12), mi = two(s + 15), ss = two(s + 18);
    int tzh = two(s + 22), tzm = two(s + 24);
    if (day < 0 || hh < 0 || mi < 0 || ss < 0 || tzh < 0 || tzm < 0) return -1;
    int mon = 0;
    for (int i = 0; i < 12; i++) if (memcmp(s + 3, months[i], 3) == 0) mon = i + 1;
    if (!mon) return -1;
    int64_t year = 0;
    for (int i = 7; i < 11; i++) {
        if (!isdigit((unsigned char)s[i])) return -1;
        year = year * 10 + (s[i] - '0');
    }
    int leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    static const int dim_t[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    int dim = dim_t[mon - 1] + (mon == 2 && leap);
    if (year < 1 || year > 9999 || day < 1 || day > dim || hh >= 24 || mi >= 60 || ss >= 60) return -1;
    if (tzh > 23 || tzm > 59) return -1;
    int64_t off = (int64_t)(tzh * 3600 + tzm * 60) * (s[21] == '+' ? 1 : -1);
    *out = days_from_civil(year, mon, day) * DAY_SECONDS + hh * 3600 + mi * 60 + ss - off;
    return 0;
}

/* float grammar of Python float() restricted to what nginx writes: [+]d+[.d*]|.d+ [e[+-]d+] */
static int parse_float(const char *s, size_t n, double *out) {
    if (!n || n >= NUM_BUF) return -1;
    size_t i = 0, digits = 0;
    if (s[i] == '+') i++;
    while (i < n && isdigit((unsigned char)s[i])) { i++; digits++; }
    if (i < n && s[i] == '.') {
        i++;
        while (i < n && isdigit((unsigned char)s[i])) { i++; digits++; }
    }
    if (!digits) return -1;
    if (i < n && (s[i] == 'e' || s[i] == 'E')) {
        i++;
        if (i < n && (s[i] == '+' || s[i] == '-')) i++;
        size_t ed = 0;
        while (i < n && isdigit((unsigned char)s[i])) { i++; ed++; }
        if (!ed) return -1;
    }
    if (i != n) return -1;
    char buf[NUM_BUF];
    memcpy(buf, s, n);
    buf[n] = 0;
    double v = strtod(buf, NULL);
    if (!isfinite(v) || v < 0) return -1;
    *out = v;
    return 0;
}
static int valid_cc_urt(const char *s, size_t n) {
    double v;
    return (n == 1 && s[0] == '-') || parse_float(s, n, &v) == 0;
}
/* importer v7 URT_RE: (-|d+(.d+)?)(\s*[,:]\s*(-|d+(.d+)?))* */
static int urt_item(const char *s, size_t n, size_t *i) {
    if (*i < n && s[*i] == '-') { (*i)++; return 1; }
    size_t d = 0;
    while (*i < n && isdigit((unsigned char)s[*i])) { (*i)++; d++; }
    if (!d) return 0;
    if (*i < n && s[*i] == '.') {
        size_t j = *i + 1, f = 0;
        while (j < n && isdigit((unsigned char)s[j])) { j++; f++; }
        if (f) *i = j;
        else return 1; /* "1." : the item ends before '.', the '.' then fails the rest */
    }
    return 1;
}
static int valid_timed_urt(const char *s, size_t n) {
    size_t i = 0;
    if (!urt_item(s, n, &i)) return 0;
    while (i < n) {
        while (i < n && isspace((unsigned char)s[i])) i++;
        if (i >= n || (s[i] != ',' && s[i] != ':')) return 0;
        i++;
        while (i < n && isspace((unsigned char)s[i])) i++;
        if (!urt_item(s, n, &i)) return 0;
    }
    return 1;
}

static int is_std_method(const char *m, size_t n) {
    static const char *const std[] = {"GET", "POST", "HEAD", "PUT", "DELETE", "PATCH",
                                      "OPTIONS", "CONNECT", "TRACE"};
    for (size_t i = 0; i < sizeof std / sizeof *std; i++)
        if (strlen(std[i]) == n && memcmp(std[i], m, n) == 0) return 1;
    return 0;
}

/* classify_request + strip_query_and_fragment; fills rec method/path/rtype */
static void classify_request(const char *r, size_t n, Rec *rec) {
    rec->mkind = 0; rec->mhash = 0; rec->path = NULL; rec->plen = 0;
    rec->rtype = RT_OTHER;
    if (!n) return;
    if (n >= 8 && memcmp(r, "\\x16\\x03", 8) == 0) { rec->rtype = RT_TLS; return; }
    for (size_t i = 0; i + 10 <= n; i++)
        if (memcmp(r + i, "admin.$cmd", 10) == 0) return; /* other_protocol_probe */
    const char *sp1 = memchr(r, ' ', n);
    const char *sp2 = sp1 ? memchr(sp1 + 1, ' ', n - (size_t)(sp1 + 1 - r)) : NULL;
    if (!sp1 || !sp2 || sp1 == r || sp2 == sp1 + 1 || sp2 + 1 == r + n) {
        rec->rtype = RT_MALFORMED;
        return;
    }
    const char *method = r; size_t mlen = (size_t)(sp1 - r);
    const char *target = sp1 + 1; size_t tlen = (size_t)(sp2 - target);
    const char *proto = sp2 + 1; size_t plen = (size_t)(r + n - proto);
    size_t cut = tlen;
    for (size_t i = 0; i < tlen; i++) if (target[i] == '#') { cut = i; break; }
    for (size_t i = 0; i < cut; i++) if (target[i] == '?') { cut = i; break; }
    rec->path = target; rec->plen = cut;
    rec->mhash = hash_bytes(method, mlen, 77);
    rec->mkind = mlen == 3 && memcmp(method, "GET", 3) == 0 ? 1
               : mlen == 4 && memcmp(method, "POST", 4) == 0 ? 2
               : mlen == 4 && memcmp(method, "HEAD", 4) == 0 ? 3 : 4;
    if (plen < 5 || memcmp(proto, "HTTP/", 5) != 0) { rec->rtype = RT_MALFORMED; return; }
    if (mlen == 3 && memcmp(method, "PRI", 3) == 0 && tlen == 1 && target[0] == '*' &&
        plen == 8 && memcmp(proto, "HTTP/2.0", 8) == 0) { rec->rtype = RT_OTHER; return; }
    if (!is_std_method(method, mlen)) { rec->rtype = RT_OTHER; return; }
    rec->rtype = RT_HTTP_VALID;
}

typedef struct { const char *p, *end; } Cur;
static int tok(Cur *c, const char **s, size_t *n, int min) { /* \S{min,} (no trailing check) */
    const char *b = c->p;
    while (c->p < c->end && *c->p != ' ') c->p++;
    *s = b; *n = (size_t)(c->p - b);
    return (int)*n >= min;
}
static int lit(Cur *c, const char *s) {
    size_t m = strlen(s);
    if ((size_t)(c->end - c->p) < m || memcmp(c->p, s, m) != 0) return 0;
    c->p += m;
    return 1;
}
static int upto(Cur *c, char ch, const char **s, size_t *n) { /* [^ch]* then consume ch */
    const char *b = c->p;
    while (c->p < c->end && *c->p != ch) c->p++;
    if (c->p >= c->end) return 0;
    *s = b; *n = (size_t)(c->p - b);
    c->p++;
    return 1;
}
static int digits_run(Cur *c, size_t min, size_t max, const char **s, size_t *n) {
    const char *b = c->p;
    while (c->p < c->end && isdigit((unsigned char)*c->p)) c->p++;
    *s = b; *n = (size_t)(c->p - b);
    return *n >= min && *n <= max;
}
static int parse_u(const char *s, size_t n, int64_t *out) {
    int64_t v = 0;
    for (size_t i = 0; i < n; i++) {
        int d = s[i] - '0';
        if (v > (INT64_MAX - d) / 10) return -1;
        v = v * 10 + d;
    }
    *out = v;
    return 0;
}

/* extended / parser_core.LINE_RE */
static int parse_extended(const char *line, size_t len, Rec *r) {
    Cur c = {line, line + len};
    const char *s; size_t n;
    const char *ts, *req, *ref, *rtt, *urt; size_t tsn, reqn, refn, rttn, urtn;
    const char *stat, *byt; size_t statn, bytn;
    if (!tok(&c, &r->host, &r->hlen, 1) || !lit(&c, " ")) return -1;
    if (!tok(&c, &r->ip, &r->iplen, 1) || !lit(&c, " ")) return -1;
    if (!tok(&c, &s, &n, 1) || !lit(&c, " ")) return -1;
    if (!tok(&c, &s, &n, 1) || !lit(&c, " [")) return -1;
    if (!upto(&c, ']', &ts, &tsn) || tsn == 0 || !lit(&c, " \"")) return -1;
    if (!upto(&c, '"', &req, &reqn) || !lit(&c, " ")) return -1;
    if (!digits_run(&c, 3, 3, &stat, &statn) || !lit(&c, " ")) return -1;
    if (!digits_run(&c, 1, 1000, &byt, &bytn) || !lit(&c, " \"")) return -1;
    if (!upto(&c, '"', &ref, &refn) || !lit(&c, " \"")) return -1;
    if (!upto(&c, '"', &r->ua, &r->ualen) || !lit(&c, " rt=")) return -1;
    if (!tok(&c, &rtt, &rttn, 1) || !lit(&c, " urt=")) return -1;
    if (!tok(&c, &urt, &urtn, 1) || c.p != c.end) return -1;
    if (parse_time(ts, tsn, &r->t) || parse_float(rtt, rttn, &r->rt) || !valid_cc_urt(urt, urtn))
        return -1;
    if (parse_u(byt, bytn, &r->bytes)) return -1;
    r->status = (stat[0] - '0') * 100 + (stat[1] - '0') * 10 + (stat[2] - '0');
    classify_request(req, reqn, r);
    return 0;
}

/* importer v7 TIMED_RE: combined + host= url= rt= urt= uht= uct= upstream= */
static int parse_timed(const char *line, size_t len, Rec *r) {
    Cur c = {line, line + len};
    const char *s; size_t n;
    const char *ts, *req, *ref, *rtt, *urt, *url; size_t tsn, reqn, refn, rttn, urtn, urln;
    const char *stat, *byt; size_t statn, bytn;
    if (!tok(&c, &r->ip, &r->iplen, 1) || !lit(&c, " ")) return -1;
    if (!tok(&c, &s, &n, 1) || !lit(&c, " ")) return -1;
    if (!tok(&c, &s, &n, 1) || !lit(&c, " [")) return -1;
    if (!upto(&c, ']', &ts, &tsn) || tsn == 0 || !lit(&c, " \"")) return -1;
    if (!upto(&c, '"', &req, &reqn) || !lit(&c, " ")) return -1;
    if (!digits_run(&c, 1, 3, &stat, &statn) || !lit(&c, " ")) return -1;
    if (!digits_run(&c, 1, 1000, &byt, &bytn) || !lit(&c, " \"")) return -1;
    if (!upto(&c, '"', &ref, &refn) || !lit(&c, " \"")) return -1;
    if (!upto(&c, '"', &r->ua, &r->ualen) || !lit(&c, " host=")) return -1;
    if (!tok(&c, &r->host, &r->hlen, 0) || !lit(&c, " url=\"")) return -1;
    if (!upto(&c, '"', &url, &urln) || !lit(&c, " rt=")) return -1;
    if (!tok(&c, &rtt, &rttn, 1) || !lit(&c, " urt=")) return -1;
    urt = c.p;
    /* the rest: urt(.*?) " uht=" .*? " uct=" .*? " upstream=\"" [^"]* "\"" end */
    const char *end = c.end;
    if (end <= urt || end[-1] != '"') return -1;
    const char *q = end - 1; /* closing quote */
    while (q > urt && q[-1] != '"') q--;
    if (q <= urt) return -1;
    const char *open = q - 1; /* opening quote */
    if ((size_t)(open - urt) < 10 || memcmp(open - 10, " upstream=", 10) != 0) return -1;
    const char *up = open - 10; /* start of " upstream=" */
    const char *uht = NULL;
    for (const char *h = urt; h + 5 <= up; h++) {
        if (memcmp(h, " uht=", 5) != 0) continue;
        for (const char *u = h + 5; u + 5 <= up; u++)
            if (memcmp(u, " uct=", 5) == 0) { uht = h; break; }
        if (uht) break;
    }
    if (!uht) return -1;
    urtn = (size_t)(uht - urt);
    if (r->hlen == 0) return -1; /* the importer rejects an empty host */
    if (parse_time(ts, tsn, &r->t) || parse_float(rtt, rttn, &r->rt) || !valid_timed_urt(urt, urtn))
        return -1;
    if (parse_u(byt, bytn, &r->bytes)) return -1;
    r->status = 0;
    for (size_t i = 0; i < statn; i++) r->status = r->status * 10 + (stat[i] - '0');
    classify_request(req, reqn, r);
    return 0;
}

/* ------------------------------------------------------------------------------------ */
/* model: LightGBM text format, numerical splits, binary objective                       */
/* ------------------------------------------------------------------------------------ */
typedef struct {
    int nl;
    int32_t *feat, *left, *right;
    double *thr, *leaf;
    uint8_t *dt;
} Tree;
typedef struct { int ntrees; Tree *trees; double sigmoid; int max_feature; } Model;

static void model_free(Model *m) {
    if (!m) return;
    for (int i = 0; i < m->ntrees; i++) {
        free(m->trees[i].feat); free(m->trees[i].left); free(m->trees[i].right);
        free(m->trees[i].thr); free(m->trees[i].leaf); free(m->trees[i].dt);
    }
    free(m->trees); free(m);
}
static int parse_int_list(const char *v, int n, int32_t *out) {
    char *e;
    for (int i = 0; i < n; i++) {
        long x = strtol(v, &e, 10);
        if (e == v) return -1;
        out[i] = (int32_t)x; v = e;
    }
    return 0;
}
static int parse_double_list(const char *v, int n, double *out) {
    char *e;
    for (int i = 0; i < n; i++) {
        double x = strtod(v, &e);
        if (e == v) return -1;
        out[i] = x; v = e;
    }
    return 0;
}

/* NULL on error; *nomem is set when the cause was an allocation failure */
static Model *model_parse(AllocCtx *a, const char *text, size_t len, int *nomem) {
    char *buf = astrndup(a, text, len);
    Model *m = buf ? acalloc(a, 1, sizeof(Model)) : NULL;
    if (!m) { free(buf); *nomem = 1; return NULL; }
    m->sigmoid = 1.0;
    int cap = 0, bad = 0;
    Tree *cur = NULL;
    char *save = NULL;
    for (char *line = strtok_r(buf, "\n", &save); line && !bad; line = strtok_r(NULL, "\n", &save)) {
        char *eq = strchr(line, '=');
        if (!strncmp(line, "end of trees", 12)) break;
        if (!eq) continue;
        *eq = 0;
        const char *key = line, *val = eq + 1;
        if (!strcmp(key, "Tree")) {
            if (m->ntrees == cap) {
                int nc = cap ? cap * 2 : 64;
                Tree *nt = arealloc(a, m->trees, (size_t)nc * sizeof(Tree));
                if (!nt) { *nomem = 1; bad = 1; break; }
                m->trees = nt; cap = nc;
            }
            cur = &m->trees[m->ntrees++];
            memset(cur, 0, sizeof(Tree));
        } else if (!cur) {
            if (!strcmp(key, "objective")) {
                if (strncmp(val, "binary", 6)) bad = 1;
                const char *sg = strstr(val, "sigmoid:");
                if (sg) m->sigmoid = strtod(sg + 8, NULL);
            } else if (!strcmp(key, "num_class") && atoi(val) != 1) bad = 1;
            else if (!strcmp(key, "num_tree_per_iteration") && atoi(val) != 1) bad = 1;
            else if (!strcmp(key, "max_feature_idx")) m->max_feature = atoi(val);
        } else if (!strcmp(key, "num_leaves")) {
            cur->nl = atoi(val);
            if (cur->nl < 1) { bad = 1; break; }
            int ni = cur->nl - 1;
            cur->leaf = amalloc(a, (size_t)cur->nl * sizeof(double));
            cur->feat = amalloc(a, (size_t)(ni + 1) * 4); cur->left = amalloc(a, (size_t)(ni + 1) * 4);
            cur->right = amalloc(a, (size_t)(ni + 1) * 4); cur->thr = amalloc(a, (size_t)(ni + 1) * 8);
            cur->dt = amalloc(a, (size_t)ni + 1);
            if (!cur->leaf || !cur->feat || !cur->left || !cur->right || !cur->thr || !cur->dt) {
                *nomem = 1; bad = 1; break;
            }
        } else if (!cur->nl) {
            continue;
        } else if (!strcmp(key, "num_cat")) {
            if (atoi(val) != 0) bad = 1;
        } else if (!strcmp(key, "split_feature")) {
            bad |= parse_int_list(val, cur->nl - 1, cur->feat);
        } else if (!strcmp(key, "threshold")) {
            bad |= parse_double_list(val, cur->nl - 1, cur->thr);
        } else if (!strcmp(key, "decision_type")) {
            int32_t *tmp = amalloc(a, (size_t)cur->nl * 4);
            if (!tmp) { *nomem = 1; bad = 1; break; }
            bad |= parse_int_list(val, cur->nl - 1, tmp);
            for (int i = 0; i < cur->nl - 1; i++) {
                if (tmp[i] & 1) bad = 1; /* categorical split: unsupported */
                cur->dt[i] = (uint8_t)tmp[i];
            }
            free(tmp);
        } else if (!strcmp(key, "left_child")) {
            bad |= parse_int_list(val, cur->nl - 1, cur->left);
        } else if (!strcmp(key, "right_child")) {
            bad |= parse_int_list(val, cur->nl - 1, cur->right);
        } else if (!strcmp(key, "leaf_value")) {
            bad |= parse_double_list(val, cur->nl, cur->leaf);
        }
    }
    free(buf);
    if (bad || m->ntrees == 0) { model_free(m); return NULL; }
    for (int i = 0; i < m->ntrees; i++) /* every tree must have been fully read */
        if (!m->trees[i].leaf || (m->trees[i].nl > 1 && !m->trees[i].thr)) { model_free(m); return NULL; }
    return m;
}

static double model_score(const Model *m, const double *f) {
    double raw = 0.0;
    for (int i = 0; i < m->ntrees; i++) {
        const Tree *t = &m->trees[i];
        if (t->nl == 1) { raw += t->leaf[0]; continue; }
        int node = 0;
        while (node >= 0) {
            double v = f[t->feat[node]];
            int dt = t->dt[node], mt = (dt >> 2) & 3;
            int go_left;
            if (isnan(v) && mt != 2) v = 0.0;
            if ((mt == 1 && v >= -1e-35 && v <= 1e-35) || (mt == 2 && isnan(v)))
                go_left = (dt & 2) != 0;
            else
                go_left = v <= t->thr[node];
            node = go_left ? t->left[node] : t->right[node];
        }
        raw += t->leaf[~node];
    }
    return 1.0 / (1.0 + exp(-m->sigmoid * raw));
}

/* ------------------------------------------------------------------------------------ */
/* state                                                                                  */
/* ------------------------------------------------------------------------------------ */
typedef struct PathState {
    char *path; uint32_t len; uint64_t hash;
    uint32_t total;
    struct PathState *all_prev, *all_next, *q_prev, *q_next;
    uint8_t in_single;
    int64_t *bday; uint32_t *bcnt; uint32_t bhead, bn, bcap;
    uint32_t idx; /* scratch for serialisation */
} PathState;

typedef struct HostState {
    char *name; uint32_t nlen; uint64_t hash;
    Map paths;
    PathState *all_head, *all_tail, *s_head, *s_tail, *o_head, *o_tail;
    uint32_t npaths;
    int64_t touch;                      /* stream time of the last request that used this group */
    uint8_t in_lru;                     /* unknown group with its own state (member of the LRU list) */
    struct HostState *lru_prev, *lru_next;
} HostState;

typedef struct { int64_t t; uint64_t mhash; int32_t status; int64_t bytes; double rt;
                 char *path; uint32_t plen; uint8_t mkind, rtype, host_known, host_is_default; } Row;

typedef struct Session {
    uint64_t id[2];
    int64_t start, last;
    uint32_t n;
    char *gname; uint32_t glen;         /* host group of the session (a copy: groups can be released) */
    Row *rows; uint32_t nrows, caprows;
    U64Set own;
    struct Session *lru_prev, *lru_next; /* least recently active first */
} Session;

typedef struct { uint64_t key; uint32_t good, bad; } TableEntry; /* key: first 8 bytes of SHA-256(lower-cased path) */
typedef struct { char *s; size_t n; } NameRef;

#define OVERFLOW_NAME "overflow group" /* contains a space: a log host field can never equal it */
#define OVERFLOW_LEN 14

struct tb {
    AllocCtx al;
    tb_config cfg;
    int32_t timeout;
    uint32_t max_k;
    Map hosts, sessions, table, names, kgroups;
    TableEntry *table_items; size_t table_n;
    int n_groups;
    void **name_items; size_t name_n;
    void **kgroup_items; size_t kgroup_n;
    Model *models[TB_MAX_PREFIX];
    int64_t now, day, purged_at;
    int has_now, has_day, has_purged;
    HostState *lru_head, *lru_tail; uint64_t n_unknown;
    Session *sl_head, *sl_tail;
    int64_t floor; int has_floor;
    uint64_t lines, bad_lines, evicted, sessions_evicted, hosts_evicted, hosts_released,
             overflow_lines, skipped_lines;
};

static int eq_str_host(const void *e, const void *k) {
    const HostState *h = e; const char *const *kk = k;
    size_t n = (size_t)(uintptr_t)kk[1];
    return h->nlen == n && memcmp(h->name, kk[0], n) == 0;
}
static int eq_path(const void *e, const void *k) {
    const PathState *p = e; const char *const *kk = k;
    size_t n = (size_t)(uintptr_t)kk[1];
    return p->len == n && memcmp(p->path, kk[0], n) == 0;
}
static int eq_session(const void *e, const void *k) {
    const Session *s = e; const uint64_t *id = k;
    return s->id[0] == id[0] && s->id[1] == id[1];
}
static int eq_table(const void *e, const void *k) {
    return ((const TableEntry *)e)->key == *(const uint64_t *)k;
}
static int eq_name(const void *e, const void *k) {
    const NameRef *a = e; const char *const *kk = k;
    return a->n == (size_t)(uintptr_t)kk[1] && memcmp(a->s, kk[0], a->n) == 0;
}

static HostState *host_find(const tb *t, const char *name, size_t n) {
    const char *key[2] = {name, (const char *)(uintptr_t)n};
    return map_get(&t->hosts, hash_bytes(name, n, 5), eq_str_host, key);
}
/* NULL on out of memory (nothing is left behind) */
static HostState *host_create(tb *t, const char *name, size_t n) {
    HostState *hs = acalloc(&t->al, 1, sizeof(HostState));
    if (!hs) return NULL;
    hs->name = astrndup(&t->al, name, n);
    if (!hs->name) { free(hs); return NULL; }
    hs->nlen = (uint32_t)n; hs->hash = hash_bytes(name, n, 5);
    if (map_put(&t->al, &t->hosts, hs->hash, hs)) { free(hs->name); free(hs); return NULL; }
    return hs;
}
static int is_known_group(const tb *t, const char *g, size_t n) {
    const char *key[2] = {g, (const char *)(uintptr_t)n};
    return map_get(&t->kgroups, hash_bytes(g, n, 4), eq_name, key) != NULL;
}
static PathState *path_get(const HostState *hs, const char *p, size_t n, uint64_t h) {
    const char *key[2] = {p, (const char *)(uintptr_t)n};
    return map_get(&hs->paths, h, eq_path, key);
}

/* intrusive lists */
static void all_push(HostState *h, PathState *p) {
    p->all_prev = h->all_tail; p->all_next = NULL;
    if (h->all_tail) h->all_tail->all_next = p; else h->all_head = p;
    h->all_tail = p;
}
static void all_unlink(HostState *h, PathState *p) {
    if (p->all_prev) p->all_prev->all_next = p->all_next; else h->all_head = p->all_next;
    if (p->all_next) p->all_next->all_prev = p->all_prev; else h->all_tail = p->all_prev;
}
static void q_push(HostState *h, PathState *p, int single) {
    PathState **head = single ? &h->s_head : &h->o_head, **tail = single ? &h->s_tail : &h->o_tail;
    p->q_prev = *tail; p->q_next = NULL;
    if (*tail) (*tail)->q_next = p; else *head = p;
    *tail = p;
    p->in_single = (uint8_t)single;
}
static void q_unlink(HostState *h, PathState *p) {
    PathState **head = p->in_single ? &h->s_head : &h->o_head, **tail = p->in_single ? &h->s_tail : &h->o_tail;
    if (p->q_prev) p->q_prev->q_next = p->q_next; else *head = p->q_next;
    if (p->q_next) p->q_next->q_prev = p->q_prev; else *tail = p->q_prev;
}
static void lru_push(tb *t, HostState *h) { /* unknown host groups, least recently used first */
    h->lru_prev = t->lru_tail; h->lru_next = NULL;
    if (t->lru_tail) t->lru_tail->lru_next = h; else t->lru_head = h;
    t->lru_tail = h;
    h->in_lru = 1;
    t->n_unknown++;
}
static void lru_unlink(tb *t, HostState *h) {
    if (h->lru_prev) h->lru_prev->lru_next = h->lru_next; else t->lru_head = h->lru_next;
    if (h->lru_next) h->lru_next->lru_prev = h->lru_prev; else t->lru_tail = h->lru_prev;
    h->in_lru = 0;
    t->n_unknown--;
}
static void sl_push(tb *t, Session *s) {
    s->lru_prev = t->sl_tail; s->lru_next = NULL;
    if (t->sl_tail) t->sl_tail->lru_next = s; else t->sl_head = s;
    t->sl_tail = s;
}
static void sl_unlink(tb *t, Session *s) {
    if (s->lru_prev) s->lru_prev->lru_next = s->lru_next; else t->sl_head = s->lru_next;
    if (s->lru_next) s->lru_next->lru_prev = s->lru_prev; else t->sl_tail = s->lru_prev;
}
static void path_destroy(HostState *h, PathState *p) {
    all_unlink(h, p);
    q_unlink(h, p);
    map_del(&h->paths, p->hash, p);
    h->npaths--;
    free(p->path); free(p->bday); free(p->bcnt); free(p);
}
static void host_destroy(HostState *hs) {
    for (PathState *p = hs->all_head, *n; p; p = n) {
        n = p->all_next;
        free(p->path); free(p->bday); free(p->bcnt); free(p);
    }
    map_free(&hs->paths);
    free(hs->name); free(hs);
}
static void host_remove(tb *t, HostState *hs) {
    if (hs->in_lru) lru_unlink(t, hs);
    map_del(&t->hosts, hs->hash, hs);
    host_destroy(hs);
}

/* 0 = ok, -1 = out of memory (nothing changed) */
static int bucket_push(AllocCtx *a, PathState *p, int64_t day) {
    if (p->bn == p->bcap) {
        uint32_t nc = p->bcap ? p->bcap * 2 : 4;
        int64_t *nd = amalloc(a, nc * sizeof(int64_t));
        uint32_t *ncnt = nd ? amalloc(a, nc * sizeof(uint32_t)) : NULL;
        if (!ncnt) { free(nd); return -1; }
        for (uint32_t i = 0; i < p->bn; i++) {
            nd[i] = p->bday[(p->bhead + i) % p->bcap];
            ncnt[i] = p->bcnt[(p->bhead + i) % p->bcap];
        }
        free(p->bday); free(p->bcnt);
        p->bday = nd; p->bcnt = ncnt; p->bhead = 0; p->bcap = nc;
    }
    uint32_t pos = (p->bhead + p->bn) % p->bcap;
    p->bday[pos] = day; p->bcnt[pos] = 1; p->bn++;
    return 0;
}

static int64_t floor_div(int64_t a, int64_t b) {
    int64_t q = a / b;
    return (a % b != 0 && ((a < 0) != (b < 0))) ? q - 1 : q;
}

/* A session touches path p of a host group for the first time. Out of memory: the path is
 * not counted (and nothing is left half-built). */
static void register_path(tb *t, HostState *hs, const char *p, size_t n, uint64_t h, int64_t when) {
    int64_t day = floor_div(when, DAY_SECONDS);
    PathState *ps = path_get(hs, p, n, h);
    if (!ps) {
        if (t->cfg.max_paths_per_host && hs->npaths >= t->cfg.max_paths_per_host) {
            PathState *victim = hs->s_head ? hs->s_head : hs->o_head;
            path_destroy(hs, victim);
            t->evicted++;
        }
        ps = acalloc(&t->al, 1, sizeof(PathState));
        if (!ps) return;
        ps->path = astrndup(&t->al, p, n);
        if (!ps->path) { free(ps); return; }
        ps->len = (uint32_t)n; ps->hash = h;
        if (t->cfg.window_days && bucket_push(&t->al, ps, day)) { free(ps->path); free(ps); return; }
        if (map_put(&t->al, &hs->paths, h, ps)) {
            free(ps->path); free(ps->bday); free(ps->bcnt); free(ps);
            return;
        }
        hs->npaths++;
        all_push(hs, ps);
        q_push(hs, ps, 1);
        ps->total = 1;
        return;
    }
    if (t->cfg.window_days) {
        if (ps->bn && ps->bday[(ps->bhead + ps->bn - 1) % ps->bcap] >= day)
            ps->bcnt[(ps->bhead + ps->bn - 1) % ps->bcap]++;
        else if (bucket_push(&t->al, ps, day))
            return;
    }
    q_unlink(hs, ps);
    q_push(hs, ps, 0);
    ps->total++;
}

/* Storage group of a request (creates its state; NULL on out of memory). Known groups (host
 * groups of the server names) are never evicted. Unknown groups get their own state, at most
 * max_unknown_hosts: at the limit the least recently used one is evicted if it has been idle
 * for more than the session timeout, otherwise the request goes to the shared overflow group. */
static HostState *host_resolve(tb *t, const char *group, size_t gl) {
    HostState *hs = host_find(t, group, gl);
    if (is_known_group(t, group, gl)) return hs ? hs : host_create(t, group, gl);
    if (hs) {
        hs->touch = t->now;
        lru_unlink(t, hs);
        lru_push(t, hs);
        return hs;
    }
    if (t->cfg.max_unknown_hosts && t->n_unknown >= t->cfg.max_unknown_hosts) {
        HostState *victim = t->lru_head;
        if (t->now - victim->touch > t->timeout) {
            host_remove(t, victim);
            t->hosts_evicted++;
        } else {
            t->overflow_lines++;
            hs = host_find(t, OVERFLOW_NAME, OVERFLOW_LEN);
            if (!hs) hs = host_create(t, OVERFLOW_NAME, OVERFLOW_LEN);
            if (hs) hs->touch = t->now;
            return hs;
        }
    }
    hs = host_create(t, group, gl);
    if (hs) { hs->touch = t->now; lru_push(t, hs); }
    return hs;
}

/* Drop buckets older than the window; remove empty paths, demote paths to singles, release
 * host groups that have no path left. */
static void expire(tb *t) {
    int64_t first_day = t->day - t->cfg.window_days + 1;
    for (size_t i = 0; i < t->hosts.cap;) {
        HostState *hs = t->hosts.s[i].v;
        if (!hs) { i++; continue; }
        for (PathState *p = hs->all_head, *next; p; p = next) {
            next = p->all_next;
            if (!p->bn || p->bday[p->bhead] >= first_day) continue;
            while (p->bn && p->bday[p->bhead] < first_day) {
                p->total -= p->bcnt[p->bhead];
                p->bhead = (p->bhead + 1) % p->bcap;
                p->bn--;
            }
            if (p->total == 0) {
                path_destroy(hs, p);
            } else if (p->total == 1 && !p->in_single) {
                q_unlink(hs, p);
                q_push(hs, p, 1);
            }
        }
        if (!hs->npaths) {
            host_remove(t, hs);
            t->hosts_released++;
            continue; /* the slot may now hold a shifted entry */
        }
        i++;
    }
}

static void session_free(Session *s) {
    for (uint32_t i = 0; i < s->nrows; i++) free(s->rows[i].path);
    free(s->rows); free(s->own.s); free(s->gname); free(s);
}
static void session_remove(tb *t, Session *s) {
    map_del(&t->sessions, s->id[0], s);
    sl_unlink(t, s);
    session_free(s);
}

static void purge(tb *t) {
    int64_t cutoff = t->now - t->timeout;
    for (size_t i = 0; i < t->sessions.cap;) {
        Session *s = t->sessions.s[i].v;
        if (s && s->last < cutoff) {
            session_remove(t, s);
            continue; /* the slot may now hold a shifted entry */
        }
        i++;
    }
}

static void advance(tb *t, int64_t when) {
    if (!t->has_now || when > t->now) { t->now = when; t->has_now = 1; }
    int64_t day = floor_div(when, DAY_SECONDS);
    if (!t->has_day) { t->day = day; t->has_day = 1; }
    else if (day > t->day) {
        t->day = day;
        if (t->cfg.window_days) expire(t);
    }
    if (!t->has_purged || t->now - t->purged_at >= PURGE_INTERVAL) {
        t->purged_at = t->now; t->has_purged = 1;
        purge(t);
    }
}

/* ------------------------------------------------------------------------------------ */
/* features                                                                              */
/* ------------------------------------------------------------------------------------ */
static void compute_features(const tb *t, const Row *rows, int k, const int64_t *others,
                             double *F) {
    double cnt_m[4] = {0, 0, 0, 0}, cnt_t[4] = {0, 0, 0, 0}, cnt_p[5] = {0, 0, 0, 0, 0};
    double c_wp_login = 0, c_login_post = 0, c_xmlrpc = 0, c_wp_admin = 0, c_wp_json = 0;
    double c_admin_ajax = 0, c_robots = 0, c_root = 0, c_feed = 0, c_sitemap = 0, c_sens = 0;
    double c_php404 = 0, c_nb404 = 0, c_wpa404 = 0, repeat_consecutive = 0;
    int64_t depth_sum = 0, len_sum = 0, ndepth = 0;
    double depth_max = 0, len_max = 0, rt_sum = 0, rt_max = 0, bl_sum = 0, bl_max = 0;
    const Row *prev = NULL;
    for (int i = 0; i < k; i++) {
        const Row *r = &rows[i];
        const char *p = r->path; size_t n = r->plen;
        cnt_m[r->mkind == 1 ? 0 : r->mkind == 2 ? 1 : r->mkind == 3 ? 2 : 3] += 1;
        cnt_p[path_kind(p, n)] += 1; /* PK_PHP.. mapping below */
        if (ends_with(p, n, "/wp-login.php") || ends_with(p, n, "/login/") || ends_with(p, n, "/login")) c_wp_login += 1;
        if (r->mkind == 2 && ends_with_any(p, n, TB_LOGIN_SUFFIXES, TB_LOGIN_SUFFIXES_N)) c_login_post += 1;
        if (ends_with(p, n, "/xmlrpc.php")) c_xmlrpc += 1;
        if (starts_with(p, n, "/wp-admin")) c_wp_admin += 1;
        if (starts_with(p, n, "/wp-json")) c_wp_json += 1;
        if (ends_with(p, n, "/admin-ajax.php")) c_admin_ajax += 1;
        if (n == 11 && !memcmp(p, "/robots.txt", 11)) c_robots += 1;
        if (n == 1 && p[0] == '/') c_root += 1;
        if (contains(p, "/feed")) c_feed += 1;
        if (contains(p, "sitemap")) c_sitemap += 1;
        if (n && is_sensitive(p, n)) c_sens += 1;
        if (r->status == 404 && !is_benign_404(p, n)) {
            if (is_wp_asset(p, n)) c_wpa404 += 1;
            else { c_nb404 += 1; if (ends_with(p, n, ".php")) c_php404 += 1; }
        }
        if (n && prev && prev->plen == n && !memcmp(prev->path, p, n)) repeat_consecutive += 1;
        prev = r;
        if (n) {
            int64_t d = 0;
            for (size_t j = 0; j < n; j++) d += p[j] == '/';
            depth_sum += d; len_sum += (int64_t)n; ndepth++;
            if ((double)d > depth_max) depth_max = (double)d;
            if ((double)n > len_max) len_max = (double)n;
        }
        double bl = log1p((double)r->bytes);
        rt_sum += r->rt; bl_sum += bl;
        if (i == 0 || r->rt > rt_max) rt_max = r->rt;
        if (i == 0 || bl > bl_max) bl_max = bl;
        cnt_t[r->rtype] += 1;
    }
    double dk = (double)k;
    F[TBF_m_get] = cnt_m[0] / dk; F[TBF_m_post] = cnt_m[1] / dk;
    F[TBF_m_head] = cnt_m[2] / dk; F[TBF_m_other] = cnt_m[3] / dk;
    F[TBF_p_php] = cnt_p[PK_PHP] / dk; F[TBF_p_static] = cnt_p[PK_STATIC] / dk;
    F[TBF_p_noext] = cnt_p[PK_NOEXT] / dk; F[TBF_p_other_ext] = cnt_p[PK_OTHER_EXT] / dk;
    F[TBF_p_none] = cnt_p[PK_NONE] / dk;
    F[TBF_c_wp_login] = c_wp_login; F[TBF_c_login_post] = c_login_post; F[TBF_c_xmlrpc] = c_xmlrpc;
    F[TBF_c_wp_admin] = c_wp_admin; F[TBF_c_wp_json] = c_wp_json; F[TBF_c_admin_ajax] = c_admin_ajax;
    F[TBF_c_robots] = c_robots; F[TBF_c_root] = c_root; F[TBF_c_feed] = c_feed;
    F[TBF_c_sitemap] = c_sitemap; F[TBF_c_sensitive] = c_sens; F[TBF_c_php_404] = c_php404;
    F[TBF_c_nonbenign_404] = c_nb404; F[TBF_c_wp_asset_404] = c_wpa404;
    F[TBF_repeat_consecutive] = repeat_consecutive;
    F[TBF_t_http_valid] = cnt_t[RT_HTTP_VALID] / dk; F[TBF_t_malformed] = cnt_t[RT_MALFORMED] / dk;
    F[TBF_t_tls] = cnt_t[RT_TLS] / dk; F[TBF_t_other_type] = cnt_t[RT_OTHER] / dk;
    const Row *first = &rows[0];
    F[TBF_first_root] = (first->plen == 1 && first->path[0] == '/') ? 1.0 : 0.0;
    F[TBF_first_static] = path_kind(first->path, first->plen) == PK_STATIC ? 1.0 : 0.0;
    F[TBF_first_post] = first->mkind == 2 ? 1.0 : 0.0;
    F[TBF_depth_mean] = ndepth ? (double)depth_sum / (double)ndepth : 0.0;
    F[TBF_depth_max] = depth_max;
    F[TBF_len_mean] = ndepth ? (double)len_sum / (double)ndepth : 0.0;
    F[TBF_len_max] = len_max;
    int distinct = 0;
    for (int i = 0; i < k; i++) {
        int dup = 0;
        for (int j = 0; j < i; j++)
            if (rows[j].plen == rows[i].plen && !memcmp(rows[j].path, rows[i].path, rows[i].plen)) { dup = 1; break; }
        distinct += !dup;
    }
    F[TBF_distinct_paths_ratio] = (double)distinct / dk;
    int64_t gsum = 0, gmin = 0, gmax = 0, zero = 0;
    for (int i = 1; i < k; i++) {
        int64_t g = rows[i].t - rows[i - 1].t;
        gsum += g; zero += g == 0;
        if (i == 1 || g < gmin) gmin = g;
        if (i == 1 || g > gmax) gmax = g;
    }
    F[TBF_gap_min] = (double)gmin; F[TBF_gap_mean] = (double)gsum / (double)(k - 1);
    F[TBF_gap_max] = (double)gmax; F[TBF_span] = (double)(rows[k - 1].t - rows[0].t);
    F[TBF_zero_gaps] = (double)zero;
    F[TBF_host_known] = (double)first->host_known; F[TBF_host_is_default] = (double)first->host_is_default;

    /* lpm: 444/429 treated as unknown */
    int known = 0, first_known = -1;
    double s2 = 0, s3 = 0, s404 = 0, s4o = 0, s5 = 0, so = 0, lrt = 0, lrtmax = 0, lbl = 0, lblmax = 0;
    for (int i = 0; i < k; i++) {
        int s = rows[i].status;
        if (s == 444 || s == 429) continue;
        if (first_known < 0) first_known = i;
        known++;
        if (s >= 200 && s < 300) s2 += 1;
        else if (s >= 300 && s < 400) s3 += 1;
        else if (s == 404) s404 += 1;
        else if (s >= 400 && s < 500) s4o += 1;
        else if (s >= 500 && s < 600) s5 += 1;
        else so += 1;
        double bl = log1p((double)rows[i].bytes);
        lrt += rows[i].rt; lbl += bl;
        if (known == 1 || rows[i].rt > lrtmax) lrtmax = rows[i].rt;
        if (known == 1 || bl > lblmax) lblmax = bl;
    }
    if (!known) {
        F[TBF_lpm_s_2xx] = F[TBF_lpm_s_3xx] = F[TBF_lpm_s_404] = F[TBF_lpm_s_4xx_other] = NAN;
        F[TBF_lpm_s_5xx] = F[TBF_lpm_s_other] = F[TBF_lpm_first_status_class] = NAN;
        F[TBF_lpm_rt_mean] = F[TBF_lpm_rt_max] = F[TBF_lpm_bytes_log_mean] = F[TBF_lpm_bytes_log_max] = NAN;
    } else {
        double dn = (double)known;
        F[TBF_lpm_s_2xx] = s2 / dn; F[TBF_lpm_s_3xx] = s3 / dn; F[TBF_lpm_s_404] = s404 / dn;
        F[TBF_lpm_s_4xx_other] = s4o / dn; F[TBF_lpm_s_5xx] = s5 / dn; F[TBF_lpm_s_other] = so / dn;
        F[TBF_lpm_first_status_class] = (double)(rows[first_known].status / 100);
        F[TBF_lpm_rt_mean] = lrt / dn; F[TBF_lpm_rt_max] = lrtmax;
        F[TBF_lpm_bytes_log_mean] = lbl / dn; F[TBF_lpm_bytes_log_max] = lblmax;
    }

    /* behaviour */
    int repeat_same = 0, html[MAX_K], any_html = 0, first_html = k, html_sum = 0;
    for (int i = 1; i < k; i++)
        if (rows[i].t == rows[i - 1].t && rows[i].mkind == rows[i - 1].mkind &&
            rows[i].mhash == rows[i - 1].mhash && rows[i].plen == rows[i - 1].plen &&
            !memcmp(rows[i].path, rows[i - 1].path, rows[i].plen)) repeat_same++;
    for (int i = 0; i < k; i++) {
        html[i] = is_html_page(rows[i].mkind, rows[i].path, rows[i].plen);
        if (html[i] && !any_html) { any_html = 1; first_html = i; }
        html_sum += html[i];
    }
    int static_before = 0;
    for (int i = 0; i < first_html; i++) static_before += path_kind(rows[i].path, rows[i].plen) == PK_STATIC;
    F[TBF_repeat_same_second] = (double)repeat_same; F[TBF_html_share] = (double)html_sum / dk;
    F[TBF_no_html] = any_html ? 0.0 : 1.0; F[TBF_static_before_html] = (double)static_before;
    F[TBF_first_html_pos] = (double)first_html;

    /* host-local support (dp) */
    double hmin = 0, hsum = 0; int singles = 0;
    for (int i = 0; i < k; i++) {
        double l = log1p((double)others[i]);
        if (i == 0 || l < hmin) hmin = l;
        hsum += l; singles += others[i] == 0;
    }
    F[TBF_h_sessions_min] = hmin; F[TBF_h_sessions_mean] = hsum / dk;
    F[TBF_h_single_share] = (double)singles / dk;

    /* global path statistics from the shipped table */
    double gmin_g = 0, gsum_g = 0, bmax = 0, bsum = 0; int unseen = 0;
    for (int i = 0; i < k; i++) {
        double g = 0.0, b = 0.0;
        if (t->table.cap) {
            uint64_t key = sha256_key(rows[i].path, rows[i].plen);
            const TableEntry *e = map_get(&t->table, key, eq_table, &key);
            if (e) { g = (double)e->good / (double)t->n_groups; b = (double)e->bad / (double)t->n_groups; }
        }
        if (i == 0 || g < gmin_g) gmin_g = g;
        if (i == 0 || b > bmax) bmax = b;
        gsum_g += g; bsum += b; unseen += g == 0 && b == 0;
    }
    F[TBF_g_good_min] = gmin_g; F[TBF_g_good_mean] = gsum_g / dk; F[TBF_g_bad_max] = bmax;
    F[TBF_g_bad_mean] = bsum / dk; F[TBF_g_unseen_share] = (double)unseen / dk;
}

/* ------------------------------------------------------------------------------------ */
/* public API                                                                            */
/* ------------------------------------------------------------------------------------ */
void tb_config_default(tb_config *cfg) {
    memset(cfg, 0, sizeof *cfg);
    cfg->window_days = 30;
    cfg->max_paths_per_host = TB_DEFAULT_MAX_PATHS_PER_HOST;
    cfg->max_unknown_hosts = TB_DEFAULT_MAX_UNKNOWN_HOSTS;
    cfg->max_sessions = TB_DEFAULT_MAX_SESSIONS;
    cfg->session_timeout = 1800;
    cfg->n_prefix = 1;
    cfg->prefix[0] = 5;
}

tb *tb_new(const tb_config *cfg) {
    if (!cfg || cfg->n_prefix < 1 || cfg->n_prefix > TB_MAX_PREFIX || cfg->window_days < 0) return NULL;
    for (uint32_t i = 0; i < cfg->n_prefix; i++)
        if (cfg->prefix[i] < 2 || cfg->prefix[i] > MAX_K || (i && cfg->prefix[i] <= cfg->prefix[i - 1])) return NULL;
    tb *t = calloc(1, sizeof(tb));
    if (!t) return NULL;
    t->cfg = *cfg;
    t->timeout = cfg->session_timeout ? cfg->session_timeout : 1800;
    t->cfg.session_timeout = t->timeout;
    t->max_k = cfg->prefix[cfg->n_prefix - 1];
    return t;
}

void tb_debug_fail_allocs(tb *t, uint32_t every) { t->al.fail_every = every; t->al.count = 0; }
void tb_set_floor(tb *t, int64_t epoch) { t->floor = epoch; t->has_floor = 1; }
int tb_last_time(const tb *t, int64_t *epoch) {
    if (!t->has_now) return 0;
    *epoch = t->now;
    return 1;
}

static void clear_streams(tb *t) {
    for (size_t i = 0; i < t->sessions.cap; i++) if (t->sessions.s[i].v) session_free(t->sessions.s[i].v);
    map_free(&t->sessions);
    for (size_t i = 0; i < t->hosts.cap; i++) if (t->hosts.s[i].v) host_destroy(t->hosts.s[i].v);
    map_free(&t->hosts);
    t->lru_head = t->lru_tail = NULL; t->n_unknown = 0;
    t->sl_head = t->sl_tail = NULL;
    t->has_now = t->has_day = t->has_purged = 0;
    t->lines = t->bad_lines = t->evicted = 0;
    t->sessions_evicted = t->hosts_evicted = t->hosts_released = 0;
    t->overflow_lines = t->skipped_lines = 0;
}
static void free_names(tb *t) {
    for (size_t i = 0; i < t->name_n; i++) { NameRef *r = t->name_items[i]; free(r->s); free(r); }
    free(t->name_items); map_free(&t->names);
    t->name_items = NULL; t->name_n = 0;
    for (size_t i = 0; i < t->kgroup_n; i++) { NameRef *r = t->kgroup_items[i]; free(r->s); free(r); }
    free(t->kgroup_items); map_free(&t->kgroups);
    t->kgroup_items = NULL; t->kgroup_n = 0;
}
static void free_table(tb *t) {
    free(t->table_items); map_free(&t->table);
    t->table_items = NULL; t->table_n = 0; t->n_groups = 0;
}
void tb_free(tb *t) {
    if (!t) return;
    clear_streams(t);
    free_table(t);
    free_names(t);
    for (int i = 0; i < TB_MAX_PREFIX; i++) model_free(t->models[i]);
    free(t);
}

static size_t host_group_of(const char *host, size_t n, char *out);

/* Appends a NameRef (copy of s[0..n)) to a list and map; -1 on out of memory. */
static int name_add(tb *t, void ***items, size_t *count, size_t *cap, Map *map, uint64_t seed,
                    const char *s, size_t n) {
    const char *key[2] = {s, (const char *)(uintptr_t)n};
    if (map_get(map, hash_bytes(s, n, seed), eq_name, key)) return 0; /* duplicate */
    if (*count == *cap) {
        size_t nc = *cap ? *cap * 2 : 64;
        void **ni = arealloc(&t->al, *items, nc * sizeof(void *));
        if (!ni) return -1;
        *items = ni; *cap = nc;
    }
    NameRef *r = amalloc(&t->al, sizeof *r);
    if (!r) return -1;
    r->s = astrndup(&t->al, s, n); r->n = n;
    if (!r->s) { free(r); return -1; }
    if (map_put(&t->al, map, hash_bytes(r->s, r->n, seed), r)) { free(r->s); free(r); return -1; }
    (*items)[(*count)++] = r;
    return 0;
}

int tb_set_server_names(tb *t, const char *text, size_t len) {
    free_names(t);
    size_t i = 0, ncap = 0, gcap = 0;
    while (i < len) {
        size_t j = i;
        while (j < len && text[j] != '\n') j++;
        size_t a = i, b = j;
        while (a < b && isspace((unsigned char)text[a])) a++;
        while (b > a && isspace((unsigned char)text[b - 1])) b--;
        if (b > a) {
            char group[1100];
            size_t gl = host_group_of(text + a, b - a, group);
            if (name_add(t, &t->name_items, &t->name_n, &ncap, &t->names, 3, text + a, b - a) ||
                name_add(t, &t->kgroup_items, &t->kgroup_n, &gcap, &t->kgroups, 4, group, gl)) {
                free_names(t);
                return TB_E_NOMEM;
            }
        }
        i = j + 1;
    }
    return TB_OK;
}
static int is_server_name(const tb *t, const char *h, size_t n) {
    const char *key[2] = {h, (const char *)(uintptr_t)n};
    return map_get(&t->names, hash_bytes(h, n, 3), eq_name, key) != NULL;
}

int tb_load_path_table(tb *t, const char *text, size_t len) {
    free_table(t);
    size_t i = 0, cap = 0;
    int rc = TB_OK, hashed = 0;
    while (i < len && rc == TB_OK) {
        size_t j = i;
        while (j < len && text[j] != '\n') j++;
        if (j > i && text[i] == '#') {
            if (j - i > 11 && !memcmp(text + i, "# n_groups=", 11)) {
                t->n_groups = atoi(text + i + 11);
                for (size_t x = i; x + 14 <= j; x++)
                    if (!memcmp(text + x, "hash=sha256-64", 14)) hashed = 1;
            }
        } else if (j > i) {
            const char *tab1 = memchr(text + i, '\t', j - i);
            const char *tab2 = tab1 ? memchr(tab1 + 1, '\t', (size_t)(text + j - tab1 - 1)) : NULL;
            if (!tab1 || !tab2) { rc = TB_E_TABLE; break; }
            if (t->table_n == cap) {
                size_t nc = cap ? cap * 2 : 1024;
                TableEntry *ni = arealloc(&t->al, t->table_items, nc * sizeof(TableEntry));
                if (!ni) { rc = TB_E_NOMEM; break; }
                t->table_items = ni; cap = nc;
            }
            TableEntry *e = &t->table_items[t->table_n];
            size_t fl = (size_t)(tab1 - (text + i));
            if (hashed) { /* 16 lower-case hex digits */
                if (fl != 16) { rc = TB_E_TABLE; break; }
                uint64_t k = 0;
                for (size_t x = 0; x < 16; x++) {
                    char c = text[i + x];
                    int v = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
                    if (v < 0) { rc = TB_E_TABLE; break; }
                    k = k << 4 | (uint64_t)v;
                }
                if (rc != TB_OK) break;
                e->key = k;
            } else {
                e->key = sha256_key(text + i, fl); /* v1 table: path strings */
            }
            t->table_n++;
            e->good = (uint32_t)strtoul(tab1 + 1, NULL, 10);
            e->bad = (uint32_t)strtoul(tab2 + 1, NULL, 10);
        }
        i = j + 1;
    }
    if (rc == TB_OK && t->n_groups <= 0) rc = TB_E_TABLE;
    for (size_t x = 0; rc == TB_OK && x < t->table_n; x++)
    {
        if (map_get(&t->table, t->table_items[x].key, eq_table, &t->table_items[x].key)) rc = TB_E_TABLE; /* duplicate / collision */
        else if (map_put(&t->al, &t->table, t->table_items[x].key, &t->table_items[x])) rc = TB_E_NOMEM;
    }
    if (rc != TB_OK) free_table(t);
    return rc;
}

int tb_load_model(tb *t, int k, const char *text, size_t len) {
    for (uint32_t i = 0; i < t->cfg.n_prefix; i++) {
        if ((int)t->cfg.prefix[i] != k) continue;
        int nomem = 0;
        Model *m = model_parse(&t->al, text, len, &nomem);
        if (!m || m->max_feature != TB_NFEAT - 1) { model_free(m); return nomem ? TB_E_NOMEM : TB_E_MODEL; }
        model_free(t->models[i]);
        t->models[i] = m;
        return TB_OK;
    }
    return TB_E_ARG;
}
double tb_score(const tb *t, int k, const double *features) {
    for (uint32_t i = 0; i < t->cfg.n_prefix; i++)
        if ((int)t->cfg.prefix[i] == k && t->models[i]) return model_score(t->models[i], features);
    return NAN;
}
const char *tb_feature_name(int i) { return i >= 0 && i < TB_NFEAT ? TB_FEATURE_NAMES[i] : NULL; }

/* identity hash of host\0ip\0ua with the configured seed (two independent 64-bit hashes) */
static void identity_hash(const tb *t, const Rec *r, uint64_t out[2]) {
    uint64_t a = t->cfg.salt[0], b = t->cfg.salt[1];
    const struct { const char *p; size_t n; } parts[3] = {{r->host, r->hlen}, {r->ip, r->iplen}, {r->ua, r->ualen}};
    uint64_t ha = hash_bytes("id", 2, a), hb = hash_bytes("id", 2, b);
    for (int i = 0; i < 3; i++) {
        ha = hash_bytes(parts[i].p, parts[i].n, ha ^ (uint64_t)i);
        hb = hash_bytes(parts[i].p, parts[i].n, hb + 0x9e3779b97f4a7c15ULL * (uint64_t)(i + 1));
    }
    out[0] = ha; out[1] = hb;
}

/* salted hash of the IP alone (the "actor" of a decision), 128 bits */
static void actor_hash(const tb *t, const Rec *r, uint64_t out[2]) {
    out[0] = hash_bytes(r->ip, r->iplen, hash_bytes("ip", 2, t->cfg.salt[0] ^ 0x1badb002ULL));
    out[1] = hash_bytes(r->ip, r->iplen, hash_bytes("ip", 2, t->cfg.salt[1] + 0x2545f4914f6cdd1dULL));
}

/* case-insensitive substring search (ASCII) */
static int ci_contains(const char *h, size_t hn, const char *needle) {
    size_t nn = strlen(needle);
    for (size_t i = 0; i + nn <= hn; i++) {
        size_t j = 0;
        while (j < nn) {
            unsigned char c = (unsigned char)h[i + j];
            if (c >= 'A' && c <= 'Z') c = (unsigned char)(c + 32);
            if (c != (unsigned char)needle[j]) break;
            j++;
        }
        if (j == nn) return 1;
    }
    return 0;
}
static int declares_bot(const char *ua, size_t n) {
    return ci_contains(ua, n, "bot") || ci_contains(ua, n, "crawl") || ci_contains(ua, n, "spider") ||
           ci_contains(ua, n, "slurp") || ci_contains(ua, n, "+http");
}

static void lower_copy(char *dst, const char *src, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)src[i];
        dst[i] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : (char)c;
    }
    dst[n] = 0;
}

/* host group: lower-case, cut at ':', strip one leading "www." */
static size_t host_group_of(const char *host, size_t n, char *out) {
    char tmp[1100];
    size_t m = n < sizeof tmp - 1 ? n : sizeof tmp - 1;
    lower_copy(tmp, host, m);
    size_t e = 0;
    while (e < m && tmp[e] != ':') e++;
    size_t a = (e >= 4 && !memcmp(tmp, "www.", 4)) ? 4 : 0;
    memcpy(out, tmp + a, e - a);
    out[e - a] = 0;
    return e - a;
}

/* NULL on out of memory (the row is not added) */
static Row *session_add_row(tb *t, Session *s, const Rec *r, int host_known, int host_default,
                            const char *lp, size_t lpn) {
    if (s->nrows == s->caprows) {
        uint32_t nc = s->caprows ? s->caprows * 2 : 8;
        Row *nr = arealloc(&t->al, s->rows, nc * sizeof(Row));
        if (!nr) return NULL;
        s->rows = nr; s->caprows = nc;
    }
    char *path = astrndup(&t->al, lp, lpn);
    if (!path) return NULL;
    Row *w = &s->rows[s->nrows++];
    w->t = r->t; w->mhash = r->mhash; w->status = r->status; w->bytes = r->bytes; w->rt = r->rt;
    w->path = path; w->plen = (uint32_t)lpn;
    w->mkind = (uint8_t)r->mkind; w->rtype = (uint8_t)r->rtype;
    w->host_known = (uint8_t)host_known; w->host_is_default = (uint8_t)host_default;
    return w;
}

int tb_observe(tb *t, int format, const char *line, size_t len, tb_decision *out) {
    t->lines++;
    while (len && line[len - 1] == '\n') len--;
    Rec rec;
    memset(&rec, 0, sizeof rec);
    if (memchr(line, 0, len) || len > (1u << 20) ||
        (format == TB_FMT_TIMED ? parse_timed(line, len, &rec) : parse_extended(line, len, &rec)) ||
        rec.hlen > 1000) {
        t->bad_lines++;
        return TB_E_PARSE;
    }
    if (t->has_floor && rec.t <= t->floor) { t->skipped_lines++; return 0; }
    advance(t, rec.t);
    char group[1100];
    size_t gl = host_group_of(rec.host, rec.hlen, group);
    HostState *hs = host_resolve(t, group, gl);
    if (!hs) return 0; /* out of memory: the line is dropped (counted in alloc_failures) */
    size_t lpn = rec.path ? rec.plen : 0;
    char *lp = amalloc(&t->al, lpn + 1);
    if (!lp) return 0;
    lower_copy(lp, rec.path ? rec.path : "", lpn);
    uint64_t ph = hash_bytes(lp, lpn, 11);
    int hk = is_server_name(t, rec.host, rec.hlen), hd = rec.hlen == 1 && rec.host[0] == '_';
    int ret = 0;
    if (rec.ualen == 0 || (rec.ualen == 1 && rec.ua[0] == '-')) { /* singleton session */
        register_path(t, hs, lp, lpn, ph, rec.t);
        free(lp);
        return 0;
    }
    uint64_t id[2];
    identity_hash(t, &rec, id);
    Session *s = map_get(&t->sessions, id[0], eq_session, id);
    if (!s || rec.t - s->last > t->timeout) {
        if (s) session_remove(t, s);
        if (t->cfg.max_sessions && t->sessions.n >= t->cfg.max_sessions) {
            session_remove(t, t->sl_head); /* least recently active */
            t->sessions_evicted++;
        }
        s = acalloc(&t->al, 1, sizeof(Session));
        if (!s) { free(lp); return 0; }
        s->gname = astrndup(&t->al, group, gl);
        if (!s->gname) { free(s); free(lp); return 0; }
        s->glen = (uint32_t)gl;
        s->id[0] = id[0]; s->id[1] = id[1]; s->start = rec.t;
        if (map_put(&t->al, &t->sessions, id[0], s)) { session_free(s); free(lp); return 0; }
        sl_push(t, s);
    } else if (t->sl_tail != s) { /* most recently active last */
        sl_unlink(t, s);
        sl_push(t, s);
    }
    if (s->n < t->max_k && !session_add_row(t, s, &rec, hk, hd, lp, lpn)) {
        session_remove(t, s); /* a session without its rows cannot be scored */
        free(lp);
        return 0;
    }
    s->last = rec.t;
    s->n++;
    int idx = -1;
    for (uint32_t i = 0; i < t->cfg.n_prefix; i++) if (t->cfg.prefix[i] == s->n) idx = (int)i;
    if (idx >= 0 && out) {
        int k = (int)s->n;
        int64_t others[MAX_K];
        for (int i = 0; i < k; i++) {
            uint64_t rh = hash_bytes(s->rows[i].path, s->rows[i].plen, 11);
            const PathState *ps = path_get(hs, s->rows[i].path, s->rows[i].plen, rh);
            int64_t c = (ps ? (int64_t)ps->total : 0) - (set_has(&s->own, rh) ? 1 : 0);
            others[i] = c > 0 ? c : 0;
        }
        memset(out, 0, sizeof *out);
        compute_features(t, s->rows, k, others, out->features);
        out->session[0] = id[0]; out->session[1] = id[1]; out->k = k;
        actor_hash(t, &rec, out->actor);
        out->declared_bot = declares_bot(rec.ua, rec.ualen);
        out->start = s->start; out->time = rec.t;
        out->score = t->models[idx] ? model_score(t->models[idx], out->features) : NAN;
        size_t cn = s->glen < TB_GROUP_MAX - 1 ? s->glen : TB_GROUP_MAX - 1;
        memcpy(out->host_group, s->gname, cn);
        ret = 1;
    }
    if (!set_has(&s->own, ph) && set_add(&t->al, &s->own, ph) == 0) /* own first request of the path, after the decision */
        register_path(t, hs, lp, lpn, ph, rec.t);
    free(lp);
    return ret;
}

void tb_get_stats(const tb *t, tb_stats *o) {
    memset(o, 0, sizeof *o);
    o->lines = t->lines; o->bad_lines = t->bad_lines; o->evicted = t->evicted;
    for (size_t i = 0; i < t->hosts.cap; i++) {
        const HostState *hs = t->hosts.s[i].v;
        if (!hs) continue;
        o->host_groups++; o->path_states += hs->npaths;
        for (const PathState *p = hs->all_head; p; p = p->all_next) o->buckets += p->bn;
    }
    o->open_sessions = t->sessions.n;
    o->sessions_evicted = t->sessions_evicted; o->hosts_evicted = t->hosts_evicted;
    o->hosts_released = t->hosts_released; o->overflow_lines = t->overflow_lines;
    o->skipped_lines = t->skipped_lines; o->alloc_failures = t->al.failures;
    o->unknown_hosts = t->n_unknown;
}

/* ------------------------------------------------------------------------------------ */
/* state serialisation (little-endian, versioned)                                         */
/* ------------------------------------------------------------------------------------ */
typedef struct { uint8_t *buf; size_t cap, pos; } W;
static void w_bytes(W *w, const void *p, size_t n) {
    if (w->buf && w->pos + n <= w->cap) memcpy(w->buf + w->pos, p, n);
    w->pos += n;
}
static void w_u64(W *w, uint64_t v) {
    uint8_t b[8];
    for (int i = 0; i < 8; i++) b[i] = (uint8_t)(v >> (8 * i));
    w_bytes(w, b, 8);
}
static void w_i64(W *w, int64_t v) { w_u64(w, (uint64_t)v); }
static void w_f64(W *w, double d) { uint64_t u; memcpy(&u, &d, 8); w_u64(w, u); }
static void w_str(W *w, const char *s, size_t n) { w_u64(w, n); w_bytes(w, s, n); }

static int cmp_host(const void *a, const void *b) {
    const HostState *x = *(HostState *const *)a, *y = *(HostState *const *)b;
    size_t n = x->nlen < y->nlen ? x->nlen : y->nlen;
    int c = memcmp(x->name, y->name, n);
    return c ? c : (x->nlen < y->nlen ? -1 : x->nlen > y->nlen);
}
static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y;
}

#define STATE_MAGIC 0x33535442u /* "BTS3" */
/* Canonical (deterministic) state: sessions in LRU order, hosts sorted by name, own-path sets
 * sorted. Returns the size; 0 = out of memory. */
size_t tb_save_state(const tb *t, uint8_t *buf, size_t cap) {
    W w = {buf, cap, 0};
    w_u64(&w, STATE_MAGIC);
    w_u64(&w, hash_bytes(t->cfg.salt, sizeof t->cfg.salt, 77)); /* fingerprint of the secret seed */
    w_u64(&w, (uint64_t)t->cfg.window_days); w_u64(&w, t->cfg.max_paths_per_host);
    w_u64(&w, t->cfg.max_unknown_hosts); w_u64(&w, t->cfg.max_sessions);
    w_u64(&w, (uint64_t)t->timeout); w_u64(&w, t->cfg.n_prefix);
    for (uint32_t i = 0; i < t->cfg.n_prefix; i++) w_u64(&w, t->cfg.prefix[i]);
    w_u64(&w, (uint64_t)t->n_groups);
    w_i64(&w, t->now); w_u64(&w, (uint64_t)t->has_now);
    w_i64(&w, t->day); w_u64(&w, (uint64_t)t->has_day);
    w_i64(&w, t->purged_at); w_u64(&w, (uint64_t)t->has_purged);
    w_u64(&w, t->lines); w_u64(&w, t->bad_lines); w_u64(&w, t->evicted);
    w_u64(&w, t->sessions_evicted); w_u64(&w, t->hosts_evicted); w_u64(&w, t->hosts_released);
    w_u64(&w, t->overflow_lines); w_u64(&w, t->skipped_lines);
    w_u64(&w, t->sessions.n);
    for (const Session *s = t->sl_head; s; s = s->lru_next) {
        w_u64(&w, s->id[0]); w_u64(&w, s->id[1]); w_i64(&w, s->start); w_i64(&w, s->last);
        w_u64(&w, s->n); w_str(&w, s->gname, s->glen);
        w_u64(&w, s->nrows);
        for (uint32_t r = 0; r < s->nrows; r++) {
            const Row *x = &s->rows[r];
            w_i64(&w, x->t); w_u64(&w, x->mhash); w_i64(&w, x->status); w_i64(&w, x->bytes);
            w_f64(&w, x->rt); w_str(&w, x->path, x->plen);
            w_u64(&w, (uint64_t)x->mkind | (uint64_t)x->rtype << 8 | (uint64_t)x->host_known << 16 |
                          (uint64_t)x->host_is_default << 24);
        }
        w_u64(&w, s->own.n);
        uint64_t *ol = malloc((s->own.n + 1) * sizeof *ol);
        if (!ol) return 0;
        size_t no = 0;
        for (size_t o = 0; o < s->own.cap; o++) if (s->own.s[o]) ol[no++] = s->own.s[o];
        qsort(ol, no, sizeof *ol, cmp_u64);
        for (size_t o = 0; o < no; o++) w_u64(&w, ol[o]);
        free(ol);
    }
    w_u64(&w, t->hosts.n);
    const HostState **hl = malloc((t->hosts.n + 1) * sizeof *hl);
    if (!hl) return 0;
    size_t nhl = 0;
    for (size_t i = 0; i < t->hosts.cap; i++) if (t->hosts.s[i].v) hl[nhl++] = t->hosts.s[i].v;
    qsort(hl, nhl, sizeof *hl, cmp_host);
    for (size_t hi = 0; hi < nhl; hi++) {
        const HostState *hs = hl[hi];
        w_str(&w, hs->name, hs->nlen);
        w_i64(&w, hs->touch);
        w_u64(&w, hs->npaths);
        uint32_t idx = 0;
        for (PathState *p = hs->all_head; p; p = p->all_next) ((PathState *)p)->idx = idx++;
        for (const PathState *p = hs->all_head; p; p = p->all_next) {
            w_str(&w, p->path, p->len); w_u64(&w, p->total); w_u64(&w, p->bn);
            for (uint32_t b = 0; b < p->bn; b++) {
                w_i64(&w, p->bday[(p->bhead + b) % p->bcap]);
                w_u64(&w, p->bcnt[(p->bhead + b) % p->bcap]);
            }
        }
        for (int q = 0; q < 2; q++) { /* queue orders: singles, then others (creation indices) */
            uint64_t cnt = 0;
            for (const PathState *p = q ? hs->o_head : hs->s_head; p; p = p->q_next) cnt++;
            w_u64(&w, cnt);
            for (const PathState *p = q ? hs->o_head : hs->s_head; p; p = p->q_next) w_u64(&w, p->idx);
        }
    }
    free(hl);
    w_u64(&w, t->n_unknown); /* unknown host groups, least recently used first */
    for (const HostState *h = t->lru_head; h; h = h->lru_next) w_str(&w, h->name, h->nlen);
    return w.pos;
}

typedef struct { const uint8_t *p; size_t n, pos; int bad, nomem; AllocCtx *a; } R;
static uint64_t r_u64(R *r) {
    if (r->pos + 8 > r->n) { r->bad = 1; return 0; }
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= (uint64_t)r->p[r->pos + (size_t)i] << (8 * i);
    r->pos += 8;
    return v;
}
static int64_t r_i64(R *r) { return (int64_t)r_u64(r); }
static double r_f64(R *r) { uint64_t u = r_u64(r); double d; memcpy(&d, &u, 8); return d; }
static char *r_str(R *r, size_t *n) {
    uint64_t m = r_u64(r);
    if (r->bad || m > r->n - r->pos) { r->bad = 1; return NULL; }
    char *s = astrndup(r->a, (const char *)r->p + r->pos, (size_t)m);
    if (!s) { r->bad = r->nomem = 1; return NULL; }
    r->pos += (size_t)m; *n = (size_t)m;
    return s;
}

int tb_load_state(tb *t, const uint8_t *buf, size_t len) {
    R r = {buf, len, 0, 0, 0, &t->al};
    clear_streams(t);
    if (r_u64(&r) != STATE_MAGIC) return TB_E_STATE;
    if (r_u64(&r) != hash_bytes(t->cfg.salt, sizeof t->cfg.salt, 77)) return TB_E_STATE; /* other seed */
    if ((int64_t)r_u64(&r) != t->cfg.window_days || r_u64(&r) != t->cfg.max_paths_per_host ||
        r_u64(&r) != t->cfg.max_unknown_hosts || r_u64(&r) != t->cfg.max_sessions ||
        (int64_t)r_u64(&r) != t->timeout || r_u64(&r) != t->cfg.n_prefix) return TB_E_STATE;
    for (uint32_t i = 0; i < t->cfg.n_prefix; i++) if (r_u64(&r) != t->cfg.prefix[i]) return TB_E_STATE;
    if ((int64_t)r_u64(&r) != t->n_groups) return TB_E_STATE;
    t->now = r_i64(&r); t->has_now = (int)r_u64(&r);
    t->day = r_i64(&r); t->has_day = (int)r_u64(&r);
    t->purged_at = r_i64(&r); t->has_purged = (int)r_u64(&r);
    t->lines = r_u64(&r); t->bad_lines = r_u64(&r); t->evicted = r_u64(&r);
    t->sessions_evicted = r_u64(&r); t->hosts_evicted = r_u64(&r); t->hosts_released = r_u64(&r);
    t->overflow_lines = r_u64(&r); t->skipped_lines = r_u64(&r);
    uint64_t ns = r_u64(&r);
    for (uint64_t i = 0; i < ns && !r.bad; i++) {
        Session *s = acalloc(&t->al, 1, sizeof(Session));
        if (!s) { r.bad = r.nomem = 1; break; }
        s->id[0] = r_u64(&r); s->id[1] = r_u64(&r); s->start = r_i64(&r); s->last = r_i64(&r);
        s->n = (uint32_t)r_u64(&r);
        size_t gn = 0; s->gname = r_str(&r, &gn);
        s->glen = (uint32_t)gn;
        if (r.bad) { session_free(s); break; }
        uint64_t nr = r_u64(&r);
        if (nr > MAX_K) { r.bad = 1; }
        for (uint64_t x = 0; x < nr && !r.bad; x++) {
            Rec rr; memset(&rr, 0, sizeof rr);
            rr.t = r_i64(&r); rr.mhash = r_u64(&r); rr.status = (int32_t)r_i64(&r); rr.bytes = r_i64(&r);
            rr.rt = r_f64(&r);
            size_t pn = 0; char *ps = r_str(&r, &pn);
            uint64_t flags = r_u64(&r);
            if (r.bad) { free(ps); break; }
            rr.mkind = (int)(flags & 255); rr.rtype = (int)((flags >> 8) & 255);
            if (!session_add_row(t, s, &rr, (int)((flags >> 16) & 255), (int)((flags >> 24) & 255), ps, pn))
                r.bad = r.nomem = 1;
            free(ps);
        }
        uint64_t no = r_u64(&r);
        for (uint64_t x = 0; x < no && !r.bad; x++)
            if (set_add(&t->al, &s->own, r_u64(&r))) r.bad = r.nomem = 1;
        if (!r.bad && map_put(&t->al, &t->sessions, s->id[0], s)) r.bad = r.nomem = 1;
        if (r.bad) { session_free(s); break; }
        sl_push(t, s);
    }
    uint64_t nh = r_u64(&r);
    for (uint64_t i = 0; i < nh && !r.bad; i++) {
        size_t hn = 0; char *hname = r_str(&r, &hn);
        if (r.bad) { free(hname); break; }
        HostState *hs = NULL;
        if (host_find(t, hname, hn)) r.bad = 1; /* duplicate host group in the state */
        else if (!(hs = host_create(t, hname, hn))) r.bad = r.nomem = 1;
        free(hname);
        if (!hs) break;
        hs->touch = r_i64(&r);
        uint64_t np = r_u64(&r);
        if (np > len) { r.bad = 1; break; }
        PathState **by_idx = acalloc(&t->al, (size_t)np + 1, sizeof(PathState *));
        if (!by_idx) { r.bad = r.nomem = 1; break; }
        for (uint64_t x = 0; x < np && !r.bad; x++) {
            size_t pn = 0; char *p = r_str(&r, &pn);
            if (r.bad) { free(p); break; }
            PathState *ps = acalloc(&t->al, 1, sizeof(PathState));
            if (!ps) { free(p); r.bad = r.nomem = 1; break; }
            ps->path = p; ps->len = (uint32_t)pn; ps->hash = hash_bytes(p, pn, 11);
            ps->total = (uint32_t)r_u64(&r);
            uint64_t nb = r_u64(&r);
            if (nb > (1u << 20)) { r.bad = 1; }
            for (uint64_t b = 0; b < nb && !r.bad; b++) {
                int64_t d = r_i64(&r); uint32_t c = (uint32_t)r_u64(&r);
                if (bucket_push(&t->al, ps, d)) { r.bad = r.nomem = 1; break; }
                ps->bcnt[(ps->bhead + ps->bn - 1) % ps->bcap] = c;
            }
            if (!r.bad && map_put(&t->al, &hs->paths, ps->hash, ps)) r.bad = r.nomem = 1;
            if (r.bad) { free(ps->path); free(ps->bday); free(ps->bcnt); free(ps); break; }
            hs->npaths++;
            all_push(hs, ps);
            by_idx[x] = ps;
            ps->in_single = 2; /* not queued yet */
        }
        for (int q = 0; q < 2 && !r.bad; q++) {
            uint64_t cnt = r_u64(&r);
            for (uint64_t x = 0; x < cnt && !r.bad; x++) {
                uint64_t ix = r_u64(&r);
                if (ix >= np || !by_idx[ix] || by_idx[ix]->in_single != 2) { r.bad = 1; break; }
                q_push(hs, by_idx[ix], q == 0);
            }
        }
        free(by_idx);
    }
    uint64_t nu = r_u64(&r);
    for (uint64_t i = 0; i < nu && !r.bad; i++) {
        size_t hn = 0; char *hname = r_str(&r, &hn);
        if (r.bad) { free(hname); break; }
        HostState *hs = host_find(t, hname, hn);
        if (!hs || hs->in_lru || is_known_group(t, hname, hn) || (hn == OVERFLOW_LEN && !memcmp(hname, OVERFLOW_NAME, hn))) r.bad = 1;
        else lru_push(t, hs);
        free(hname);
    }
    if (!r.bad) { /* every unknown host group must be in the LRU list */
        for (size_t i = 0; i < t->hosts.cap; i++) {
            const HostState *hs = t->hosts.s[i].v;
            if (hs && !hs->in_lru && !is_known_group(t, hs->name, hs->nlen) &&
                !(hs->nlen == OVERFLOW_LEN && !memcmp(hs->name, OVERFLOW_NAME, OVERFLOW_LEN))) r.bad = 1;
        }
    }
    if (r.bad || r.pos != r.n) { clear_streams(t); return r.nomem ? TB_E_NOMEM : TB_E_STATE; }
    return TB_OK;
}
