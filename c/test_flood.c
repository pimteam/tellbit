/* Tests of the bounded-memory behaviour of libtinybot (flood, allocation failures).
 *
 *   test_flood <path-table.tsv> [model-dir]
 *
 * Synthetic input only: TEST-NET addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)
 * and fake user agents. Run it also from build-san/ (ASAN + UBSAN + leak check).
 *
 *  1. flood of random Host headers: the decisions for the normal (known host) traffic are
 *     identical with and without the flood;
 *  2. memory under three floods (random hosts, 300 rotating hosts with unique paths, unique
 *     sessions with long URLs): peak RSS is reported and the first two are bounded;
 *  3. allocation failures: every n-th allocation fails; no crash, the state stays consistent
 *     (it can be saved, loaded into a fresh object and saved again byte for byte), the stream
 *     continues, failures are counted; also load_state under failures.
 */
#define _POSIX_C_SOURCE 200809L
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>

#include "tinybot.h"

static int g_fail = 0;
#define CHECK(cond, ...) do { if (!(cond)) { g_fail++; printf("FAIL: "); printf(__VA_ARGS__); printf("\n"); } \
                              else { printf("ok  "); printf(__VA_ARGS__); printf("\n"); } fflush(stdout); } while (0)

static uint64_t g_rng = 0x9e3779b97f4a7c15ULL;
static uint32_t rnd(void) {
    g_rng ^= g_rng << 13; g_rng ^= g_rng >> 7; g_rng ^= g_rng << 17;
    return (uint32_t)(g_rng >> 16);
}

static char *slurp(const char *path, size_t *n) {
    FILE *f = fopen(path, "rb");
    if (!f) { fprintf(stderr, "cannot open %s\n", path); exit(2); }
    fseek(f, 0, SEEK_END);
    long len = ftell(f);
    fseek(f, 0, SEEK_SET);
    char *b = malloc((size_t)len + 1);
    if (!b || fread(b, 1, (size_t)len, f) != (size_t)len) exit(2);
    fclose(f);
    *n = (size_t)len;
    return b;
}

static const char *TABLE_PATH, *MODEL_DIR;

static tb *make(int use_defaults, uint32_t max_unknown, uint32_t max_sessions) {
    tb_config cfg;
    tb_config_default(&cfg);
    cfg.n_prefix = 1; cfg.prefix[0] = 5;
    cfg.salt[0] = 11; cfg.salt[1] = 13;
    if (!use_defaults) { cfg.max_unknown_hosts = max_unknown; cfg.max_sessions = max_sessions; }
    /* experiments: TB_UNKNOWN / TB_SESSIONS / TB_PATHS override the limits (memory scenarios) */
    if (getenv("TB_UNKNOWN")) cfg.max_unknown_hosts = (uint32_t)atoi(getenv("TB_UNKNOWN"));
    if (getenv("TB_SESSIONS")) cfg.max_sessions = (uint32_t)atoi(getenv("TB_SESSIONS"));
    if (getenv("TB_PATHS")) cfg.max_paths_per_host = (uint32_t)atoi(getenv("TB_PATHS"));
    tb *t = tb_new(&cfg);
    if (!t) { fprintf(stderr, "tb_new failed\n"); exit(2); }
    const char *names = "known.test\nwww.second.test\n";
    if (tb_set_server_names(t, names, strlen(names))) exit(2);
    size_t n;
    char *tab = slurp(TABLE_PATH, &n);
    if (tb_load_path_table(t, tab, n)) exit(2);
    free(tab);
    if (MODEL_DIR) {
        char p[4096];
        snprintf(p, sizeof p, "%s/lgbm-E-k5.txt", MODEL_DIR);
        char *m = slurp(p, &n);
        if (tb_load_model(t, 5, m, n)) exit(2);
        free(m);
    }
    return t;
}

static void fmt_line(char *buf, size_t cap, const char *host, uint64_t ip_n, uint64_t ua_n,
                     int64_t when, const char *path) {
    static const char *nets[3] = {"192.0.2.", "198.51.100.", "203.0.113."};
    time_t tt = (time_t)when;
    struct tm tmv;
    gmtime_r(&tt, &tmv);
    char ts[64];
    strftime(ts, sizeof ts, "%d/%b/%Y:%H:%M:%S +0000", &tmv);
    snprintf(buf, cap, "%s %s%u - - [%s] \"GET %s HTTP/1.1\" 200 100 \"-\" \"Synthetic/%" PRIu64 " (test)\" rt=0.010 urt=-",
             host, nets[(ip_n / 254) % 3], (unsigned)(ip_n % 254 + 1), ts, path, ua_n);
}

typedef struct { int64_t start, time; uint64_t s0, s1; double score; double f[TB_NFEAT]; } Dec;
typedef struct { Dec *v; size_t n, cap; } Decs;
static void keep(Decs *d, const tb_decision *x) {
    if (d->n == d->cap) { d->cap = d->cap ? d->cap * 2 : 1024; d->v = realloc(d->v, d->cap * sizeof(Dec)); }
    Dec *o = &d->v[d->n++];
    o->start = x->start; o->time = x->time; o->s0 = x->session[0]; o->s1 = x->session[1]; o->score = x->score;
    memcpy(o->f, x->features, sizeof o->f);
}
static int same(const Decs *a, const Decs *b) {
    if (a->n != b->n) return 0;
    for (size_t i = 0; i < a->n; i++) {
        const Dec *x = &a->v[i], *y = &b->v[i];
        if (x->start != y->start || x->time != y->time || x->s0 != y->s0 || x->s1 != y->s1) return 0;
        for (int j = 0; j < TB_NFEAT; j++) {
            if (x->f[j] != y->f[j] && !(x->f[j] != x->f[j] && y->f[j] != y->f[j])) return 0; /* NaN == NaN */
        }
        if (x->score != y->score && !(x->score != x->score && y->score != y->score)) return 0;
    }
    return 1;
}

/* normal traffic of the known host: 3000 sessions, 6 requests each, 2 s apart, 3 sessions/s */
typedef struct { int64_t t; unsigned sess; unsigned req; } Ev;
static int cmp_ev(const void *a, const void *b) {
    const Ev *x = a, *y = b;
    if (x->t != y->t) return x->t < y->t ? -1 : 1;
    return x->sess != y->sess ? (x->sess < y->sess ? -1 : 1) : (x->req < y->req ? -1 : x->req > y->req);
}

#define T0 1795046400LL
#define NORMAL_SESSIONS 3000
static size_t normal_events(Ev **out) {
    Ev *e = malloc(NORMAL_SESSIONS * 6 * sizeof(Ev));
    size_t n = 0;
    for (unsigned s = 0; s < NORMAL_SESSIONS; s++)
        for (unsigned r = 0; r < 6; r++) e[n++] = (Ev){T0 + s / 3 + 2 * r, s, r};
    qsort(e, n, sizeof(Ev), cmp_ev);
    *out = e;
    return n;
}

static void run_normal(tb *t, Decs *d, int flood_per_line) {
    Ev *e;
    size_t n = normal_events(&e);
    char line[8192];
    tb_decision dec;
    unsigned fc = 0;
    for (size_t i = 0; i < n; i++) {
        for (int f = 0; f < flood_per_line; f++, fc++) {
            char host[64], path[64];
            snprintf(host, sizeof host, "flood%u-%u.test", fc, rnd() & 0xffff);
            snprintf(path, sizeof path, "/f%u", rnd() & 0xff);
            fmt_line(line, sizeof line, host, fc, 1000000ULL + fc, e[i].t, path);
            if (tb_observe(t, TB_FMT_EXTENDED, line, strlen(line), &dec) == 1) keep(d, &dec);
        }
        char path[64];
        snprintf(path, sizeof path, "/p%u", (e[i].sess * 7 + e[i].req * 13) % 40);
        fmt_line(line, sizeof line, "known.test", e[i].sess, e[i].sess, e[i].t, path);
        if (tb_observe(t, TB_FMT_EXTENDED, line, strlen(line), &dec) == 1) keep(d, &dec);
    }
    free(e);
}

/* TB_WRITE_LOG=<file> [TB_FLOOD_PER_LINE=n]: write the normal traffic with n random-host flood
 * lines per normal line as a extended log (for an end-to-end run of tinybotd), then exit. */
static void write_log(const char *path, int flood_per_line) {
    FILE *f = fopen(path, "wx");
    if (!f) { fprintf(stderr, "cannot create %s (exists?)\n", path); exit(2); }
    Ev *e;
    size_t n = normal_events(&e);
    char line[8192];
    unsigned fc = 0;
    for (size_t i = 0; i < n; i++) {
        for (int k = 0; k < flood_per_line; k++, fc++) {
            char host[64], p2[64];
            snprintf(host, sizeof host, "flood%u-%u.test", fc, rnd() & 0xffff);
            snprintf(p2, sizeof p2, "/f%u", rnd() & 0xff);
            fmt_line(line, sizeof line, host, fc, 1000000ULL + fc, e[i].t, p2);
            fprintf(f, "%s\n", line);
        }
        char p2[64];
        snprintf(p2, sizeof p2, "/p%u", (e[i].sess * 7 + e[i].req * 13) % 40);
        fmt_line(line, sizeof line, "known.test", e[i].sess, e[i].sess, e[i].t, p2);
        fprintf(f, "%s\n", line);
    }
    fclose(f);
    free(e);
}

static long peak_rss_mb(void) {
    struct rusage u;
    getrusage(RUSAGE_SELF, &u);
    return u.ru_maxrss / 1024; /* Linux: kilobytes */
}

static void print_stats(const char *what, tb *t) {
    tb_stats s;
    tb_get_stats(t, &s);
    printf("    %s: hosts %" PRIu64 " (unknown %" PRIu64 "), paths %" PRIu64 ", buckets %" PRIu64
           ", sessions %" PRIu64 ", evicted paths %" PRIu64 ", sessions %" PRIu64 ", hosts %" PRIu64
           ", released %" PRIu64 ", overflow lines %" PRIu64 ", alloc failures %" PRIu64 "; peak RSS %ld MB\n",
           what, s.host_groups, s.unknown_hosts, s.path_states, s.buckets, s.open_sessions,
           s.evicted, s.sessions_evicted, s.hosts_evicted, s.hosts_released, s.overflow_lines,
           s.alloc_failures, peak_rss_mb());
}

static void test_flood_equal(void) {
    Decs a = {0}, b = {0};
    tb *t1 = make(1, 0, 0), *t2 = make(1, 0, 0);
    run_normal(t1, &a, 0);
    run_normal(t2, &b, 20);
    tb_stats s;
    tb_get_stats(t2, &s);
    CHECK(a.n > 2000 && same(&a, &b), "decisions of the known host identical with and without a flood of %" PRIu64
          " random-host lines (%zu decisions)", s.lines - 18000, a.n);
    CHECK(s.unknown_hosts == TB_DEFAULT_MAX_UNKNOWN_HOSTS && s.overflow_lines > 0,
          "unknown host groups capped at %d, %" PRIu64 " lines went to the overflow group",
          TB_DEFAULT_MAX_UNKNOWN_HOSTS, s.overflow_lines);
    print_stats("after flood", t2);
    tb_free(t1); tb_free(t2);
    free(a.v); free(b.v);
}

/* One flood scenario per process (TB_ONLY=p1|p2|p3) so that the peak RSS of a scenario is not
 * polluted by earlier ones. */
static void test_memory(int phase) {
    long base = peak_rss_mb();
    char line[16384];
    tb_decision dec;
    tb *t = make(1, 0, 0);
    int64_t when = T0;
    if (phase == 1) { /* every line a new host, new session, random path */
        for (unsigned i = 0; i < 3000000; i++) {
            char host[64], path[64];
            snprintf(host, sizeof host, "h%08x.test", rnd());
            snprintf(path, sizeof path, "/%08x", rnd());
            if (i % 20 == 0) when++;
            fmt_line(line, sizeof line, host, i, 5000000ULL + i, when, path);
            tb_observe(t, TB_FMT_EXTENDED, line, strlen(line), &dec);
        }
        print_stats("P1 random hosts (3M lines, 20 lines/s)", t);
        CHECK(peak_rss_mb() < 300, "P1 peak RSS %ld MB < 300 MB (start %ld MB)", peak_rss_mb(), base);
    } else if (phase == 2) { /* 300 rotating hosts, unique paths: 3000 path states per host group */
        for (unsigned i = 0; i < 3000000; i++) {
            char host[64], path[64];
            snprintf(host, sizeof host, "rot%u.test", i % 300);
            snprintf(path, sizeof path, "/%08x%08x", rnd(), rnd());
            if (i % 20 == 0) when++;
            fmt_line(line, sizeof line, host, i % 700, 9000000ULL + i % 700, when, path);
            tb_observe(t, TB_FMT_EXTENDED, line, strlen(line), &dec);
        }
        print_stats("P2 300 rotating hosts, unique paths (3M lines)", t);
        CHECK(peak_rss_mb() < 300, "P2 peak RSS %ld MB < 300 MB", peak_rss_mb());
    } else { /* unique sessions with 2000-byte URLs: the session table is bounded by COUNT, not bytes */
        char *big = malloc(2001);
        memset(big, 'a', 2000); big[0] = '/'; big[2000] = 0;
        for (unsigned i = 0; i < 400000; i++) {
            big[1] = (char)('a' + i % 26); big[2] = (char)('a' + (i / 26) % 26); big[3] = (char)('a' + (i / 676) % 26);
            if (i % 20 == 0) when++;
            fmt_line(line, sizeof line, "known.test", i, 20000000ULL + i, when, big);
            tb_observe(t, TB_FMT_EXTENDED, line, strlen(line), &dec);
        }
        free(big);
        print_stats("P3 unique sessions, 2000-byte URLs (400k lines, informational)", t);
    }
    tb_free(t);
}

static void test_alloc_failures(void) {
    static const uint32_t every[] = {2, 3, 7, 31, 211, 1009};
    for (size_t e = 0; e < sizeof every / sizeof *every; e++) {
        tb *t = make(0, 12, 400); /* small limits: eviction paths run as well */
        tb_debug_fail_allocs(t, every[e]);
        Decs d = {0};
        run_normal(t, &d, 3);
        tb_debug_fail_allocs(t, 0);
        tb_stats s;
        tb_get_stats(t, &s);
        size_t need = tb_save_state(t, NULL, 0);
        uint8_t *buf = malloc(need ? need : 1);
        size_t got = tb_save_state(t, buf, need);
        tb *u = make(0, 12, 400);
        int rc = tb_load_state(u, buf, got);
        size_t need2 = tb_save_state(u, NULL, 0);
        uint8_t *buf2 = malloc(need2 ? need2 : 1);
        tb_save_state(u, buf2, need2);
        CHECK(s.alloc_failures > 0 && need > 0 && got == need && rc == TB_OK && need2 == need &&
              memcmp(buf, buf2, need) == 0,
              "every %u-th allocation fails: %" PRIu64 " failures, %zu decisions, state %zu bytes consistent "
              "(save -> load -> save identical)", every[e], s.alloc_failures, d.n, need);
        /* the stream continues on the survivor and on the restored copy identically */
        Decs d1 = {0}, d2 = {0};
        run_normal(t, &d1, 0);
        run_normal(u, &d2, 0);
        CHECK(same(&d1, &d2), "stream continues identically on the damaged and on the restored object (%zu decisions)", d1.n);
        /* load under failures: OK or TB_E_NOMEM, never a crash; state empty on error */
        tb *w = make(0, 12, 400);
        tb_debug_fail_allocs(w, every[e] < 50 ? every[e] : 50);
        int rc2 = tb_load_state(w, buf, got);
        tb_stats sw;
        tb_get_stats(w, &sw);
        CHECK((rc2 == TB_OK) || (rc2 == TB_E_NOMEM && sw.open_sessions == 0 && sw.path_states == 0),
              "load_state under failures: %s", rc2 == TB_OK ? "ok" : "TB_E_NOMEM, state left empty");
        tb_free(w); tb_free(u); tb_free(t);
        free(buf); free(buf2); free(d.v); free(d1.v); free(d2.v);
    }
    /* loading start-up data under failures returns an error, no abort */
    tb_config cfg;
    tb_config_default(&cfg);
    tb *t = tb_new(&cfg);
    size_t n;
    char *tab = slurp(TABLE_PATH, &n);
    int failed = 0;
    for (uint32_t every2 = 1; every2 < 40; every2 += 3) {
        tb_debug_fail_allocs(t, every2);
        if (tb_load_path_table(t, tab, n) == TB_E_NOMEM) failed++;
    }
    tb_debug_fail_allocs(t, 0);
    CHECK(failed > 0 && tb_load_path_table(t, tab, n) == TB_OK, "path table load under failures: TB_E_NOMEM (%d of 13 runs), then loads fine", failed);
    if (MODEL_DIR) {
        char p[4096];
        snprintf(p, sizeof p, "%s/lgbm-E-k5.txt", MODEL_DIR);
        size_t mn;
        char *m = slurp(p, &mn);
        int mf = 0;
        for (uint32_t every2 = 1; every2 < 40; every2 += 3) {
            tb_debug_fail_allocs(t, every2);
            if (tb_load_model(t, 5, m, mn) == TB_E_NOMEM) mf++;
        }
        tb_debug_fail_allocs(t, 0);
        CHECK(mf > 0 && tb_load_model(t, 5, m, mn) == TB_OK, "model load under failures: TB_E_NOMEM (%d of 13 runs), then loads fine", mf);
        free(m);
    }
    free(tab);
    tb_free(t);
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: test_flood <path-table.tsv> [model-dir]\n"); return 2; }
    TABLE_PATH = argv[1];
    MODEL_DIR = argc > 2 ? argv[2] : NULL;
    if (getenv("TB_WRITE_LOG")) {
        write_log(getenv("TB_WRITE_LOG"), getenv("TB_FLOOD_PER_LINE") ? atoi(getenv("TB_FLOOD_PER_LINE")) : 0);
        return 0;
    }
    const char *only = getenv("TB_ONLY"); /* equal | alloc | p1 | p2 | p3 (default: equal, alloc) */
    if (!only || !strcmp(only, "equal")) test_flood_equal();
    if (!only || !strcmp(only, "alloc")) test_alloc_failures();
    if (only && only[0] == 'p') test_memory(only[1] - '0');
    printf(g_fail ? "FAILED: %d checks\n" : "ALL FLOOD / ALLOCATION CHECKS PASSED\n", g_fail);
    return g_fail != 0;
}
