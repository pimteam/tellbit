/* tinybotd - shadow-mode daemon around libtinybot.
 *
 * Reads an nginx access log (extended or timed format), keeps the streaming state, and writes
 * one JSON line per decision:
 *   {"time":<k-th request>,"start":<1st request>,"k":5,"host":"<host group>","log":"<file>",
 *    "offset":<byte offset of the k-th request line in that file>,"session":"<hash>",
 *    "actor":"<salted hash of the IP only>","declared_bot":0|1,"score":0.123456,"level":"flag"|"watch"|"none"}
 * declared_bot is a label (the user agent contains bot / crawl / spider / slurp / +http); it never
 * changes the level.
 * level = flag when score >= --flag-threshold (default 0.9579, FPR 0.1% of model E at k = 5),
 * watch when score >= --watch-threshold (default 0.3754, FPR 1%). It never acts on traffic and
 * never prints raw IPs, user agents or paths (the offset points into the log on the server).
 * decisions.jsonl never contains IP addresses. IPs are written only to the optional action log
 * (--action-log FILE, off by default, mode 0600): one line per flag decision,
 *   <UTC time of the k-th request> +0000 flag ip=<client ip> declared_bot=0|1 host=<host> score=<s>
 * for fail2ban or similar. Decisions older than --action-max-age seconds (default 3600; 0 = no
 * limit) are not written, so a restart or a replay never bans old traffic.
 *
 * State is saved atomically on SIGTERM/SIGINT/exit and every --state-interval seconds, and
 * loaded at start if present; lines older than the loaded state are skipped on replay.
 * The output file is appended to; its end is read at start and decisions already in it (older time, or the same second
 * and session) are not written again, so a restart or a replay after a lost state leaves no duplicates.
 * --replay-rotated reads LOG.N.gz / LOG.N (oldest first) and LOG from its start before
 * following, so a restart or a first start has warm host-local counters.
 */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <math.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "tinybot.h"

#define DEFAULT_FLAG_THRESHOLD 0.9579
#define DEFAULT_WATCH_THRESHOLD 0.3754
#define MAX_ROTATED 99
/* a line longer than 1 MiB is handed over as 1 MiB + 1 bytes: the library rejects it (bad line) */
#define MAX_LINE_BUF ((1u << 20) + 1)

static volatile sig_atomic_t g_stop = 0, g_hup = 0;
static void on_signal(int s) { (void)s; g_stop = 1; }
static void on_hup(int s) { (void)s; g_hup = 1; }

static char *read_file(const char *path, size_t *n) {
    FILE *f = fopen(path, "rb");
    if (!f) { fprintf(stderr, "tinybotd: cannot open %s: %s\n", path, strerror(errno)); return NULL; }
    size_t cap = 1 << 16, len = 0;
    char *b = malloc(cap);
    size_t got;
    while (b && (got = fread(b + len, 1, cap - len, f)) > 0) {
        len += got;
        if (len == cap) {
            char *nb = realloc(b, cap * 2);
            if (!nb) { free(b); b = NULL; break; }
            b = nb; cap *= 2;
        }
    }
    fclose(f);
    if (!b) return NULL;
    *n = len;
    return b;
}

static int save_state(const tb *t, const char *path) {
    size_t need = tb_save_state(t, NULL, 0);
    if (!need) return -1;
    uint8_t *buf = malloc(need);
    if (!buf) return -1;
    if (tb_save_state(t, buf, need) != need) { free(buf); return -1; }
    char tmp[4096];
    snprintf(tmp, sizeof tmp, "%s.tmp", path);
    FILE *f = fopen(tmp, "wb");
    int ok = f && fwrite(buf, 1, need, f) == need && fflush(f) == 0 && fsync(fileno(f)) == 0;
    if (f) fclose(f);
    free(buf);
    if (!ok || rename(tmp, path) != 0) { unlink(tmp); return -1; }
    return 0;
}

/* The hash seed is a secret: with a known seed the "actor" hash of an IPv4 address can be
 * reversed by trying every address. --salt-file keeps 16 random bytes (mode 0600), created from
 * /dev/urandom on the first start. */
static int load_salt(const char *path, uint64_t salt[2]) {
    unsigned char b[16];
    FILE *f = fopen(path, "rb");
    if (f) {
        size_t n = fread(b, 1, sizeof b, f);
        fclose(f);
        if (n != sizeof b) { fprintf(stderr, "tinybotd: salt file %s must hold 16 bytes\n", path); return -1; }
        struct stat st;
        if (stat(path, &st) == 0 && (st.st_mode & 077))
            fprintf(stderr, "tinybotd: warning: %s is readable by others (use mode 0600)\n", path);
    } else {
        FILE *r = fopen("/dev/urandom", "rb");
        if (!r || fread(b, 1, sizeof b, r) != sizeof b) { if (r) fclose(r); fputs("tinybotd: cannot read /dev/urandom\n", stderr); return -1; }
        fclose(r);
        char tmp[4096];
        snprintf(tmp, sizeof tmp, "%s.tmp", path);
        unlink(tmp);
        int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0600);
        if (fd < 0 || write(fd, b, sizeof b) != (ssize_t)sizeof b || fsync(fd) != 0 || close(fd) != 0 ||
            rename(tmp, path) != 0) {
            fprintf(stderr, "tinybotd: cannot create salt file %s: %s\n", path, strerror(errno));
            return -1;
        }
        fprintf(stderr, "tinybotd: created salt file %s\n", path);
    }
    memcpy(&salt[0], b, 8);
    memcpy(&salt[1], b + 8, 8);
    return 0;
}

/* ---- log sources: plain files, or `gzip -dc` for *.gz (no shell, no zlib dependency) ---- */
typedef struct { FILE *f; pid_t pid; const char *name; } Src;

static const char *base_name(const char *p) {
    const char *s = strrchr(p, '/');
    return s ? s + 1 : p;
}
static int ends_gz(const char *p) {
    size_t n = strlen(p);
    return n > 3 && !strcmp(p + n - 3, ".gz");
}
static int src_open(Src *s, const char *path) {
    s->f = NULL; s->pid = 0; s->name = base_name(path);
    if (!ends_gz(path)) {
        s->f = fopen(path, "rb");
        if (!s->f) fprintf(stderr, "tinybotd: cannot open %s: %s\n", path, strerror(errno));
        return s->f ? 0 : -1;
    }
    int fd[2];
    if (pipe(fd) != 0) return -1;
    pid_t pid = fork();
    if (pid < 0) { close(fd[0]); close(fd[1]); return -1; }
    if (pid == 0) {
        dup2(fd[1], 1);
        close(fd[0]); close(fd[1]);
        execlp("gzip", "gzip", "-dc", "--", path, (char *)NULL);
        _exit(127);
    }
    close(fd[1]);
    s->f = fdopen(fd[0], "rb");
    s->pid = pid;
    if (!s->f) { close(fd[0]); waitpid(pid, NULL, 0); return -1; }
    return 0;
}
static int src_close(Src *s) {
    int rc = 0;
    if (s->f) fclose(s->f);
    if (s->pid) {
        int st = 0;
        waitpid(s->pid, &st, 0);
        rc = (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : -1;
    }
    s->f = NULL; s->pid = 0;
    return rc;
}

/* ---- decision output ---- */
#define FLOOR_MAX 4096
#define TAIL_BYTES (256 * 1024)
typedef struct {
    tb *t;
    FILE *out;
    int format;
    double flag_thr, watch_thr;
    unsigned long long decisions, flagged, watched;
    FILE *action;               /* optional action log (flag decisions with the client IP) */
    long action_max_age;        /* seconds; 0 = no limit */
    unsigned long long action_lines, action_skipped;
    /* restart without duplicates: decisions older than the last one already in the output file, and
     * decisions of that same second whose session is already there, are not written again */
    long long emit_floor;
    unsigned n_floor;
    uint64_t floor_sessions[FLOOR_MAX][2];
    unsigned long long suppressed;
} Ctx;

/* The client address of a log line: field 2 of the "extended" format (field 1 is the host), field 1
 * of "timed". Only characters of an IPv4 / IPv6 address are accepted. */
static int client_ip(int format, const char *line, size_t len, char *ip, size_t cap) {
    size_t i = 0;
    if (format == TB_FMT_EXTENDED) {
        while (i < len && line[i] != ' ') i++;
        i++;
    }
    size_t start = i;
    while (i < len && line[i] != ' ') i++;
    size_t n = i - start;
    if (start >= len || n < 2 || n >= cap || n > 45) return 0;
    for (size_t j = 0; j < n; j++) {
        char ch = line[start + j];
        if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F') ||
              ch == '.' || ch == ':')) return 0;
        ip[j] = ch;
    }
    ip[n] = 0;
    return 1;
}

static void write_action(Ctx *c, const char *line, size_t len, const tb_decision *d) {
    char ip[48];
    if (c->action_max_age > 0 && (long)time(NULL) - (long)d->time > c->action_max_age) { c->action_skipped++; return; }
    if (!client_ip(c->format, line, len, ip, sizeof ip)) { c->action_skipped++; return; }
    char host[132];
    size_t h = 0;
    for (const char *p = d->host_group; *p && h + 1 < sizeof host; p++) /* no space or control character can leave the field */
        host[h++] = ((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
                     *p == '.' || *p == '-' || *p == '_') ? *p : '_';
    host[h] = 0;
    time_t tt = (time_t)d->time;
    struct tm tmv;
    char ts[32];
    gmtime_r(&tt, &tmv);
    strftime(ts, sizeof ts, "%Y-%m-%d %H:%M:%S", &tmv);
    fprintf(c->action, "%s +0000 flag ip=%s declared_bot=%d host=%s score=%.6f\n", ts, ip,
            d->declared_bot ? 1 : 0, host, d->score);
    fflush(c->action);
    c->action_lines++;
}

static FILE *open_action(const char *path) { /* append, mode 0600 (also for an existing file), no symlink */
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) return NULL;
    if (fchmod(fd, 0600) != 0) { close(fd); return NULL; }
    FILE *f = fdopen(fd, "a");
    if (!f) close(fd);
    return f;
}

static void json_str(FILE *out, const char *s) { /* ASCII-safe JSON string body */
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p == '"' || *p == '\\') fprintf(out, "\\%c", *p);
        else if (*p < 0x20 || *p >= 0x7f) fprintf(out, "\\u%04x", *p);
        else fputc(*p, out);
    }
}

/* Reads the end of an existing decisions file: the time of its last complete line becomes the emit floor, and the
 * sessions of all lines with that time are remembered. Nothing is done for stdout or a missing / empty file. */
static void load_emit_floor(Ctx *c, const char *path) {
    c->emit_floor = 0; c->n_floor = 0;
    FILE *f = fopen(path, "rb");
    if (!f) return;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return; }
    long size = ftell(f);
    long from = size > TAIL_BYTES ? size - TAIL_BYTES : 0;
    if (size <= 0 || fseek(f, from, SEEK_SET) != 0) { fclose(f); return; }
    char *buf = malloc((size_t)(size - from) + 1);
    if (!buf) { fclose(f); return; }
    size_t n = fread(buf, 1, (size_t)(size - from), f);
    fclose(f);
    buf[n] = 0;
    char *start = buf;
    if (from > 0) { char *nl = memchr(buf, '\n', n); if (!nl) { free(buf); return; } start = nl + 1; }
    /* pass 1: the last complete line's time; pass 2: sessions of the lines at that time */
    for (int pass = 0; pass < 2; pass++) {
        for (char *ln = start; ln < buf + n;) {
            char *end = memchr(ln, '\n', (size_t)(buf + n - ln));
            if (!end) break; /* incomplete last line */
            *end = 0;
            const char *tm = strstr(ln, "{\"time\":");
            if (tm == ln) {
                long long tv = atoll(ln + 8);
                if (pass == 0) { if (tv > c->emit_floor) c->emit_floor = tv; }
                else if (tv == c->emit_floor && c->n_floor < FLOOR_MAX) {
                    const char *s = strstr(ln, "\"session\":\"");
                    if (s && strlen(s + 11) >= 32) {
                        char hi[17], lo[17];
                        memcpy(hi, s + 11, 16); hi[16] = 0;
                        memcpy(lo, s + 27, 16); lo[16] = 0;
                        c->floor_sessions[c->n_floor][0] = strtoull(hi, NULL, 16);
                        c->floor_sessions[c->n_floor][1] = strtoull(lo, NULL, 16);
                        c->n_floor++;
                    }
                }
            }
            *end = '\n';
            ln = end + 1;
        }
    }
    free(buf);
}

static int already_written(const Ctx *c, const tb_decision *d) {
    if ((long long)d->time < c->emit_floor) return 1;
    if ((long long)d->time == c->emit_floor)
        for (unsigned i = 0; i < c->n_floor; i++)
            if (c->floor_sessions[i][0] == d->session[0] && c->floor_sessions[i][1] == d->session[1]) return 1;
    return 0;
}

static void handle_line(Ctx *c, const char *line, size_t len, uint64_t offset, const char *logname) {
    tb_decision d;
    if (tb_observe(c->t, c->format, line, len, &d) != 1) return;
    if (already_written(c, &d)) { c->suppressed++; return; }
    c->decisions++;
    const char *level = "none";
    if (!isnan(d.score) && d.score >= c->flag_thr) { level = "flag"; c->flagged++; }
    else if (!isnan(d.score) && d.score >= c->watch_thr) { level = "watch"; c->watched++; }
    fprintf(c->out, "{\"time\":%lld,\"start\":%lld,\"k\":%d,\"host\":\"", (long long)d.time,
            (long long)d.start, d.k);
    json_str(c->out, d.host_group);
    fprintf(c->out, "\",\"log\":\"");
    json_str(c->out, logname);
    fprintf(c->out, "\",\"offset\":%" PRIu64 ",\"session\":\"%016" PRIx64 "%016" PRIx64
                    "\",\"actor\":\"%016" PRIx64 "%016" PRIx64 "\",\"declared_bot\":%d,\"score\":%.6f,\"level\":\"%s\"}\n",
            offset, d.session[0], d.session[1], d.actor[0], d.actor[1], d.declared_bot ? 1 : 0, d.score, level);
    fflush(c->out);
    if (c->action && !strcmp(level, "flag")) write_action(c, line, len, &d);
}

/* Reads a source to its end (replay). Returns 0, or -1 when the source failed. */
static int read_all(Ctx *c, Src *s) {
    size_t cap = 1 << 16, len = 0;
    char *line = malloc(cap);
    if (!line) return -1;
    uint64_t pos = 0, line_start = 0;
    int ch;
    while (!g_stop && (ch = getc_unlocked(s->f)) != EOF) {
        pos++;
        if (ch != '\n') {
            if (len < MAX_LINE_BUF) {
                if (len + 1 >= cap) {
                    char *nl = realloc(line, cap * 2);
                    if (!nl) { free(line); return -1; }
                    line = nl; cap *= 2;
                }
                line[len++] = (char)ch;
            }
            continue;
        }
        handle_line(c, line, len, line_start, s->name);
        len = 0;
        line_start = pos;
    }
    free(line);
    return 0;
}

static int rotated_path(const char *log, int n, char *out, size_t cap) {
    struct stat st;
    snprintf(out, cap, "%s.%d", log, n);
    if (stat(out, &st) == 0 && S_ISREG(st.st_mode)) return 1;
    snprintf(out, cap, "%s.%d.gz", log, n);
    return stat(out, &st) == 0 && S_ISREG(st.st_mode);
}

static void print_stats(const tb *t, const Ctx *c, const char *what) {
    tb_stats s;
    tb_get_stats(t, &s);
    fprintf(stderr, "tinybotd: %s lines %" PRIu64 " unparsable %" PRIu64 " skipped %" PRIu64
            " decisions %llu flag %llu watch %llu | hosts %" PRIu64 " (unknown %" PRIu64 ") paths %"
            PRIu64 " buckets %" PRIu64 " open sessions %" PRIu64 " | evicted paths %" PRIu64
            " sessions %" PRIu64 " hosts %" PRIu64 " released %" PRIu64 " overflow lines %" PRIu64
            " alloc failures %" PRIu64 "\n", what, s.lines, s.bad_lines, s.skipped_lines,
            c->decisions, c->flagged, c->watched, s.host_groups, s.unknown_hosts, s.path_states,
            s.buckets, s.open_sessions, s.evicted, s.sessions_evicted, s.hosts_evicted,
            s.hosts_released, s.overflow_lines, s.alloc_failures);
    if (c->action)
        fprintf(stderr, "tinybotd: %s action log: lines %llu skipped %llu\n", what, c->action_lines, c->action_skipped);
    if (c->suppressed)
        fprintf(stderr, "tinybotd: %s suppressed %llu decisions already in the output file\n", what, c->suppressed);
}

static void usage(void) {
    fputs("usage: tinybotd --log FILE (--model-dir DIR | --model FILE) --path-table FILE --server-names FILE\n"
          "  (--model-dir: DIR/lgbm-E-k<k>.txt per k; --model FILE: one model file, k = 5 only)\n"
          "  [--format extended|timed] [--k N]... [--window-days 30] [--max-paths 3000]\n"
          "  [--max-unknown-hosts 256] [--max-sessions 200000]   (0 = unlimited)\n"
          "  [--flag-threshold 0.9579] [--watch-threshold 0.3754] [--threshold = --flag-threshold]\n"
          "  [--state FILE] [--state-interval SEC] [--stats-interval SEC] [--out FILE|-]\n"
          "  [--replay-rotated] [--follow] [--from-start]\n"
          "  [--action-log FILE (experimental: client IPs of flag decisions for fail2ban, mode 0600) [--action-max-age SEC]]\n"
          "  [--salt-file FILE (16 secret random bytes, created if missing) | --salt-seed N (tests only)]\n"
          "SIGHUP reopens --out (logrotate); SIGTERM/SIGINT save the state and exit.\n", stderr);
}

int main(int argc, char **argv) {
    const char *log = NULL, *model_dir = NULL, *model_file = NULL, *table = NULL, *names = NULL, *state = NULL, *outp = "-",
               *salt_file = NULL, *action_path = NULL;
    long action_max_age = 3600;
    int format = TB_FMT_EXTENDED, follow = 0, from_start = 0, replay = 0, state_interval = 300,
        stats_interval = 3600, k_given = 0;
    double flag_thr = DEFAULT_FLAG_THRESHOLD, watch_thr = DEFAULT_WATCH_THRESHOLD;
    unsigned long long seed = 20261123ULL;
    tb_config cfg;
    tb_config_default(&cfg);
    cfg.n_prefix = 0;
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
#define NEXT() (++i < argc ? argv[i] : (usage(), exit(2), (char *)0))
        if (!strcmp(a, "--log")) log = NEXT();
        else if (!strcmp(a, "--model-dir")) model_dir = NEXT();
        else if (!strcmp(a, "--model")) model_file = NEXT();
        else if (!strcmp(a, "--path-table")) table = NEXT();
        else if (!strcmp(a, "--server-names")) names = NEXT();
        else if (!strcmp(a, "--state")) state = NEXT();
        else if (!strcmp(a, "--out")) outp = NEXT();
        else if (!strcmp(a, "--action-log")) action_path = NEXT();
        else if (!strcmp(a, "--action-max-age")) action_max_age = atol(NEXT());
        else if (!strcmp(a, "--format")) {
            const char *f = NEXT();
            if (!strcmp(f, "extended")) format = TB_FMT_EXTENDED;
            else if (!strcmp(f, "timed")) format = TB_FMT_TIMED;
            else { usage(); return 2; }
        } else if (!strcmp(a, "--k")) {
            if (cfg.n_prefix >= TB_MAX_PREFIX) { usage(); return 2; }
            cfg.prefix[cfg.n_prefix++] = (uint32_t)atoi(NEXT());
            k_given = 1;
        } else if (!strcmp(a, "--window-days")) cfg.window_days = atoi(NEXT());
        else if (!strcmp(a, "--max-paths")) cfg.max_paths_per_host = (uint32_t)atoi(NEXT());
        else if (!strcmp(a, "--max-unknown-hosts")) cfg.max_unknown_hosts = (uint32_t)atoi(NEXT());
        else if (!strcmp(a, "--max-sessions")) cfg.max_sessions = (uint32_t)atoi(NEXT());
        else if (!strcmp(a, "--threshold") || !strcmp(a, "--flag-threshold")) flag_thr = atof(NEXT());
        else if (!strcmp(a, "--watch-threshold")) watch_thr = atof(NEXT());
        else if (!strcmp(a, "--state-interval")) state_interval = atoi(NEXT());
        else if (!strcmp(a, "--stats-interval")) stats_interval = atoi(NEXT());
        else if (!strcmp(a, "--salt-seed")) seed = strtoull(NEXT(), NULL, 10);
        else if (!strcmp(a, "--salt-file")) salt_file = NEXT();
        else if (!strcmp(a, "--replay-rotated")) replay = 1;
        else if (!strcmp(a, "--follow")) follow = 1;
        else if (!strcmp(a, "--from-start")) from_start = 1;
        else { usage(); return 2; }
    }
    if (!log || (!model_dir == !model_file) || !table || !names) { usage(); return 2; }
    if (!k_given) { cfg.n_prefix = 1; cfg.prefix[0] = 5; }
    if (model_file && (cfg.n_prefix != 1 || cfg.prefix[0] != 5)) {
        fputs("tinybotd: --model FILE serves k = 5 only; use --model-dir for other prefix lengths\n", stderr);
        return 2;
    }
    cfg.salt[0] = seed; cfg.salt[1] = seed ^ 0x5bd1e995ULL;
    if (salt_file && load_salt(salt_file, cfg.salt) != 0) return 1;
    tb *t = tb_new(&cfg);
    if (!t) { fputs("tinybotd: invalid configuration\n", stderr); return 2; }

    size_t n;
    char *txt = read_file(names, &n);
    if (!txt || tb_set_server_names(t, txt, n)) { fputs("tinybotd: bad server names\n", stderr); return 1; }
    free(txt);
    if (!(txt = read_file(table, &n)) || tb_load_path_table(t, txt, n)) { fputs("tinybotd: bad path table\n", stderr); return 1; }
    free(txt);
    for (uint32_t i = 0; i < cfg.n_prefix; i++) {
        char path[4096];
        if (model_file) snprintf(path, sizeof path, "%s", model_file);
        else snprintf(path, sizeof path, "%s/lgbm-E-k%u.txt", model_dir, cfg.prefix[i]);
        if (!(txt = read_file(path, &n)) || tb_load_model(t, (int)cfg.prefix[i], txt, n)) {
            fprintf(stderr, "tinybotd: cannot load model %s\n", path);
            return 1;
        }
        free(txt);
    }
    if (state && access(state, R_OK) == 0) {
        uint8_t *buf = (uint8_t *)read_file(state, &n);
        int lrc = buf ? tb_load_state(t, buf, n) : TB_E_NOMEM;
        free(buf);
        if (lrc != TB_OK) {
            /* older format, other seed or damaged: keep it aside and start empty (replay refills the
             * counters) instead of dying in a restart loop */
            char bad[4096];
            snprintf(bad, sizeof bad, "%s.bad", state);
            if (rename(state, bad) != 0) unlink(state);
            fprintf(stderr, "tinybotd: warning: cannot use state %s (code %d), moved to %s, starting empty\n", state, lrc, bad);
        } else {
            int64_t last;
            if (tb_last_time(t, &last)) tb_set_floor(t, last - 1); /* replay: lines before the state are skipped */
            fprintf(stderr, "tinybotd: state loaded from %s\n", state);
        }
    }

    static Ctx ctx_init; /* zeroed; holds the emit floor read from the end of an existing output file */
    if (strcmp(outp, "-")) load_emit_floor(&ctx_init, outp);
    FILE *out = strcmp(outp, "-") ? fopen(outp, "a") : stdout;
    if (!out) { fprintf(stderr, "tinybotd: cannot open %s\n", outp); return 1; }
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    sa.sa_handler = on_hup; /* SIGHUP: reopen the output file (logrotate) */
    sigaction(SIGHUP, &sa, NULL);

    FILE *action = NULL;
    if (action_path && !(action = open_action(action_path))) {
        fprintf(stderr, "tinybotd: cannot open action log %s: %s\n", action_path, strerror(errno));
        return 1;
    }
    Ctx ctx = ctx_init;
    ctx.t = t; ctx.out = out; ctx.format = format; ctx.flag_thr = flag_thr; ctx.watch_thr = watch_thr;
    ctx.action = action; ctx.action_max_age = action_max_age;
    int rc = 0;

    if (replay) { /* oldest rotated file first */
        char path[4096];
        for (int i = MAX_ROTATED; i >= 1 && !g_stop; i--) {
            if (!rotated_path(log, i, path, sizeof path)) continue;
            Src s;
            if (src_open(&s, path) != 0) { rc = 1; continue; }
            int r = read_all(&ctx, &s);
            if (src_close(&s) != 0 || r != 0) { fprintf(stderr, "tinybotd: error reading %s\n", path); rc = 1; }
            fprintf(stderr, "tinybotd: replayed %s\n", path);
        }
    }

    FILE *in = fopen(log, "rb");
    if (!in) { fprintf(stderr, "tinybotd: cannot open %s: %s\n", log, strerror(errno)); return 1; }
    struct stat st;
    fstat(fileno(in), &st);
    ino_t inode = st.st_ino;
    const char *logname = base_name(log);
    if (follow && !from_start && !replay) fseek(in, 0, SEEK_END);
    uint64_t pos = (uint64_t)ftell(in), line_start = pos;

    size_t cap = 1 << 16, len = 0;
    char *line = malloc(cap);
    if (!line) return 1;
    time_t last_save = time(NULL), last_stat = last_save, last_stats = last_save;
    while (!g_stop) {
        int c = getc_unlocked(in);
        if (c == EOF) {
            clearerr(in);
            if (!follow) break;
            nanosleep(&(struct timespec){0, 200000000L}, NULL);
            if (g_hup) {
                g_hup = 0;
                if (out != stdout) {
                    FILE *no = fopen(outp, "a");
                    if (no) { fclose(out); out = no; ctx.out = no; }
                    else fprintf(stderr, "tinybotd: cannot reopen %s\n", outp);
                }
                if (action) {
                    FILE *na = open_action(action_path);
                    if (na) { fclose(action); action = na; ctx.action = na; }
                    else fprintf(stderr, "tinybotd: cannot reopen %s\n", action_path);
                }
            }
            time_t now = time(NULL);
            struct stat cur;
            if (now != last_stat && stat(log, &cur) == 0) { /* rotation / truncation */
                last_stat = now;
                if (cur.st_ino != inode || (off_t)cur.st_size < ftello(in)) {
                    FILE *nf = fopen(log, "rb");
                    if (nf) {
                        /* drain what was written to the old file before the rename */
                        while ((c = getc_unlocked(in)) != EOF) {
                            pos++;
                            if (c != '\n') { if (len + 1 < cap) line[len++] = (char)c; continue; }
                            handle_line(&ctx, line, len, line_start, logname);
                            len = 0; line_start = pos;
                        }
                        fclose(in); in = nf; inode = cur.st_ino; len = 0; pos = line_start = 0;
                    }
                }
            }
            if (state && state_interval > 0 && now - last_save >= state_interval) {
                if (save_state(t, state) != 0) fputs("tinybotd: cannot save state\n", stderr);
                last_save = now;
            }
            if (stats_interval > 0 && now - last_stats >= stats_interval) {
                print_stats(t, &ctx, "stats"); last_stats = now;
            }
            continue;
        }
        pos++;
        if (c != '\n') {
            if (len < MAX_LINE_BUF) {
                if (len + 1 >= cap) {
                    char *nl = realloc(line, cap * 2);
                    if (!nl) { fputs("tinybotd: out of memory\n", stderr); rc = 1; break; }
                    line = nl; cap *= 2;
                }
                line[len++] = (char)c;
            }
            continue;
        }
        handle_line(&ctx, line, len, line_start, logname);
        len = 0;
        line_start = pos;
    }
    print_stats(t, &ctx, "final");
    if (state && save_state(t, state) != 0) { fprintf(stderr, "tinybotd: cannot save state\n"); rc = 1; }
    if (out != stdout) fclose(out);
    if (action) fclose(action);
    free(line);
    fclose(in);
    tb_free(t);
    return rc;
}
