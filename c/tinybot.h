/* libtinybot - streaming feature extractor and LightGBM scorer (no I/O).
 *
 * C port of stream/tinybot_stream.py (the specification). The library parses nginx access
 * log lines handed in by the caller, keeps per-session and per-host state, and emits one
 * decision (67 features + score) at the k-th request of a session.
 *
 * Contract:
 *  - no file or network I/O, no global state, no threads: one tb object = one stream; calls
 *    on one object must be serialised by the caller;
 *  - models, path table and server names are passed as text buffers at start-up;
 *  - lines must arrive in non-decreasing time order (small inversions are tolerated);
 *  - memory is bounded (paths per host, unknown host groups, open sessions) and an
 *    allocation failure never aborts: the object that could not be created is skipped,
 *    the failure is counted in tb_stats.alloc_failures and the stream continues.
 */
#ifndef TINYBOT_H
#define TINYBOT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TB_VERSION "1.3"
#define TB_NFEAT 67
#define TB_MAX_PREFIX 8
#define TB_GROUP_MAX 128

enum { TB_FMT_EXTENDED = 0, TB_FMT_TIMED = 1 };
enum {
    TB_OK = 0,
    TB_E_PARSE = -1,  /* line does not match the format / invalid field */
    TB_E_ARG = -2,
    TB_E_STATE = -3,
    TB_E_MODEL = -4,
    TB_E_TABLE = -5,
    TB_E_NOMEM = -6
};

#define TB_DEFAULT_MAX_PATHS_PER_HOST 3000
#define TB_DEFAULT_MAX_UNKNOWN_HOSTS 256
#define TB_DEFAULT_MAX_SESSIONS 200000

typedef struct tb tb;

typedef struct {
    int32_t window_days;          /* host-local window in UTC days; 0 = unlimited */
    uint32_t max_paths_per_host;  /* 0 = unlimited; default 3000 */
    uint32_t max_unknown_hosts;   /* host groups that are not server names; 0 = unlimited; default 256 */
    uint32_t max_sessions;        /* open sessions; 0 = unlimited; default 200000 */
    int32_t session_timeout;      /* seconds; 0 = 1800 */
    uint32_t n_prefix;            /* number of decision points (1..TB_MAX_PREFIX) */
    uint32_t prefix[TB_MAX_PREFIX]; /* request counts k, ascending, each in 2..64 */
    uint64_t salt[2];             /* identity hash seed: keep it SECRET in production (anyone who knows it
                                     can recover IPs from the actor hash by trying all IPv4 addresses) */
} tb_config;

typedef struct {
    uint64_t session[2];          /* identity hash of host+ip+user agent (not the raw values) */
    uint64_t actor[2];            /* salted hash of the IP only: groups the sessions of one source */
    int32_t k;
    int32_t declared_bot;         /* label only (never a feature): the user agent declares itself a bot:
                                     contains "bot", "crawl", "spider", "slurp" or "+http" (any case);
                                     not verified, a user agent can be forged */
    int64_t start;                /* epoch of the first request of the session */
    int64_t time;                 /* epoch of the k-th request */
    double score;                 /* P(bad); NaN when no model is loaded for this k */
    double features[TB_NFEAT];    /* NaN = missing (lpm_* when every prefix request is 444/429) */
    char host_group[TB_GROUP_MAX];/* truncated copy */
} tb_decision;

typedef struct {
    uint64_t lines, bad_lines, evicted;  /* evicted = paths evicted by max_paths_per_host */
    uint64_t host_groups, path_states, buckets, open_sessions;
    uint64_t sessions_evicted;  /* open sessions dropped by max_sessions */
    uint64_t hosts_evicted;     /* unknown host groups dropped (LRU, idle) for a new one */
    uint64_t hosts_released;    /* host groups released because no bucket is left in the window */
    uint64_t overflow_lines;    /* requests counted in the shared overflow group */
    uint64_t skipped_lines;     /* lines ignored by tb_set_floor */
    uint64_t alloc_failures;    /* failed allocations (the object was skipped) */
    uint64_t unknown_hosts;     /* unknown host groups with their own state now */
} tb_stats;

/* cfg with the default limits: window 30 days, session timeout 1800, k = 5, the three
 * memory limits above. The caller sets prefix lengths / salt as needed. */
void tb_config_default(tb_config *cfg);

tb *tb_new(const tb_config *cfg);
void tb_free(tb *t);

/* Start-up data (text buffers; the library does not read files). */
/* Server names (one per line): their host groups are never evicted. Call before observing. */
int tb_set_server_names(tb *t, const char *text, size_t len);
/* "# n_groups=N" + TSV: path\tgood\tbad (v1), or with "hash=sha256-64" in the header: 16 hex digits (first 8 bytes of
 * SHA-256 of the lower-cased path)\tgood\tbad (v2). A duplicate key makes the load fail (TB_E_TABLE). */
int tb_load_path_table(tb *t, const char *text, size_t len);
int tb_load_model(tb *t, int k, const char *text, size_t len); /* LightGBM text model */

/* Feed one log line (no trailing newline needed). Returns 1 and fills *out when this line
 * completes a decision, 0 when it does not, TB_E_PARSE for an unparsable line. */
int tb_observe(tb *t, int format, const char *line, size_t len, tb_decision *out);

/* Lines with time <= epoch are parsed and ignored (replay of an old log after a state was
 * loaded). tb_last_time returns 1 and the latest time seen, or 0 for an empty state. */
void tb_set_floor(tb *t, int64_t epoch);
int tb_last_time(const tb *t, int64_t *epoch);

/* Test hook: every n-th allocation of this object fails (0 = never). */
void tb_debug_fail_allocs(tb *t, uint32_t every);
int tb_debug_sha256(const void *data, size_t n, unsigned char out[32]); /* test vectors */

/* Score a feature vector with the model of prefix length k (NaN if none). */
double tb_score(const tb *t, int k, const double *features);

/* State serialisation. tb_save_state returns the number of bytes needed and writes them if
 * cap is large enough (call with buf == NULL to size); 0 = failure (out of memory). The
 * server names must be set before tb_load_state (host groups of the names are "known").
 * tb_load_state replaces the state of a tb created with the same configuration; on error
 * (TB_E_STATE / TB_E_NOMEM) the state is left empty. */
size_t tb_save_state(const tb *t, uint8_t *buf, size_t cap);
int tb_load_state(tb *t, const uint8_t *buf, size_t len);

void tb_get_stats(const tb *t, tb_stats *out);
const char *tb_feature_name(int index);

#ifdef __cplusplus
}
#endif
#endif
