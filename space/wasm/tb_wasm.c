/* Thin wrapper around libtinybot for the browser demo (WebAssembly, no imports). One global instance, k = 5,
 * extended log format. The library itself is unchanged: this file only exposes a few C functions to JavaScript. */
#include <stdlib.h>
#include <string.h>

#include "tinybot.h"

/* The WebAssembly libc scans the whole rest of the string on every strchr / strtok_r call, which makes parsing the
 * 1 MB model (about 5,900 lines) quadratic: more than a second. build.sh compiles libtinybot with
 * -Dstrchr=tw_strchr -Dstrtok_r=tw_strtok_r and these simple versions replace the two functions (same results). */
char *tw_strchr(const char *s, int c) {
    for (;; s++) {
        if (*s == (char)c) return (char *)s;
        if (!*s) return NULL;
    }
}

char *tw_strtok_r(char *s, const char *delim, char **save) {
    if (!s) s = *save;
    if (!s) return NULL;
    while (*s && tw_strchr(delim, *s)) s++;
    if (!*s) { *save = NULL; return NULL; }
    char *tok = s;
    while (*s && !tw_strchr(delim, *s)) s++;
    if (*s) { *s = 0; *save = s + 1; } else { *save = NULL; }
    return tok;
}

static tb *g_tb;
static tb_decision g_d;

int tw_init(const char *model, size_t ml, const char *table, size_t tl, const char *names, size_t nl) {
    if (g_tb) { tb_free(g_tb); g_tb = NULL; }
    tb_config c;
    tb_config_default(&c);
    c.n_prefix = 1;
    c.prefix[0] = 5;
    c.salt[0] = 0x1234567;  /* the demo never shows the actor hash, so the salt does not matter */
    c.salt[1] = 0x89abcdef;
    g_tb = tb_new(&c);
    if (!g_tb) return -1;
    int r;
    if ((r = tb_set_server_names(g_tb, names, nl)) < 0) return r;
    if ((r = tb_load_path_table(g_tb, table, tl)) < 0) return r;
    if ((r = tb_load_model(g_tb, 5, model, ml)) < 0) return r;
    return 0;
}

/* 1 = this line completed a decision (read it with tw_score() etc.), 0 = no decision, <0 = unparsable line */
int tw_observe(const char *line, size_t len) { return g_tb ? tb_observe(g_tb, TB_FMT_EXTENDED, line, len, &g_d) : -1; }
double tw_score(void) { return g_d.score; }
int tw_declared_bot(void) { return g_d.declared_bot; }
double tw_time(void) { return (double)g_d.time; }
const char *tw_host(void) { return g_d.host_group; }
void *tw_alloc(size_t n) { return malloc(n); }
void tw_free(void *p) { free(p); }
