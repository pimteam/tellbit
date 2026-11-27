#!/usr/bin/env python3
"""Reference streaming feature extractor + scorer for the Tiny Bot Behavior Detector.

This module is the specification for the C port. Pure standard library
(LightGBM only inside `load_lightgbm_scorers`). Everything below is a
line-by-line port of the offline pipeline; the golden test (golden_stream_v1.py)
checks it feature by feature against the offline databases.

Input: nginx access-log lines in the "extended" format (see c/README.md, "Log formats"):
  $host $remote_addr - $remote_user [$time_local] "$request" $status
  $body_bytes_sent "$http_referer" "$http_user_agent" rt=$request_time
  urt=$upstream_response_time
fed one by one in arrival order (time must be non-decreasing; small
inversions only blur the window / purge, never the per-session order).

Sessions: identity = host + IP + User-Agent, a new session after a gap of more
than 1800 s; a missing UA ("" or "-") makes every request its own session
(counted in the host-local counters, never scored: k >= 3).

Decision: at the k-th request of a session (k in `prefix_lengths`, default
(5,)) the 67 features of variant E (features v3: 54 v2/lpm features,
5 behaviour + 3 host-local features, 5 global path features) are computed from
the first k requests and, if a scorer is given, scored.

Host-local counters (the `dp` definition of online-sim v1): for each prefix
path, the number of OTHER sessions of the same host group that requested the
path strictly before the k-th request of this session (the own session is
subtracted exactly like offline). v2 keeps them in daily buckets: per
(host group, path) at most `window_days` (default 30; None = unlimited) buckets
of "sessions that touched the path first on that UTC day"; whole buckets expire
when the day changes. `max_paths_per_host` bounds the number of paths per host
group (evict single-session paths first, then the oldest; default 3000).
v3 bounds the rest of the memory too: host groups of the server names are never
evicted, other ("unknown") host groups get their own state up to
`max_unknown_hosts` (default 256; at the limit an unknown group idle for more
than the session timeout is evicted least-recently-used first, otherwise the
request is counted in one shared OVERFLOW_GROUP), a host group with no bucket
left in the window is released, and `max_sessions` (default 200000) evicts the
least recently active open session. The state (open sessions + path states)
serialises to JSON (`dump_state` / `load_state`, version 3); identities are
only kept as salted BLAKE2b digests.

Global path features come from the shipped path table (key = first 8 bytes of SHA-256 of the
lower-cased path, `path_key`; the v1 file with path strings is hashed at load, the v2 file holds
only the hashes; path -> number of
training host groups where good / bad sessions requested it in their first 10
requests, out of `n_groups`); a path missing from the table counts 0 / 0.
"""

import gzip
import hashlib
import json
import math
import re
import time
from collections import OrderedDict, deque

SESSION_TIMEOUT = 1800
HOST_GROUP_PREFIX = "www."
LOCAL_POLICY_STATUSES = (444, 429)

LINE_RE = re.compile(
    r'^(\S+) (\S+) (\S+) (\S+) '
    r'\[([^\]]+)\] '
    r'"([^"]*)" '
    r'(\d{3}) (\d+) '
    r'"([^"]*)" '
    r'"([^"]*)" '
    r'rt=(\S+) urt=(\S+)$'
)
_COMBINED = (r'(\S+) (\S+) (\S+) \[([^\]]+)\] "([^"]*)" (\d{1,3}) (\d+) '
             r'"([^"]*)" "([^"]*)"')
TIMED_RE = re.compile(  # importer v7 "timed" format
    r"^" + _COMBINED +
    r' host=(\S*) url="[^"]*" rt=(\S+) urt=(.*?) uht=.*? uct=.*? upstream="[^"]*"$')
URT_RE = re.compile(r"^(?:-|\d+(?:\.\d+)?)(?:\s*[,:]\s*(?:-|\d+(?:\.\d+)?))*$")
# What nginx can write for $request_time / $upstream_response_time (stricter than float():
# no underscores, no whitespace, no inf/nan, no hex, no sign other than a leading '+').
FLOAT_RE = re.compile(r"^\+?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?$")
TIME_RE = re.compile(r'^(\d{2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})$')
MONTHS = {m: i + 1 for i, m in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"))}
STANDARD_METHODS = {"GET", "POST", "HEAD", "PUT", "DELETE", "PATCH", "OPTIONS", "CONNECT", "TRACE"}

# ---- path helpers (copied from build_labels_v4.py; equality tested on every DB path) ----
LOGIN_SUFFIXES = ("/wp-login.php", "/xmlrpc.php", "/login/", "/login")
STATIC_EXT = (".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp",
              ".ico", ".woff", ".woff2", ".ttf", ".eot", ".avif")
BENIGN_404_EXACT = {
    "/favicon.ico", "/favicon.png", "/apple-touch-icon.png",
    "/apple-touch-icon-precomposed.png", "/ads.txt", "/app-ads.txt",
    "/sitemap_index.xml", "/sitemap.xml", "/robots.txt",
}
BENIGN_404_PREFIXES = ("/.well-known/",)
BENIGN_404_SUFFIXES = (".map",)
SENSITIVE_SUBSTRINGS = (
    "/.env", "/.git/", "/.git", "wp-config", "phpmyadmin", "/.aws/", "/cgi-bin/",
    "phpunit", "/actuator", "/server-status", ".ds_store", "phpinfo",
    "/wp-admin/setup-config.php", "/wp-admin/install.php",
    "/shell", "webshell", "/cmd.php", "/up.php",
    "/administrator/", "/user/login", "/owa/", "/ecp/", "/remote/login",
    "/boaform", "/hnap1", "/telescope", "/solr/",
    "/secrets.", "/secret.", "/secrets/", "credentials.", "/credentials/", "serviceaccount",
    "gcp-key", "/key.json", "firebase.json",
    "dockerfile", "docker-compose", "railway.toml", "vercel.json", "turbo.json",
    "/.ssh", "id_rsa", "/.pgpass", "/.npmrc", "/.htpasswd", "debug.log",
    "/wp-json/wp/v2/users", "author-sitemap", "wp-sitemap-users", "/readme.html",
    "../", "%2e%2e", "/proc/self", "/etc/passwd", "tfstate", "service-account",
    "firebase", "google-services", "/auth.json", "laravel",
)
SENSITIVE_SUFFIXES = (".yml", ".yaml", ".toml", ".pem", ".key", ".ini")
NON_PROBE_SUFFIXES = STATIC_EXT + (
    ".map", ".bmp", ".tif", ".tiff", ".heic", ".pdf", ".mp3", ".mp4", ".m4a",
    ".mov", ".webm", ".wav", ".ogg", ".doc", ".docx", ".xls", ".xlsx", ".ppt",
    ".pptx", ".csv",
)
BACKUP_SUFFIXES = (".sql", ".zip", ".tar", ".tar.gz", ".tgz", ".bak", ".old", ".swp")
WP_ASSET_PREFIXES = ("/wp-content/", "/wp-includes/")
HTML_EXCLUDED_PREFIXES = ("/wp-json", "/wp-admin/admin-ajax.php", "/xmlrpc.php",
                          "/wp-cron.php", "/wp-content/", "/wp-includes/")


def is_benign_404(path):
    return (path in BENIGN_404_EXACT or path.startswith(BENIGN_404_PREFIXES)
            or path.endswith(BENIGN_404_SUFFIXES) or "apple-touch-icon" in path)


def is_wp_asset(path):
    return path.startswith(WP_ASSET_PREFIXES) and path.endswith(NON_PROBE_SUFFIXES)


def is_sensitive(path):
    if path.endswith(NON_PROBE_SUFFIXES):
        return False
    if any(s in path for s in SENSITIVE_SUBSTRINGS):
        return True
    if path.endswith(SENSITIVE_SUFFIXES):
        return True
    return path.endswith(BACKUP_SUFFIXES) and not path.startswith("/wp-content/uploads/")


def path_kind(p):
    if not p:
        return "none"
    last = p.rsplit("/", 1)[-1]
    if p.endswith(".php"):
        return "php"
    if p.endswith(NON_PROBE_SUFFIXES):
        return "static"
    if "." not in last:
        return "noext"
    return "other_ext"


def is_html_page(method, p):
    if method != "GET" or not p:
        return False
    if p.startswith(HTML_EXCLUDED_PREFIXES) or "/feed" in p or "sitemap" in p:
        return False
    if p == "/robots.txt":
        return False
    return path_kind(p) in ("noext", "php") or p.endswith((".html", ".htm"))


def host_group(host):
    h = host.lower().split(":", 1)[0]
    return h[4:] if h.startswith(HOST_GROUP_PREFIX) else h


# ---- feature names (order = the columns of the E model) ----
V2_NAMES = (
    "m_get", "m_post", "m_head", "m_other",
    "s_2xx", "s_3xx", "s_404", "s_4xx_other", "s_5xx", "s_local_policy", "s_other",
    "p_php", "p_static", "p_noext", "p_other_ext", "p_none",
    "c_wp_login", "c_login_post", "c_xmlrpc", "c_wp_admin", "c_wp_json",
    "c_admin_ajax", "c_robots", "c_root", "c_feed", "c_sitemap",
    "c_sensitive", "c_php_404", "c_nonbenign_404", "c_wp_asset_404",
    "first_root", "first_static", "first_post", "first_status_class",
    "depth_mean", "depth_max", "len_mean", "len_max",
    "distinct_paths_ratio", "repeat_consecutive",
    "gap_min", "gap_mean", "gap_max", "span", "zero_gaps",
    "rt_mean", "rt_max", "bytes_log_mean", "bytes_log_max",
    "t_http_valid", "t_malformed", "t_tls", "t_other_type",
    "host_known", "host_is_default",
)
LPM_REPLACES = {
    "s_2xx": "lpm_s_2xx", "s_3xx": "lpm_s_3xx", "s_404": "lpm_s_404",
    "s_4xx_other": "lpm_s_4xx_other", "s_5xx": "lpm_s_5xx", "s_other": "lpm_s_other",
    "s_local_policy": None, "first_status_class": "lpm_first_status_class",
    "rt_mean": "lpm_rt_mean", "rt_max": "lpm_rt_max",
    "bytes_log_mean": "lpm_bytes_log_mean", "bytes_log_max": "lpm_bytes_log_max",
}
NEW_NAMES = ("repeat_same_second", "html_share", "no_html", "static_before_html",
             "first_html_pos", "h_sessions_min", "h_sessions_mean", "h_single_share")
G_NAMES = ("g_good_min", "g_good_mean", "g_bad_max", "g_bad_mean", "g_unseen_share")
FEATURE_NAMES_E = tuple(
    [LPM_REPLACES.get(n, n) for n in V2_NAMES if LPM_REPLACES.get(n, n) is not None]
    + list(NEW_NAMES) + list(G_NAMES))
assert len(FEATURE_NAMES_E) == 67


# ---- parsing ----
def _days_from_civil(y, m, d):
    y -= m <= 2
    era = (y if y >= 0 else y - 399) // 400
    yoe = y - era * 400
    doy = (153 * (m + (-3 if m > 2 else 9)) + 2) // 5 + d - 1
    doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    return era * 146097 + doe - 719468


def parse_time(text):
    """'%d/%b/%Y:%H:%M:%S %z' -> epoch seconds, or None when invalid."""
    m = TIME_RE.match(text)
    if not m or m.group(2) not in MONTHS:
        return None
    day, mon, year = int(m.group(1)), MONTHS[m.group(2)], int(m.group(3))
    hh, mi, ss = int(m.group(4)), int(m.group(5)), int(m.group(6))
    tzh, tzm = int(m.group(8)), int(m.group(9))
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    dim = (31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)[mon - 1]
    if not (1 <= year <= 9999 and 1 <= day <= dim and hh < 24 and mi < 60 and ss < 60):
        return None
    if tzh > 23 or tzm > 59:
        return None
    offset = (tzh * 3600 + tzm * 60) * (1 if m.group(7) == "+" else -1)
    return _days_from_civil(year, mon, day) * 86400 + hh * 3600 + mi * 60 + ss - offset


def classify_request(request):
    if not request:
        return "empty_request", None, None, None
    if request.startswith(r"\x16\x03"):
        return "tls_probe", None, None, None
    if "admin.$cmd" in request:
        return "other_protocol_probe", None, None, None
    parts = request.split(" ", 2)
    if len(parts) != 3 or not all(parts):
        return "malformed_request", None, None, None
    method, target, protocol = parts
    if not protocol.startswith("HTTP/"):
        return "malformed_request", method, target, protocol
    if method == "PRI" and target == "*" and protocol == "HTTP/2.0":
        return "http2_preface", method, target, protocol
    if method not in STANDARD_METHODS:
        return "http_unusual_method", method, target, protocol
    return "http_valid", method, target, protocol


def strip_query_and_fragment(target):
    if target is None:
        return None
    return target.split("#", 1)[0].split("?", 1)[0]


def parse_line(line, fmt="extended"):
    """Parsed record or None (unparsable / invalid line, like the importer's rejects).

    fmt: "extended" (parser_core.LINE_RE, importer v6 semantics) or "timed" (importer v7).
    Record = (host, ip, user_agent, time_epoch, method, path, status, rt, bytes, rtype).
    """
    line = line.rstrip("\n")
    if fmt == "timed":
        m = TIMED_RE.match(line)
        if not m:
            return None
        (ip, _ident, _user, stamp, request, status_text, bytes_text,
         _referer, user_agent, host, rt_text, urt_text) = m.groups()
        if not URT_RE.match(urt_text):
            return None
        urt_text = "-"  # validated by URT_RE (several values allowed); not a feature
    else:
        m = LINE_RE.match(line)
        if not m:
            return None
        (host, ip, _ident, _user, stamp, request, status_text, bytes_text,
         _referer, user_agent, rt_text, urt_text) = m.groups()
    t = parse_time(stamp)
    if t is None:
        return None
    if not FLOAT_RE.match(rt_text) or (urt_text != "-" and not FLOAT_RE.match(urt_text)):
        return None
    try:
        rt = float(rt_text)
        if urt_text != "-":
            urt = float(urt_text)
            if not math.isfinite(urt) or urt < 0:
                return None
        status, size = int(status_text), int(bytes_text)
    except (ValueError, OverflowError):
        return None
    if not math.isfinite(rt) or rt < 0 or not host:
        return None
    rtype, method, target, _protocol = classify_request(request)
    return (host, ip, user_agent, t, method, strip_query_and_fragment(target),
            status, rt, size, rtype)


# ---- feature computation (ports of compute_features / behaviour / lpm / host / global) ----
def v2_features(rows):
    """rows: (time, method, path, status, rt, bytes, rtype, host_known, host_is_default)."""
    k = len(rows)
    f = dict.fromkeys(V2_NAMES, 0.0)
    paths, previous_path = [], None
    depths, lengths, rts, byte_logs = [], [], [], []
    for t, method, path, status, rt, size, rtype, _, _ in rows:
        p = (path or "").lower()
        paths.append(p)
        if method == "GET":
            f["m_get"] += 1
        elif method == "POST":
            f["m_post"] += 1
        elif method == "HEAD":
            f["m_head"] += 1
        else:
            f["m_other"] += 1
        if status in LOCAL_POLICY_STATUSES:
            f["s_local_policy"] += 1
        elif 200 <= status < 300:
            f["s_2xx"] += 1
        elif 300 <= status < 400:
            f["s_3xx"] += 1
        elif status == 404:
            f["s_404"] += 1
        elif 400 <= status < 500:
            f["s_4xx_other"] += 1
        elif 500 <= status < 600:
            f["s_5xx"] += 1
        else:
            f["s_other"] += 1
        f["p_" + path_kind(p)] += 1
        if p.endswith("/wp-login.php") or p.endswith("/login/") or p.endswith("/login"):
            f["c_wp_login"] += 1
        if method == "POST" and p.endswith(LOGIN_SUFFIXES):
            f["c_login_post"] += 1
        if p.endswith("/xmlrpc.php"):
            f["c_xmlrpc"] += 1
        if p.startswith("/wp-admin"):
            f["c_wp_admin"] += 1
        if p.startswith("/wp-json"):
            f["c_wp_json"] += 1
        if p.endswith("/admin-ajax.php"):
            f["c_admin_ajax"] += 1
        if p == "/robots.txt":
            f["c_robots"] += 1
        if p == "/":
            f["c_root"] += 1
        if "/feed" in p:
            f["c_feed"] += 1
        if "sitemap" in p:
            f["c_sitemap"] += 1
        if p and is_sensitive(p):
            f["c_sensitive"] += 1
        if status == 404 and not is_benign_404(p):
            if is_wp_asset(p):
                f["c_wp_asset_404"] += 1
            else:
                f["c_nonbenign_404"] += 1
                if p.endswith(".php"):
                    f["c_php_404"] += 1
        if p and p == previous_path:
            f["repeat_consecutive"] += 1
        previous_path = p
        if p:
            depths.append(p.count("/"))
            lengths.append(len(p))
        rts.append(rt)
        byte_logs.append(math.log1p(size))
        if rtype == "http_valid":
            f["t_http_valid"] += 1
        elif rtype == "malformed_request":
            f["t_malformed"] += 1
        elif rtype == "tls_probe":
            f["t_tls"] += 1
        else:
            f["t_other_type"] += 1
    for name in ("m_get", "m_post", "m_head", "m_other",
                 "s_2xx", "s_3xx", "s_404", "s_4xx_other", "s_5xx", "s_local_policy", "s_other",
                 "p_php", "p_static", "p_noext", "p_other_ext", "p_none",
                 "t_http_valid", "t_malformed", "t_tls", "t_other_type"):
        f[name] /= k
    first = rows[0]
    first_path = (first[2] or "").lower()
    f["first_root"] = float(first_path == "/")
    f["first_static"] = float(path_kind(first_path) == "static")
    f["first_post"] = float(first[1] == "POST")
    f["first_status_class"] = float(first[3] // 100)
    f["depth_mean"] = sum(depths) / len(depths) if depths else 0.0
    f["depth_max"] = float(max(depths)) if depths else 0.0
    f["len_mean"] = sum(lengths) / len(lengths) if lengths else 0.0
    f["len_max"] = float(max(lengths)) if lengths else 0.0
    f["distinct_paths_ratio"] = len(set(paths)) / k
    times = [r[0] for r in rows]
    gaps = [b - a for a, b in zip(times, times[1:])]
    f["gap_min"] = float(min(gaps))
    f["gap_mean"] = sum(gaps) / len(gaps)
    f["gap_max"] = float(max(gaps))
    f["span"] = float(times[-1] - times[0])
    f["zero_gaps"] = float(sum(1 for g in gaps if g == 0))
    f["rt_mean"] = sum(rts) / k
    f["rt_max"] = max(rts)
    f["bytes_log_mean"] = sum(byte_logs) / k
    f["bytes_log_max"] = max(byte_logs)
    f["host_known"] = float(first[7])
    f["host_is_default"] = float(first[8])
    return f


def lpm_features(rows):
    """Status/size/rt features with 444/429 requests treated as unknown (None when none known)."""
    names = ("lpm_s_2xx", "lpm_s_3xx", "lpm_s_404", "lpm_s_4xx_other", "lpm_s_5xx", "lpm_s_other",
             "lpm_first_status_class", "lpm_rt_mean", "lpm_rt_max",
             "lpm_bytes_log_mean", "lpm_bytes_log_max")
    known = [r for r in rows if r[3] not in LOCAL_POLICY_STATUSES]
    f = dict.fromkeys(names, None)
    if not known:
        return f
    n = len(known)
    counts = dict.fromkeys(("2xx", "3xx", "404", "4xx_other", "5xx", "other"), 0)
    for r in known:
        s = r[3]
        if 200 <= s < 300:
            counts["2xx"] += 1
        elif 300 <= s < 400:
            counts["3xx"] += 1
        elif s == 404:
            counts["404"] += 1
        elif 400 <= s < 500:
            counts["4xx_other"] += 1
        elif 500 <= s < 600:
            counts["5xx"] += 1
        else:
            counts["other"] += 1
    for name, c in counts.items():
        f["lpm_s_" + name] = c / n
    f["lpm_first_status_class"] = float(known[0][3] // 100)
    rts = [r[4] for r in known]
    byte_logs = [math.log1p(r[5]) for r in known]
    f["lpm_rt_mean"] = sum(rts) / n
    f["lpm_rt_max"] = max(rts)
    f["lpm_bytes_log_mean"] = sum(byte_logs) / n
    f["lpm_bytes_log_max"] = max(byte_logs)
    return f


def behaviour_features(rows):
    k = len(rows)
    paths = [(r[2] or "").lower() for r in rows]
    repeat = 0
    for prev, cur, p_prev, p_cur in zip(rows, rows[1:], paths, paths[1:]):
        if cur[0] == prev[0] and cur[1] == prev[1] and p_cur == p_prev:
            repeat += 1
    html = [is_html_page(r[1], p) for r, p in zip(rows, paths)]
    first_html = html.index(True) if any(html) else k
    static_before = sum(1 for p in paths[:first_html] if path_kind(p) == "static")
    return {"repeat_same_second": float(repeat), "html_share": sum(html) / k,
            "no_html": float(not any(html)), "static_before_html": float(static_before),
            "first_html_pos": float(first_html)}


def host_support_features(others):
    if min(others) < 0:
        raise RuntimeError("negative host-local support")
    logs = [math.log1p(o) for o in others]
    return {"h_sessions_min": min(logs), "h_sessions_mean": sum(logs) / len(logs),
            "h_single_share": sum(1 for o in others if o == 0) / len(others)}


def path_key(path):
    """Key of the shipped path table: first 8 bytes of SHA-256(lower-cased path, UTF-8) as an unsigned
    64-bit integer (big-endian). The path has no query string or fragment."""
    return int.from_bytes(hashlib.sha256(path.lower().encode("utf-8", "surrogateescape")).digest()[:8], "big")


def hash_table(table):
    """Path-keyed table -> key-keyed table; a key collision between two different paths is an error."""
    out = {}
    for p, pair in table.items():
        k = path_key(p)
        if k in out:
            raise ValueError("path table: key collision / duplicate (hash=sha256-64)")
        out[k] = pair
    return out


def global_features(paths, table, n_groups):
    """`table` maps path_key(path) -> (good_groups, bad_groups)."""
    zero = (0, 0)
    pairs = [table.get(path_key(p), zero) for p in paths]
    g = [c[0] / n_groups for c in pairs]
    b = [c[1] / n_groups for c in pairs]
    n = len(paths)
    return {"g_good_min": min(g), "g_good_mean": sum(g) / n, "g_bad_max": max(b),
            "g_bad_mean": sum(b) / n,
            "g_unseen_share": sum(1 for gv, bv in zip(g, b) if gv == 0 and bv == 0) / n}


def e_vector(rows, others, table, n_groups):
    """The 67 E features (list of float / None) for the prefix rows."""
    f = v2_features(rows)
    f.update(lpm_features(rows))
    f.update(behaviour_features(rows))
    f.update(host_support_features(others))
    f.update(global_features([(r[2] or "").lower() for r in rows], table, n_groups))
    return [f[n] for n in FEATURE_NAMES_E]


# ---- the streaming state machine ----
DAY = 86400
# Storage key of the shared group that takes the requests of unknown hosts when the table of
# unknown host groups is full. It contains a space: a log host field (\S+) can never equal it.
OVERFLOW_GROUP = "overflow group"
DEFAULT_MAX_PATHS_PER_HOST = 3000
DEFAULT_MAX_UNKNOWN_HOSTS = 256
DEFAULT_MAX_SESSIONS = 200_000


class Session:
    __slots__ = ("digest", "start", "last", "n", "host", "group", "host_known",
                 "host_is_default", "rows", "paths")


class PathState:
    """Host-local support of one path: sessions that touched it, in daily buckets."""
    __slots__ = ("total", "buckets")

    def __init__(self, buckets):
        self.total = 0
        self.buckets = buckets  # deque of [day, count]; None when the window is unlimited


class HostState:
    """Paths of one host group. `singles` / `others` are recency queues (oldest first):
    singles = paths with exactly one session in the window, others = the rest."""
    __slots__ = ("paths", "singles", "others", "touch")

    def __init__(self):
        self.touch = 0  # stream time of the last request that used this group
        self.paths = {}
        self.singles = OrderedDict()
        self.others = OrderedDict()


class Decision:
    __slots__ = ("session", "k", "host_group", "start", "time", "features", "score")

    def __init__(self, session, k, group, start, t, features, score):
        self.session, self.k, self.host_group = session, k, group
        self.start, self.time, self.features, self.score = start, t, features, score


class Extractor:
    """Streaming extractor (v3: bounded memory).

    window_days: host-local counters live in daily buckets (UTC days); a session is counted
        once, at its first request of a path, in the bucket of that day; a bucket older than
        `window_days` days (day < today - window_days + 1) is dropped when the day changes.
        None = unlimited (no buckets, totals only; used by the golden test).
    max_paths_per_host: None = unlimited. When a NEW path would exceed the limit, one path of
        that host group is evicted first: the oldest path with a single session (queue order
        of last touch / entry), otherwise the oldest path (last touch). An evicted path
        forgets its sessions (a later session starts a new count).
    max_unknown_hosts: host groups of the server names are never evicted. Other ("unknown")
        host groups get their own state, at most this many at a time (None = unlimited). A new
        unknown group at the limit evicts the least recently used unknown group if that one has
        been idle for more than the session timeout; otherwise the request is counted in the
        single shared OVERFLOW_GROUP. A group whose paths have all left the window is released.
    max_sessions: at most this many open sessions (None = unlimited); a new session at the
        limit evicts the least recently active one.
    skip_until: lines with time <= this epoch are parsed and ignored (replay after a state).
    """

    def __init__(self, server_names, path_table, n_groups, prefix_lengths=(5,), window_days=30,
                 scorers=None, identity_salt=b"tinybot", session_timeout=SESSION_TIMEOUT,
                 max_paths_per_host=DEFAULT_MAX_PATHS_PER_HOST,
                 max_unknown_hosts=DEFAULT_MAX_UNKNOWN_HOSTS, max_sessions=DEFAULT_MAX_SESSIONS):
        if window_days is not None and window_days < 1:
            raise ValueError("window_days must be >= 1")
        for name, v in (("max_paths_per_host", max_paths_per_host),
                        ("max_unknown_hosts", max_unknown_hosts), ("max_sessions", max_sessions)):
            if v is not None and v < 1:
                raise ValueError(f"{name} must be >= 1")
        self.server_names = frozenset(server_names)
        self.known_groups = frozenset(host_group(n) for n in server_names)
        self.max_unknown = max_unknown_hosts
        self.max_sessions = max_sessions
        self.table = (hash_table(path_table) if path_table and isinstance(next(iter(path_table)), str)
                      else path_table)
        self.n_groups = n_groups
        self.ks = tuple(sorted(prefix_lengths))
        self.max_k = self.ks[-1]
        self.window_days = window_days
        self.max_paths = max_paths_per_host
        self.scorers = scorers or {}
        self.salt = identity_salt
        self.timeout = session_timeout
        self.sessions = OrderedDict()  # digest -> Session (open sessions), least recently active first
        self.hosts = {}  # storage key (host group or OVERFLOW_GROUP) -> HostState
        self.unknown = OrderedDict()  # unknown groups with own state, least recently used first
        self.skip_until = None
        self.sessions_evicted = self.hosts_evicted = self.hosts_released = 0
        self.overflow_lines = self.skipped_lines = 0
        self.day = None  # latest UTC day seen
        self.now = None
        self.lines = self.bad_lines = self.evicted = 0
        self._purged_at = None

    def identity_digest(self, host, ip, ua):
        h = hashlib.blake2b(self.salt + b"\0" + host.encode() + b"\0" + ip.encode() + b"\0"
                            + ua.encode(), digest_size=16)
        return h.hexdigest()

    def feed(self, line, fmt="extended"):
        """Process one log line; returns the (usually empty) list of Decisions."""
        self.lines += 1
        rec = parse_line(line, fmt)
        if rec is None:
            self.bad_lines += 1
            return []
        return self.feed_record(rec)

    def feed_record(self, rec):
        host, ip, ua, t, method, path, status, rt, size, rtype = rec
        if self.skip_until is not None and t <= self.skip_until:
            self.skipped_lines += 1
            return []
        self._advance(t)
        group = host_group(host)
        key = self._resolve(group)
        p = (path or "").lower()
        row = (t, method, path, status, rt, size, rtype, int(host in self.server_names),
               int(host == "_"))
        if ua in ("", "-"):  # singleton session: counts for the host, never scored
            self._register(key, p, t)
            return []
        digest = self.identity_digest(host, ip, ua)
        s = self.sessions.get(digest)
        if s is None or t - s.last > self.timeout:
            if s is not None:
                del self.sessions[digest]
            if self.max_sessions is not None and len(self.sessions) >= self.max_sessions:
                self.sessions.popitem(last=False)
                self.sessions_evicted += 1
            s = Session()
            s.digest, s.start, s.n, s.host, s.group = digest, t, 0, host, group
            s.host_known, s.host_is_default = row[7], row[8]
            s.rows, s.paths = [], set()
            self.sessions[digest] = s
        else:
            self.sessions.move_to_end(digest)
        s.last = t
        s.n += 1
        if s.n <= self.max_k:
            s.rows.append(row)
        out = []
        if s.n in self.ks:
            out.append(self._decide(s, t, key))
        if p not in s.paths:  # own first request of the path, after the decision
            s.paths.add(p)
            self._register(key, p, t)
        return out

    def _resolve(self, group):
        """Storage key of the host group of the current request (creates its state)."""
        host = self.hosts.get(group)
        if group in self.known_groups:
            if host is None:
                host = self.hosts[group] = HostState()
            return group
        if host is not None:
            host.touch = self.now
            self.unknown.move_to_end(group)
            return group
        if self.max_unknown is not None and len(self.unknown) >= self.max_unknown:
            victim = next(iter(self.unknown))
            if self.now - self.hosts[victim].touch > self.timeout:
                del self.hosts[victim]
                del self.unknown[victim]
                self.hosts_evicted += 1
            else:
                self.overflow_lines += 1
                host = self.hosts.get(OVERFLOW_GROUP)
                if host is None:
                    host = self.hosts[OVERFLOW_GROUP] = HostState()
                host.touch = self.now
                return OVERFLOW_GROUP
        host = self.hosts[group] = HostState()
        host.touch = self.now
        self.unknown[group] = None
        return group

    def _decide(self, s, t, key):
        rows = s.rows[:s.n]
        host = self.hosts.get(key)
        others = []
        for r in rows:
            p = (r[2] or "").lower()
            ps = host.paths.get(p) if host else None
            c = (ps.total if ps else 0) - (1 if p in s.paths else 0)
            others.append(c if c > 0 else 0)  # own contribution may have been evicted
        feats = e_vector(rows, others, self.table, self.n_groups)
        scorer = self.scorers.get(s.n)
        score = scorer(feats) if scorer else None
        return Decision(s.digest, s.n, s.group, s.start, t, feats, score)

    def _register(self, group, p, t):
        """A session touches path p of a host group for the first time."""
        host = self.hosts.get(group)
        if host is None:
            host = self.hosts[group] = HostState()
        day = t // DAY
        ps = host.paths.get(p)
        if ps is None:
            if self.max_paths is not None and len(host.paths) >= self.max_paths:
                victim = next(iter(host.singles)) if host.singles else next(iter(host.others))
                (host.singles if victim in host.singles else host.others).pop(victim)
                del host.paths[victim]
                self.evicted += 1
            ps = host.paths[p] = PathState(None if self.window_days is None else deque())
            host.singles[p] = None
        else:
            if p in host.singles:
                del host.singles[p]
                host.others[p] = None
            else:
                host.others.move_to_end(p)
        ps.total += 1
        if ps.buckets is not None:
            if ps.buckets and ps.buckets[-1][0] >= day:  # same day (or a late line)
                ps.buckets[-1][1] += 1
            else:
                ps.buckets.append([day, 1])

    def _advance(self, t):
        if self.now is None or t > self.now:
            self.now = t
        day = t // DAY
        if self.day is None:
            self.day = day
        elif day > self.day:
            self.day = day
            if self.window_days is not None:
                self._expire()
        if self._purged_at is None or self.now - self._purged_at >= 300:
            self._purged_at = self.now
            cutoff = self.now - self.timeout
            for d in [d for d, s in self.sessions.items() if s.last < cutoff]:
                del self.sessions[d]

    def _expire(self):
        """Drop buckets older than the window; remove empty paths, demote paths to singles."""
        first_day = self.day - self.window_days + 1
        for group, host in list(self.hosts.items()):
            for p in list(host.paths):
                ps = host.paths[p]
                b = ps.buckets
                if not b or b[0][0] >= first_day:
                    continue
                while b and b[0][0] < first_day:
                    ps.total -= b.popleft()[1]
                if ps.total == 0:
                    del host.paths[p]
                    (host.singles if p in host.singles else host.others).pop(p)
                elif ps.total == 1 and p in host.others:
                    del host.others[p]
                    host.singles[p] = None
            if not host.paths:  # every bucket left the window: release the group
                del self.hosts[group]
                self.unknown.pop(group, None)
                self.hosts_released += 1

    def memory_units(self):
        """(host groups, path states, buckets, open sessions) - a size indicator of the state."""
        paths = buckets = 0
        for host in self.hosts.values():
            paths += len(host.paths)
            if self.window_days is not None:
                buckets += sum(len(ps.buckets) for ps in host.paths.values())
        return len(self.hosts), paths, buckets, len(self.sessions)

    # ---- state serialisation ----
    def state(self):
        return {
            "version": 3, "prefix_lengths": list(self.ks), "window_days": self.window_days,
            "max_paths_per_host": self.max_paths, "max_unknown_hosts": self.max_unknown,
            "max_sessions": self.max_sessions, "timeout": self.timeout,
            "n_groups": self.n_groups, "salt_check": hashlib.sha256(self.salt).hexdigest()[:16],
            "now": self.now, "day": self.day, "purged_at": self._purged_at,
            "lines": self.lines, "bad_lines": self.bad_lines, "evicted": self.evicted,
            "sessions_evicted": self.sessions_evicted, "hosts_evicted": self.hosts_evicted,
            "hosts_released": self.hosts_released, "overflow_lines": self.overflow_lines,
            "skipped_lines": self.skipped_lines, "unknown_order": list(self.unknown),
            "sessions": [
                [s.digest, s.start, s.last, s.n, s.host, s.group, s.host_known, s.host_is_default,
                 [list(r) for r in s.rows], sorted(s.paths)] for s in self.sessions.values()],
            "hosts": {g: {
                "touch": h.touch, "singles": list(h.singles), "others": list(h.others),
                "totals": {p: ps.total for p, ps in h.paths.items()},
                "buckets": {p: [list(x) for x in ps.buckets] for p, ps in h.paths.items()
                            if ps.buckets is not None}} for g, h in self.hosts.items()},
        }

    def load(self, state):
        if state.get("version") != 3:
            raise ValueError("unknown state version")
        if state["salt_check"] != hashlib.sha256(self.salt).hexdigest()[:16]:
            raise ValueError("state was written with a different identity salt")
        if (tuple(state["prefix_lengths"]) != self.ks or state["timeout"] != self.timeout
                or state["n_groups"] != self.n_groups or state["window_days"] != self.window_days
                or state["max_paths_per_host"] != self.max_paths
                or state["max_unknown_hosts"] != self.max_unknown
                or state["max_sessions"] != self.max_sessions):
            raise ValueError("state configuration differs from this extractor")
        self.now, self.day, self._purged_at = state["now"], state["day"], state["purged_at"]
        self.lines, self.bad_lines, self.evicted = (
            state["lines"], state["bad_lines"], state["evicted"])
        self.sessions_evicted, self.hosts_evicted = state["sessions_evicted"], state["hosts_evicted"]
        self.hosts_released, self.overflow_lines = state["hosts_released"], state["overflow_lines"]
        self.skipped_lines = state["skipped_lines"]
        self.sessions = OrderedDict()
        for d, start, last, n, host, group, hk, hd, rows, paths in state["sessions"]:
            s = Session()
            s.digest, s.start, s.last, s.n, s.host, s.group = d, start, last, n, host, group
            s.host_known, s.host_is_default = hk, hd
            s.rows = [tuple(r) for r in rows]
            s.paths = set(paths)
            self.sessions[d] = s
        self.hosts = {}
        for g, h in state["hosts"].items():
            host = self.hosts[g] = HostState()
            host.touch = h["touch"]
            for p in h["singles"]:
                host.singles[p] = None
            for p in h["others"]:
                host.others[p] = None
            for p, total in h["totals"].items():
                b = h["buckets"].get(p)
                ps = PathState(None if b is None else deque(list(x) for x in b))
                ps.total = total
                host.paths[p] = ps
        self.unknown = OrderedDict((g, None) for g in state["unknown_order"])

    def dump_state(self, path):
        opener = gzip.open if str(path).endswith(".gz") else open
        with opener(path, "wt", encoding="utf-8") as handle:
            json.dump(self.state(), handle, separators=(",", ":"))

    def load_state(self, path):
        opener = gzip.open if str(path).endswith(".gz") else open
        with opener(path, "rt", encoding="utf-8") as handle:
            self.load(json.load(handle))


def load_lightgbm_scorers(model_dir, ks, variant="E"):
    """{k: callable(features) -> probability of 'bad'} from models-v5/lgbm-E-k<k>.txt."""
    import lightgbm as lgb  # imported lazily: the core has no third-party dependency
    scorers = {}
    for k in ks:
        booster = lgb.Booster(model_file=f"{model_dir}/lgbm-{variant}-k{k}.txt")
        scorers[k] = (lambda feats, b=booster: float(b.predict(
            [[math.nan if v is None else v for v in feats]])[0]))
    return scorers


def load_lightgbm_scorer_file(model_file):
    """{5: callable} from one model file (the public layout ships a single k = 5 model)."""
    import lightgbm as lgb
    booster = lgb.Booster(model_file=str(model_file))
    return {5: lambda feats, b=booster: float(b.predict(
        [[math.nan if v is None else v for v in feats]])[0])}


def load_path_table_tsv(path):
    """TSV: header '# n_groups=<N>', then 'path<TAB>good_groups<TAB>bad_groups'."""
    table, n_groups = {}, None
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.rstrip("\n")
            if line.startswith("# n_groups="):
                n_groups = int(line.split("=", 1)[1])
            elif line and not line.startswith("#"):
                p, g, b = line.split("\t")
                table[p] = (int(g), int(b))
    if n_groups is None:
        raise ValueError("path table without '# n_groups=' header")
    return table, n_groups


def load_path_table_hashed(path):
    """v2 TSV: header '# n_groups=<N> hash=sha256-64', then '<16 hex digits><TAB>good<TAB>bad' (no path
    strings). Returns ({key: (good, bad)}, n_groups); a duplicate key raises."""
    table, n_groups = {}, None
    with open(path, encoding="ascii") as handle:
        for line in handle:
            line = line.rstrip("\n")
            if line.startswith("# n_groups="):
                n_groups = int(line.split("=", 1)[1].split()[0])
            elif line and not line.startswith("#"):
                k, g, b = line.split("\t")
                if len(k) != 16 or k != k.lower():
                    raise ValueError("path table: bad key")
                key = int(k, 16)
                if key in table:
                    raise ValueError("path table: duplicate key")
                table[key] = (int(g), int(b))
    if n_groups is None:
        raise ValueError("path table without '# n_groups=' header")
    return table, n_groups


def load_path_table(path):
    """Either format (v1 paths, v2 hashed); the first line decides."""
    with open(path, encoding="utf-8") as handle:
        first = handle.readline()
    if "hash=sha256-64" in first:
        return load_path_table_hashed(path)
    return load_path_table_tsv(path)


def main(argv=None):
    import argparse
    import sys
    ap = argparse.ArgumentParser(description="stream log lines from stdin, print decisions (TSV)")
    ap.add_argument("--path-table", required=True)
    ap.add_argument("--server-names", required=True, help="file, one name per line")
    ap.add_argument("--models", help="directory with lgbm-E-k<k>.txt")
    ap.add_argument("--model", help="one model file (k = 5 only), instead of --models")
    ap.add_argument("--k", type=int, action="append", help="prefix length (repeatable, default 5)")
    ap.add_argument("--window-days", type=int, default=30, help="0 = unlimited")
    ap.add_argument("--max-paths-per-host", type=int, default=DEFAULT_MAX_PATHS_PER_HOST,
                    help="0 = unlimited")
    ap.add_argument("--max-unknown-hosts", type=int, default=DEFAULT_MAX_UNKNOWN_HOSTS,
                    help="0 = unlimited")
    ap.add_argument("--max-sessions", type=int, default=DEFAULT_MAX_SESSIONS, help="0 = unlimited")
    ap.add_argument("--state", help="load the state at start (if it exists), save at the end")
    ap.add_argument("--salt", default="tinybot")
    args = ap.parse_args(argv)
    table, n_groups = load_path_table(args.path_table)
    names = [x.strip() for x in open(args.server_names, encoding="utf-8") if x.strip()]
    ks = tuple(args.k or (5,))
    if args.model and (args.models or ks != (5,)):
        ap.error("--model serves k = 5 only and excludes --models")
    scorers = (load_lightgbm_scorer_file(args.model) if args.model
               else load_lightgbm_scorers(args.models, ks) if args.models else None)
    ex = Extractor(names, table, n_groups, ks, args.window_days or None, scorers,
                   args.salt.encode(), max_paths_per_host=args.max_paths_per_host or None,
                   max_unknown_hosts=args.max_unknown_hosts or None,
                   max_sessions=args.max_sessions or None)
    if args.state:
        import os
        if os.path.exists(args.state):
            ex.load_state(args.state)
    for line in sys.stdin:
        for d in ex.feed(line):
            score = "" if d.score is None else f"{d.score:.6f}"
            print(f"{d.session}\t{d.host_group}\t{d.k}\t{d.start}\t{d.time}\t{score}", flush=True)
    if args.state:
        ex.dump_state(args.state)
    print(f"lines {ex.lines} unparsable {ex.bad_lines} {time.strftime('%H:%M:%S')}",
          file=sys.stderr)


if __name__ == "__main__":
    main()
