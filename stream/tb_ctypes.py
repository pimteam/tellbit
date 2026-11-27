"""ctypes binding of libtinybot (c/build/libtinybot.so) for the golden tests."""

import ctypes as C
import math
from pathlib import Path

TB_NFEAT = 67
TB_MAX_PREFIX = 8
FMT_EXTENDED, FMT_TIMED = 0, 1


class Config(C.Structure):
    _fields_ = [("window_days", C.c_int32), ("max_paths_per_host", C.c_uint32),
                ("max_unknown_hosts", C.c_uint32), ("max_sessions", C.c_uint32),
                ("session_timeout", C.c_int32), ("n_prefix", C.c_uint32),
                ("prefix", C.c_uint32 * TB_MAX_PREFIX), ("salt", C.c_uint64 * 2)]


class Decision(C.Structure):
    _fields_ = [("session", C.c_uint64 * 2), ("actor", C.c_uint64 * 2), ("k", C.c_int32), ("declared_bot", C.c_int32),
                ("start", C.c_int64), ("time", C.c_int64), ("score", C.c_double),
                ("features", C.c_double * TB_NFEAT), ("host_group", C.c_char * 128)]


class Stats(C.Structure):
    _fields_ = [(n, C.c_uint64) for n in (
        "lines", "bad_lines", "evicted", "host_groups", "path_states", "buckets", "open_sessions",
        "sessions_evicted", "hosts_evicted", "hosts_released", "overflow_lines", "skipped_lines",
        "alloc_failures", "unknown_hosts")]


def load_library(path=None):
    path = path or Path(__file__).resolve().parent.parent / "c" / "build" / "libtinybot.so"
    lib = C.CDLL(str(path))
    lib.tb_new.restype = C.c_void_p
    lib.tb_new.argtypes = [C.POINTER(Config)]
    lib.tb_free.argtypes = [C.c_void_p]
    for name in ("tb_set_server_names", "tb_load_path_table"):
        getattr(lib, name).argtypes = [C.c_void_p, C.c_char_p, C.c_size_t]
        getattr(lib, name).restype = C.c_int
    lib.tb_load_model.argtypes = [C.c_void_p, C.c_int, C.c_char_p, C.c_size_t]
    lib.tb_load_model.restype = C.c_int
    lib.tb_observe.argtypes = [C.c_void_p, C.c_int, C.c_char_p, C.c_size_t, C.POINTER(Decision)]
    lib.tb_observe.restype = C.c_int
    lib.tb_score.argtypes = [C.c_void_p, C.c_int, C.POINTER(C.c_double)]
    lib.tb_score.restype = C.c_double
    lib.tb_save_state.argtypes = [C.c_void_p, C.c_void_p, C.c_size_t]
    lib.tb_save_state.restype = C.c_size_t
    lib.tb_load_state.argtypes = [C.c_void_p, C.c_char_p, C.c_size_t]
    lib.tb_load_state.restype = C.c_int
    lib.tb_get_stats.argtypes = [C.c_void_p, C.POINTER(Stats)]
    lib.tb_set_floor.argtypes = [C.c_void_p, C.c_int64]
    lib.tb_last_time.argtypes = [C.c_void_p, C.POINTER(C.c_int64)]
    lib.tb_last_time.restype = C.c_int
    lib.tb_debug_fail_allocs.argtypes = [C.c_void_p, C.c_uint32]
    lib.tb_feature_name.argtypes = [C.c_int]
    lib.tb_feature_name.restype = C.c_char_p
    return lib


class TinyBot:
    def __init__(self, prefix_lengths=(5,), window_days=30, max_paths_per_host=0, salt=(1, 2),
                 lib=None, session_timeout=0, max_unknown_hosts=0, max_sessions=0):
        """0 = unlimited for window_days / max_paths_per_host / max_unknown_hosts / max_sessions
        (the library defaults of tb_config_default are NOT applied here: pass them explicitly)."""
        self.lib = lib or load_library()
        cfg = Config()
        cfg.window_days, cfg.max_paths_per_host = window_days or 0, max_paths_per_host or 0
        cfg.max_unknown_hosts, cfg.max_sessions = max_unknown_hosts or 0, max_sessions or 0
        cfg.session_timeout = session_timeout
        cfg.n_prefix = len(prefix_lengths)
        for i, k in enumerate(prefix_lengths):
            cfg.prefix[i] = k
        cfg.salt[0], cfg.salt[1] = salt
        self.cfg = cfg
        self.h = self.lib.tb_new(C.byref(cfg))
        if not self.h:
            raise ValueError("invalid configuration")
        self._d = Decision()

    def close(self):
        if self.h:
            self.lib.tb_free(self.h)
            self.h = None

    __del__ = close

    def set_server_names(self, names):
        data = "\n".join(names).encode()
        assert self.lib.tb_set_server_names(self.h, data, len(data)) == 0

    def load_path_table_file(self, path):
        data = Path(path).read_bytes()
        rc = self.lib.tb_load_path_table(self.h, data, len(data))
        assert rc == 0, rc

    def load_model_file(self, k, path):
        data = Path(path).read_bytes()
        rc = self.lib.tb_load_model(self.h, k, data, len(data))
        assert rc == 0, rc

    def observe(self, line, fmt=FMT_EXTENDED):
        """(Decision-as-dict | None); raises ValueError on an unparsable line."""
        raw = line.encode() if isinstance(line, str) else line
        rc = self.lib.tb_observe(self.h, fmt, raw, len(raw), C.byref(self._d))
        if rc < 0:
            raise ValueError(f"parse error {rc}")
        if rc == 0:
            return None
        d = self._d
        return {"session": (d.session[0], d.session[1]), "actor": (d.actor[0], d.actor[1]), "k": d.k, "start": d.start,
                "time": d.time, "score": d.score,
                "features": [None if math.isnan(x) else x for x in d.features],
                "host_group": d.host_group.decode()}

    def score(self, k, features):
        arr = (C.c_double * TB_NFEAT)(*[math.nan if v is None else v for v in features])
        return self.lib.tb_score(self.h, k, arr)

    def save_state(self):
        need = self.lib.tb_save_state(self.h, None, 0)
        buf = C.create_string_buffer(need)
        assert self.lib.tb_save_state(self.h, buf, need) == need
        return buf.raw

    def load_state(self, blob):
        return self.lib.tb_load_state(self.h, blob, len(blob))

    def set_floor(self, epoch):
        self.lib.tb_set_floor(self.h, epoch)

    def last_time(self):
        v = C.c_int64()
        return v.value if self.lib.tb_last_time(self.h, C.byref(v)) else None

    def debug_fail_allocs(self, every):
        self.lib.tb_debug_fail_allocs(self.h, every)

    def stats(self):
        s = Stats()
        self.lib.tb_get_stats(self.h, C.byref(s))
        return {n: getattr(s, n) for n, _ in Stats._fields_}

    def feature_names(self):
        return [self.lib.tb_feature_name(i).decode() for i in range(TB_NFEAT)]
