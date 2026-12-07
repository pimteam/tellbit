#!/usr/bin/env python3
"""Test of c/tellbit-setup, c/tellbit.conf and the systemd unit c/tinybotd.service (fake host names only).

  1. a saved `nginx -T` dump: the sites, the server blocks that need the access_log line, the ones with
     `access_log off`, the stream block is ignored, wildcard / regex / "_" names are skipped;
  2. --write into a scratch DESTDIR: tellbit.conf and server-names.txt; a second run keeps them, --force saves a backup;
  3. --write-nginx: writes conf.d/tellbit.conf only when nginx includes conf.d and has no log_format tellbit yet;
  4. the unit: ExecStart + Environment + tellbit.conf are expanded the way systemd does it (${VAR} as one argument,
     $VAR split on blanks), and the resulting command line runs tinybotd and gives the same decisions as a direct run.
"""

import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import test_tinybotd as t  # noqa: E402

SETUP = ROOT / "c" / "tellbit-setup"
UNIT = ROOT / "c" / "tinybotd.service"
CONF = ROOT / "c" / "tellbit.conf"

DUMP = """# configuration file /etc/nginx/nginx.conf:
user www-data;
events { worker_connections 768; }
http {
    log_format main '$remote_addr - $remote_user [$time_local] "$request" $status';
    include /etc/nginx/conf.d/*.conf;
    include /etc/nginx/sites-enabled/*;
}
# configuration file /etc/nginx/sites-enabled/shop:
server {
    listen 80;
    server_name shop.example.org www.shop.example.org;  # the shop
    access_log /var/log/nginx/shop.log main;
    location / { access_log off; }
}
server { server_name .Blog.Example.com *.wild.example.org ~^re.*$ _; }
server { listen 80 default_server; server_name _; }
server { server_name quiet.example.net; access_log off; }
server { server_name ready.example.net; access_log /var/log/nginx/tellbit.log tellbit; }
# configuration file /etc/nginx/streams/dns:
stream { server { listen 53; server_name should.not.appear.test; } }
"""


def setup(*args, env=None):
    e = dict(os.environ, **(env or {}))
    return subprocess.run([str(SETUP), *args], capture_output=True, text=True, timeout=120, env=e)


def expand_unit(unit_text, env_file_text, overrides):
    """What systemd does with Environment=, EnvironmentFile= and ExecStart= (the parts used here)."""
    env = {}
    for m in re.finditer(r"^Environment=(.*)$", unit_text, re.M):
        for pair in m.group(1).split():
            k, v = pair.split("=", 1)
            env[k] = v
    for line in env_file_text.splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            env[k] = v
    env.update(overrides)
    exec_start = re.search(r"^ExecStart=(.*?)(?=^\S|\Z)", unit_text, re.M | re.S).group(1)
    exec_start = exec_start.replace("\\\n", " ")
    args = []
    for tok in exec_start.split():
        m = re.fullmatch(r"\$([A-Z_]+)", tok)
        if m:
            args += env[m.group(1)].split()         # $VAR: split on blanks (nothing if empty)
        else:
            args.append(re.sub(r"\$\{([A-Z_]+)\}", lambda x: env[x.group(1)], tok))  # ${VAR}: one argument
    return args


def main():
    tmp = Path(tempfile.mkdtemp(prefix="tellbit-setup-test-"))
    (tmp / "nginx.txt").write_text(DUMP)

    r = setup("--nginx-config", str(tmp / "nginx.txt"))
    assert r.returncode == 0, r.stderr
    out = r.stdout
    sites = out.split("Sites found (server_name): ")[1].split("\n")[0].split()
    assert sites == ["blog.example.com", "quiet.example.net", "ready.example.net", "shop.example.org",
                     "www.shop.example.org"], sites
    assert "should.not.appear" not in out and "wild" not in out
    need = out.split("Add this line to each block:")[1].split("\n\n")[0]
    assert "shop.example.org" in need and "blog.example.com" not in need and "ready.example.net" not in need, need
    off = out.split("access_log off'")[1].split("nginx (http level")[0]
    assert "quiet.example.net" in off and "shop.example.org" not in off, off
    assert "log_format tellbit '$host $remote_addr" in out and "Nothing was changed" in out
    print("1. nginx dump: 5 sites found (wildcard, regex, '_' and the stream block skipped), the block with its own "
          "access_log is listed, `access_log off` only at server level, nothing written")

    dest = tmp / "root"
    dest.mkdir()
    env = {"DESTDIR": str(dest)}
    r = setup("--nginx-config", str(tmp / "nginx.txt"), "--write", "--log", "/var/log/nginx/x.log", env=env)
    assert r.returncode == 0, r.stderr
    conf = (dest / "etc/tellbit/tellbit.conf").read_text()
    assert "TELLBIT_LOG=/var/log/nginx/x.log" in conf and "TELLBIT_FORMAT=extended" in conf
    assert (dest / "etc/tellbit/server-names.txt").read_text().split() == sites
    r = setup("--nginx-config", str(tmp / "nginx.txt"), "--write", env=env)
    assert "kept the existing" in r.stdout and "TELLBIT_LOG=/var/log/nginx/x.log" in (dest / "etc/tellbit/tellbit.conf").read_text()
    r = setup("--nginx-config", str(tmp / "nginx.txt"), "--write", "--force", env=env)
    assert list((dest / "etc/tellbit").glob("tellbit.conf.bak-*")), list((dest / "etc/tellbit").iterdir())
    assert "TELLBIT_LOG=/var/log/nginx/tellbit.log" in (dest / "etc/tellbit/tellbit.conf").read_text()
    print("2. --write: conf + server names written, a second run keeps them, --force saves a .bak first")

    r = setup("--nginx-config", str(tmp / "nginx.txt"), "--write-nginx", env=env)
    snippet = (dest / "etc/nginx/conf.d/tellbit.conf").read_text()
    assert snippet.startswith("log_format tellbit '$host $remote_addr") and "access_log /var/log/nginx/tellbit.log tellbit;" in snippet
    r = setup("--nginx-config", str(tmp / "nginx.txt"), "--write-nginx", env=env)
    assert "kept the existing" in r.stdout
    (tmp / "has_format.txt").write_text(DUMP.replace("log_format main", "log_format tellbit 'x';\n    log_format main"))
    dest2 = tmp / "root2"
    dest2.mkdir()
    r = setup("--nginx-config", str(tmp / "has_format.txt"), "--write-nginx", env={"DESTDIR": str(dest2)})
    assert "already exists" in r.stdout and not (dest2 / "etc/nginx/conf.d/tellbit.conf").exists(), r.stdout
    (tmp / "no_confd.txt").write_text(DUMP.replace("include /etc/nginx/conf.d/*.conf;", ""))
    dest3 = tmp / "root3"
    dest3.mkdir()
    r = setup("--nginx-config", str(tmp / "no_confd.txt"), "--write-nginx", env={"DESTDIR": str(dest3)})
    assert "does not include conf.d" in r.stdout and not (dest3 / "etc/nginx/conf.d/tellbit.conf").exists(), r.stdout
    print("3. --write-nginx: writes conf.d/tellbit.conf; keeps an existing file; skips when log_format tellbit exists or conf.d is not included")

    # 4. the unit with the example configuration
    cc, _, names = t.build_lines()
    log = tmp / "access.log"
    log.write_text("\n".join(cc) + "\n")
    (tmp / "names.txt").write_text("\n".join(names) + "\n")
    state_dir = tmp / "var"
    state_dir.mkdir()
    args = expand_unit(UNIT.read_text(), CONF.read_text(),
                       {"TELLBIT_LOG": str(log), "TELLBIT_SERVER_NAMES": str(tmp / "names.txt")})
    assert args[0] == "/opt/tinybot/bin/tinybotd" and "--max-paths" in args and args[args.index("--max-paths") + 1] == "3000"
    assert "--format" in args and args[args.index("--format") + 1] == "extended" and "--follow" in args
    args[0] = str(t.DAEMON)
    mapping = {"/opt/tinybot/model/tellbit-v1-k5.txt": str(t.MODEL), "/opt/tinybot/model/path-table-v2.tsv": str(t.TABLE),
               "/var/lib/tinybot/salt": str(state_dir / "salt"), "/var/lib/tinybot/state.bin": str(state_dir / "state.bin"),
               "/var/log/tinybot/decisions.jsonl": str(state_dir / "decisions.jsonl")}
    args = [mapping.get(a, a) for a in args if a != "--follow"]
    r = subprocess.run(args, capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, r.stderr
    got = t.read_out(state_dir / "decisions.jsonl")
    direct = tmp / "direct.jsonl"
    t.NAMES = tmp / "names.txt"
    r2 = t.run([], log, direct)
    assert r2.returncode == 0, r2.stderr
    assert len(got) > 1000 and [(x["time"], x["score"]) for x in got] == [(x["time"], x["score"]) for x in t.read_out(direct)]  # salts differ, scores do not
    # an extra argument from the configuration reaches the command line, an empty one adds nothing
    more = expand_unit(UNIT.read_text(), CONF.read_text(), {"TELLBIT_LOG": "/x", "TELLBIT_EXTRA_ARGS": "--action-log /var/log/tinybot/action.log"})
    assert more[-2:] == ["--action-log", "/var/log/tinybot/action.log"], more[-3:]
    print(f"4. unit + tellbit.conf: the expanded ExecStart runs tinybotd ({len(got):,} decisions, same as a direct run); TELLBIT_EXTRA_ARGS is passed on")
    print("ALL TELLBIT-SETUP TESTS PASSED")


if __name__ == "__main__":
    main()
