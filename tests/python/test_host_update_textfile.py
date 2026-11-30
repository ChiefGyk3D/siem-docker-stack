"""Guards for scripts/host-update-textfile.sh and its Grafana rules (issue #219, owner decision
2026-11-30: the host update metrics reach the SIEM through node_exporter's textfile collector).

The shipped script has no test hooks. Every test runs a scratch copy in which only the fixed path
and limit lines are rewritten (build). A fake metric script stands in for host-update-metric.sh and
nothing here touches a real host. Each guard is a check function that must pass on the shipped
script and must FAIL (AssertionError) on a one-line mutant: the revert proof is part of the suite
(test_mutant_is_caught), and the shipped file is never edited.
"""
import os
import re
import signal
import stat
import subprocess
import time
from pathlib import Path

import pytest
import yaml

from conftest import REPO_ROOT

SCRIPT = REPO_ROOT / "scripts" / "host-update-textfile.sh"
RULES = REPO_ROOT / "docker" / "grafana" / "provisioning" / "alerting" / "update-alert-rules-host.yml"
SERVICE = REPO_ROOT / "docs" / "systemd" / "host-update-textfile.service"
TIMER = REPO_ROOT / "docs" / "systemd" / "host-update-textfile.timer"
DOC = REPO_ROOT / "docs" / "host-update-collector.md"

ME = os.getuid()
METRIC_LINE = 'metric_script="$script_dir/host-update-metric.sh"'

GOOD = (
    "host_update_pending,host=web-1,tier=critical,kind=package,security=false value=3i\n"
    "host_update_pending,host=web-1,tier=critical,kind=package,security=true value=1i\n"
    "host_update_held_back,host=web-1,tier=critical value=0i\n"
    "host_reboot_required,host=web-1,tier=critical value=1i\n"
    "host_update_lists_age_seconds,host=web-1,tier=critical value=3600i\n"
    "host_unattended_last_run_age_seconds,host=web-1,tier=critical value=7200i\n"
    "host_update_state_ok,host=web-1,tier=critical value=1i\n"
    "host_update_check_success,host=web-1,tier=critical value=1i"
)
GOOD_PROM = {
    'host_update_pending{host="web-1",tier="critical",kind="package",security="false"} 3',
    'host_update_pending{host="web-1",tier="critical",kind="package",security="true"} 1',
    'host_update_held_back{host="web-1",tier="critical"} 0',
    'host_reboot_required{host="web-1",tier="critical"} 1',
    'host_update_lists_age_seconds{host="web-1",tier="critical"} 3600',
    'host_unattended_last_run_age_seconds{host="web-1",tier="critical"} 7200',
    'host_update_state_ok{host="web-1",tier="critical"} 1',
    'host_update_check_success{host="web-1",tier="critical"} 1',
}
FAIL_PROM = 'host_update_check_success{host="web-1",tier="critical"} 0'


class Env:
    def __init__(self, tmp_path):
        self.tmp = tmp_path
        self.dir = tmp_path / "textfile"
        tmp_path.mkdir(parents=True, exist_ok=True)
        self.dir.mkdir(mode=0o755)
        self.target = self.dir / "host_update.prom"
        self.work = tmp_path / "work"
        self.work.mkdir()

    def fake(self, name, body):
        p = self.work / name
        p.write_text("#!/bin/sh\n" + body, encoding="utf-8")
        p.chmod(0o755)
        return p

    def metric(self, data=b"", rc=0, body=None):
        """A fake metric script that prints `data` and exits `rc` (or runs `body`)."""
        if body is None:
            d = self.work / "data.bin"
            d.write_bytes(data if isinstance(data, bytes) else data.encode())
            body = f"cat {d}\nexit {rc}\n"
        return self.fake("metric.sh", body)

    def build(self, metric, replace=()):
        text = SCRIPT.read_text(encoding="utf-8")
        text = swap(text, METRIC_LINE, f'metric_script="{metric}"')
        for old, new in replace:
            text = swap(text, old, new)
        p = self.work / "host-update-textfile.sh"
        p.write_text(text, encoding="utf-8")
        p.chmod(0o755)
        return p

    def run(self, script, *args, timeout=60, cwd=None):
        args = args or (str(self.dir), "web-1", "critical")
        env = {"PATH": "/usr/bin:/bin", "HOME": str(self.work)}
        try:
            return subprocess.run(["/bin/bash", str(script), *args], env=env, capture_output=True,
                                  timeout=timeout, cwd=cwd)
        except subprocess.TimeoutExpired as exc:
            raise AssertionError(f"the script did not finish in {timeout}s") from exc

    def lines(self):
        if not self.target.exists():
            raise AssertionError("host_update.prom was not published")
        return set(self.target.read_text(encoding="utf-8").splitlines())


def swap(text, old, new):
    assert text.count(old) == 1, f"mutation anchor not unique or gone: {old!r}"
    return text.replace(old, new)


def metric_lines(env):
    """The kept metric lines, without the two textfile bookkeeping series."""
    return {ln for ln in env.lines() if not ln.startswith("host_update_textfile_")}


def must(cond, msg):
    if not cond:
        raise AssertionError(msg)


# ------------------------------------------------------------------ checks (each takes a mutation)
def chk_convert(tmp, mut=()):
    e = Env(tmp)
    r = e.run(e.build(e.metric(GOOD), mut))
    must(r.returncode == 0, f"rc {r.returncode} {r.stderr!r}")
    must(metric_lines(e) == GOOD_PROM, f"unexpected lines {e.lines()}")
    must("host_update_textfile_dropped_lines 0" in e.lines(), "dropped counter")
    must(any(l.startswith("host_update_textfile_written_timestamp_seconds ") for l in e.lines()),
         "timestamp series missing")
    must(stat.S_IMODE(e.target.stat().st_mode) == 0o644, "mode is not 0644")
    must(sorted(p.name for p in e.dir.iterdir()) == ["host_update.prom"], "temp file left behind")
    must(e.target.stat().st_uid == ME, "owner")


HOSTILE = [
    'node_cpu_seconds_total,host=web-1,tier=critical value=1i',          # prefix not allow-listed
    'evil_host_update_x,host=web-1,tier=critical value=1i',              # prefix inside the name
    'host_updates_pending,host=web-1,tier=critical value=1i',            # prefix needs the underscore
    'host_update_Pending,host=web-1,tier=critical value=1i',             # upper case
    'host_update_x,host=web-1,tier=critical,evil=1 value=1i',            # tag key not allow-listed
    'host_update_x,host=other,tier=critical value=1i',                   # another host label
    'host_update_x,host=web-1,tier=standard value=1i',                   # another tier
    'host_update_x,host=web-1,tier=critical,kind=remote value=1i',       # kind value
    'host_update_x,host=web-1,tier=critical,security=maybe value=1i',    # security value
    'host_update_x,host=web-1,host=web-1,tier=critical value=1i',        # duplicate key
    'host_update_x,tier=critical value=1i',                              # host missing
    'host_update_x,host=web-1,tier=critical,security=true, value=1i',    # empty tag
    'host_update_x,host=web-1,tier=critical value=1.5i',                 # float
    'host_update_x,host=web-1,tier=critical value=-1i',                  # negative
    'host_update_x,host=web-1,tier=critical value=1',                    # no trailing i
    'host_update_x,host=web-1,tier=critical value=1e3i',                 # exponent
    'host_update_x,host=web-1,tier=critical value=1i 1700000000',        # timestamp
    'host_update_x,host=web-1,tier=critical other=1i',                   # other field key
    'host_update_x,host=web-1,tier=critical value=1i,evil="x"',          # second field
    'host_update_x,host=web-1,tier=critical value=1i\r',                 # carriage return
    'host_update_x,host=web-1,tier=critical value=1iX',                  # trailing junk
    'host_update_x,host=we"b-1,tier=critical value=1i',                  # quote in a tag
    'host_update_x{host="web-1"} 1',                                     # not line protocol
    'host_update_y,host=web-1,tier=critical value=2i',                   # duplicate series
]


Y_LINE = 'host_update_y,host=web-1,tier=critical value=1i'


def chk_dropping(tmp, mut=()):
    e = Env(tmp)
    payload = Y_LINE + "\n" + "\n".join(HOSTILE) + "\n" + GOOD + "\n"
    r = e.run(e.build(e.metric(payload), mut))
    must(r.returncode == 0, f"rc {r.returncode}")
    got = metric_lines(e)
    must(got == GOOD_PROM | {'host_update_y{host="web-1",tier="critical"} 1'}, f"kept {sorted(got)}")
    must(f"host_update_textfile_dropped_lines {len(HOSTILE)}" in e.lines(), "dropped count")


def chk_never_echoed(tmp, mut=()):
    e = Env(tmp)
    payload = "host_update_x,host=web-1,tier=critical,evil=SECRETMARK value=1i\nSECRETMARK2\n" + GOOD + "\n"
    r = e.run(e.build(e.metric(payload), mut))
    must(r.returncode == 0, "rc")
    must(b"SECRETMARK" not in r.stdout + r.stderr, "a dropped line was echoed")
    must("SECRETMARK" not in e.target.read_text(encoding="utf-8"), "a dropped line reached the file")


def chk_injection(tmp, mut=()):
    e = Env(tmp)
    # a newline inside a tag value turns into a second line; neither may smuggle a series in
    payload = ('host_update_x,host=web-1,tier=critical,kind=package\nfoo{evil="1"} 9 value=1i\n'
               'host_update_z,host=web-1,tier=critical value=1i\r\nup 1\n'
               'host_update_w,host=web-1,tier=critical value=1i\n# HELP x y\n' + GOOD + "\n")
    r = e.run(e.build(e.metric(payload), mut))
    must(r.returncode == 0, "rc")
    text = e.target.read_text(encoding="utf-8")
    must("evil" not in text and "\nup " not in text and "# HELP" not in text, f"injected text: {text!r}")
    must('host_update_w{host="web-1",tier="critical"} 1' in e.lines(), "a valid line was lost")
    must('host_update_z{' not in text, "line with a carriage return was kept")


def chk_nul_bytes(tmp, mut=()):
    # a NUL must never turn an invalid line into a valid one, nor shrink oversize output
    ok = GOOD.encode() + b"\n"
    bad_value = GOOD.replace("host_update_check_success,host=web-1,tier=critical value=1i",
                             "host_update_check_success,host=web-1,tier=critical value=1\0i").encode() + b"\n"
    e = Env(tmp / "value")
    e.dir.parent.mkdir(exist_ok=True)
    r = e.run(e.build(e.metric(bad_value), mut))
    must(r.returncode == 1 and metric_lines(e) == {FAIL_PROM}, "a NUL inside a value did not fail closed")
    # a NUL inside a tag: the line must be dropped, not repaired
    e = Env(tmp / "tag")
    e.dir.parent.mkdir(exist_ok=True)
    data = b"host_update_pending,host=web\0-1,tier=critical,kind=package,security=false value=7i\n" + ok
    r = e.run(e.build(e.metric(data), mut))
    must(r.returncode == 0 and 'host_update_pending{host="web-1",tier="critical",kind="package",security="false"} 7' not in e.lines(),
         "a NUL inside a tag was repaired into a valid line")
    must("host_update_textfile_dropped_lines 1" in e.lines(), "the NUL line was not counted as dropped")
    # oversize padded with NULs: the byte cap counts the raw bytes
    e = Env(tmp / "pad")
    e.dir.parent.mkdir(exist_ok=True)
    r = e.run(e.build(e.metric(ok + b"\0" * (4194305 - len(ok))), mut))
    must(r.returncode == 1 and metric_lines(e) == {FAIL_PROM}, "NUL padding shrank the oversize output")


def chk_check_success_canonical(tmp, mut=()):
    base = GOOD.rsplit("\n", 1)[0] + "\n"  # everything except the canonical success line
    canon = "host_update_check_success,host=web-1,tier=critical value=1i\n"
    kind = "host_update_check_success,host=web-1,tier=critical,kind=package value=1i\n"
    sec = "host_update_check_success,host=web-1,tier=critical,security=false value=1i\n"
    for name, data, rc, dropped in (("kind-only", base + kind, 1, None), ("sec-only", base + sec, 1, None),
                                    ("extra-and-canonical", base + kind + sec + canon, 0, 2),
                                    ("canonical", base + canon, 0, 0)):
        e = Env(tmp / name)
        e.dir.parent.mkdir(exist_ok=True)
        r = e.run(e.build(e.metric(data), mut))
        must(r.returncode == rc, f"{name}: rc {r.returncode}")
        if rc:
            must(metric_lines(e) == {FAIL_PROM}, f"{name}: a non-canonical success series passed")
        else:
            must(metric_lines(e) == GOOD_PROM, f"{name}: {metric_lines(e)}")
            must(f"host_update_textfile_dropped_lines {dropped}" in e.lines(), f"{name}: dropped count")


def chk_success_order(tmp, mut=()):
    # R5-2: a second canonical success series, or a canonical value other than exactly 1i, FAILS the run
    # whatever the order (an earlier success must not hide a later failure)
    base = GOOD.rsplit("\n", 1)[0] + "\n"
    one = "host_update_check_success,host=web-1,tier=critical value=1i\n"
    zero = "host_update_check_success,host=web-1,tier=critical value=0i\n"
    for name, tail in (("success-then-failure", one + zero), ("failure-then-success", zero + one),
                       ("two-successes", one + one), ("value-2", "host_update_check_success,host=web-1,tier=critical value=2i\n")):
        e = Env(tmp / name)
        r = e.run(e.build(e.metric(base + tail), mut))
        must(r.returncode == 1 and metric_lines(e) == {FAIL_PROM}, f"{name}: the run did not fail closed")


def chk_trailing_lf_padding(tmp, mut=()):
    # R5-1: command substitution strips trailing newlines; the cap must be measured on the raw capture
    e = Env(tmp)
    head = GOOD.encode()
    r = e.run(e.build(e.metric(head + b"\n" * (4194305 - len(head))), mut))
    must(r.returncode == 1 and metric_lines(e) == {FAIL_PROM}, "trailing-LF padding evaded the byte cap")


CAP_ANCHOR = "# Read the capture from the already-open descriptor, never by pathname."


def chk_cap_swapped_after_reap(tmp, mut=()):
    # R6-1: the same account replaces the capture PATH with a huge file after the collector is reaped;
    # the descriptor opened before the run still reads the original, so the real output is used
    e = Env(tmp)
    hook = (CAP_ANCHOR, 'rm -f -- "$cap"; head -c 5242880 /dev/zero | tr "\\0" x >"$cap"\n' + CAP_ANCHOR)
    r = e.run(e.build(e.metric(GOOD), [hook, *mut]))
    must(r.returncode == 0 and metric_lines(e) == GOOD_PROM, f"the swapped capture was read: rc {r.returncode}")


def chk_cap_grown_after_reap(tmp, mut=()):
    # the capture grows in place after the reap: the bounded read of the open descriptor fails closed
    e = Env(tmp)
    hook = (CAP_ANCHOR, 'printf "\\n" >>"$cap"; head -c 5242880 /dev/zero | tr "\\0" x >>"$cap"\n' + CAP_ANCHOR)
    r = e.run(e.build(e.metric(GOOD), [hook, *mut]))
    must(r.returncode == 1 and metric_lines(e) == {FAIL_PROM}, "a capture grown past the cap was accepted")


def chk_cap_fd_not_regular(tmp, mut=()):
    # a descriptor that is not a regular file of ours (here: a fake stat says directory) is refused
    e = Env(tmp)
    fs = e.fake("stat.sh", 'case "$3" in "%F %u") echo "directory 0"; exit 0;; esac\nexec /usr/bin/stat "$@"\n')
    r = e.run(e.build(e.metric(GOOD), [("stat_bin=/usr/bin/stat", f"stat_bin={fs}"), *mut]))
    must(r.returncode == 2 and not e.target.exists(), "a non-regular capture descriptor was accepted")


def chk_oversize(tmp, mut=()):
    e = Env(tmp)
    # valid output, then junk to exactly 4 MiB + 1 byte, then the script ends (no SIGPIPE helps here):
    # the size check alone must refuse it
    head = (GOOD + "\n").encode()
    r = e.run(e.build(e.metric(head + b"x" * (4194305 - len(head))), mut))
    must(r.returncode == 1, f"rc {r.returncode}")
    must(metric_lines(e) == {FAIL_PROM}, f"lines {metric_lines(e)}")


def chk_endless_output(tmp, mut=()):
    e = Env(tmp)
    r = e.run(e.build(e.metric(body="exec yes host_update_x\n"), mut), timeout=60)
    must(r.returncode == 1 and metric_lines(e) == {FAIL_PROM}, "endless output was not cut off")


def chk_too_many_lines(tmp, mut=()):
    e = Env(tmp)
    body = (f'printf "%s\\n" "{GOOD}"\n'
            'i=0; while [ "$i" -lt 500 ]; do echo "host_update_n$i,host=web-1,tier=critical value=1i"; '
            'i=$((i+1)); done\n')
    r = e.run(e.build(e.metric(body=body), mut))
    must(r.returncode == 1 and metric_lines(e) == {FAIL_PROM}, "line cap")


def chk_failure_line(tmp, mut=()):
    e = Env(tmp)
    # the metric script fails: its own failure line, plus (hostile) healthy-looking lines
    r = e.run(e.build(e.metric(GOOD + "\n", rc=1), mut))
    must(r.returncode == 1, f"rc {r.returncode}")
    must(metric_lines(e) == {FAIL_PROM}, f"file must hold only the failure line: {e.lines()}")
    must(any(l.startswith("host_update_textfile_written_timestamp_seconds ") for l in e.lines()), "timestamp")


def chk_rc0_without_success(tmp, mut=()):
    e = Env(tmp)
    out = GOOD.rsplit("\n", 1)[0]
    r = e.run(e.build(e.metric(out), mut))
    must(r.returncode == 1 and metric_lines(e) == {FAIL_PROM}, "exit 0 without check_success 1 must fail closed")


def chk_missing_metric_script(tmp, mut=()):
    e = Env(tmp)
    r = e.run(e.build(e.work / "does-not-exist.sh", mut))
    must(r.returncode == 1 and metric_lines(e) == {FAIL_PROM}, "missing metric script must publish the failure line")


def chk_timeout(tmp, mut=()):
    e = Env(tmp)
    r = e.run(e.build(e.metric(body="exec sleep 30\n"), [("run_timeout=300", "run_timeout=1"), *mut]), timeout=25)
    must(r.returncode == 1 and metric_lines(e) == {FAIL_PROM}, "a hung metric script must publish the failure line")


def chk_replaces_old_file(tmp, mut=()):
    e = Env(tmp)
    e.target.write_text("old\n")
    e.target.chmod(0o600)
    r = e.run(e.build(e.metric(GOOD), mut))
    must(r.returncode == 0 and "old" not in e.target.read_text(), "old file not replaced")
    must(stat.S_IMODE(e.target.stat().st_mode) == 0o644, "mode is not 0644")


KILL_WRITE = ('printf \'%s\\n\' "$body" >"$tmp" || die "write failed"',
              'printf \'%s\\n\' "$body" | head -c 40 >"$tmp"; kill -9 $$')


def chk_atomic(tmp, mut=()):
    e = Env(tmp)
    e.target.write_text("host_update_check_success 1\n")
    e.target.chmod(0o644)
    r = e.run(e.build(e.metric(GOOD), [KILL_WRITE, *mut]))
    must(r.returncode != 0, "the fake kill did not happen")
    must(e.target.read_text() == "host_update_check_success 1\n", "the published file was touched by a killed run")
    leftovers = [p.name for p in e.dir.iterdir() if p.name != "host_update.prom"]
    must(all(n.startswith(".host_update.") and n.endswith(".tmp") for n in leftovers),
         f"unsafe leftover names {leftovers}")
    must(not any(n.endswith(".prom") for n in leftovers), "a partial .prom file exists")
    # the next normal run removes the stale temp file and publishes
    r2 = e.run(e.build(e.metric(GOOD), mut))
    must(r2.returncode == 0 and sorted(p.name for p in e.dir.iterdir()) == ["host_update.prom"], "stale temp not cleaned")


def chk_atomic_no_prior_file(tmp, mut=()):
    e = Env(tmp)
    e.run(e.build(e.metric(GOOD), [KILL_WRITE, *mut]))
    must(not e.target.exists(), "a killed first run left a host_update.prom")


def chk_symlink_dir(tmp, mut=()):
    e = Env(tmp)
    real = tmp / "real"
    real.mkdir(mode=0o755)
    link = tmp / "link"
    link.symlink_to(real)
    r = e.run(e.build(e.metric(GOOD), mut), str(link), "web-1", "critical")
    must(r.returncode == 2, f"rc {r.returncode}")
    must(list(real.iterdir()) == [], "wrote through a symlinked directory")


def chk_symlink_file(tmp, mut=()):
    e = Env(tmp)
    victim = tmp / "victim"
    victim.write_text("keep\n")
    e.target.symlink_to(victim)
    r = e.run(e.build(e.metric(GOOD), mut))
    must(r.returncode == 2 and victim.read_text() == "keep\n" and e.target.is_symlink(), "symlinked file accepted")


def chk_fifo_target(tmp, mut=()):
    e = Env(tmp)
    os.mkfifo(e.target)
    r = e.run(e.build(e.metric(GOOD), mut))
    must(r.returncode == 2 and stat.S_ISFIFO(e.target.lstat().st_mode), "a non-regular target was replaced")


def fake_stat(e, pattern, uid=54321, fd_uid=None):
    """A stat that reports owner `uid` (default: a foreign one) for paths matching `pattern`; with
    `fd_uid` it also reports the capture descriptor (`%F %u`) as a regular file of that owner."""
    fd = f'case "$3" in "%F %u") echo "regular empty file {fd_uid}"; exit 0;; esac\n' if fd_uid is not None else ""
    return e.fake("stat.sh", fd + f'case "$4" in {pattern}) [ "$2" = %u ] && {{ echo {uid}; exit 0; }};; esac\n'
                  'exec /usr/bin/stat "$@"\n')


def chk_foreign_dir(tmp, mut=()):
    e = Env(tmp)
    fs = fake_stat(e, f"{e.dir}")
    r = e.run(e.build(e.metric(GOOD), [("stat_bin=/usr/bin/stat", f"stat_bin={fs}"), *mut]))
    must(r.returncode == 2 and not e.target.exists(), "foreign-owned directory accepted")


def chk_foreign_file(tmp, mut=()):
    e = Env(tmp)
    e.target.write_text("theirs\n")
    fs = fake_stat(e, "*/host_update.prom")
    r = e.run(e.build(e.metric(GOOD), [("stat_bin=/usr/bin/stat", f"stat_bin={fs}"), *mut]))
    must(r.returncode == 2 and e.target.read_text() == "theirs\n", "foreign-owned file replaced")


def chk_world_writable_dir(tmp, mut=()):
    e = Env(tmp)
    e.dir.chmod(0o777)
    r = e.run(e.build(e.metric(GOOD), mut))
    must(r.returncode == 2 and not e.target.exists(), "world-writable directory accepted")
    e.dir.chmod(0o1777)
    r = e.run(e.build(e.metric(GOOD), mut))
    must(r.returncode == 0, "a sticky shared directory must be accepted")


def chk_dir_modes(tmp, mut=()):
    # Rule: a directory with ANY group or world write bit is refused unless the sticky bit is set
    # (sticky: others cannot replace a file they do not own, and the file owner is checked too).
    for mode, ok in ((0o755, True), (0o1755, True), (0o775, False), (0o777, False), (0o770, False),
                     (0o1775, True), (0o1777, True)):
        (tmp / f"m{mode:o}").mkdir()
        e = Env(tmp / f"m{mode:o}")
        e.dir.chmod(mode)
        r = e.run(e.build(e.metric(GOOD), mut))
        must(r.returncode == (0 if ok else 2), f"mode {mode:o}: rc {r.returncode}")
        must(e.target.exists() == ok, f"mode {mode:o}: file presence")


def _start(e, script):
    return subprocess.Popen(["/bin/bash", str(script), str(e.dir), "web-1", "critical"],
                            env={"PATH": "/usr/bin:/bin", "HOME": str(e.work)},
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def chk_term_during_collector(tmp, mut=()):
    e = Env(tmp)
    pidf, ready = e.work / "pid", e.work / "ready"
    m = e.metric(body=f'echo $$ >{pidf}\ntouch {ready}\nexec sleep 60\n'.replace("\\n", "\n"))
    p = _start(e, e.build(m, mut))
    try:
        for _ in range(100):
            if ready.exists():
                break
            time.sleep(0.1)
        must(ready.exists(), "fake collector never started")
        t0 = time.time()
        p.send_signal(signal.SIGTERM)
        try:
            p.wait(timeout=20)
        except subprocess.TimeoutExpired:
            p.kill()
            raise AssertionError("TERM did not end the script")
        must(time.time() - t0 < 20, "slow")
    finally:
        if p.poll() is None:
            p.kill()
        p.communicate()
    must(p.returncode == 1, f"rc {p.returncode}")
    must(metric_lines(e) == {FAIL_PROM}, f"failure line not published after TERM: {e.dir.glob('*')}")
    must(sorted(x.name for x in e.dir.iterdir()) == ["host_update.prom"], "partial or temp files left")
    pid = int(pidf.read_text())
    for _ in range(40):
        try:
            state = Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1][0]
        except FileNotFoundError:
            state = "gone"
        if state in ("gone", "Z"):
            break
        time.sleep(0.1)
    must(state in ("gone", "Z"), "the collector child survived")


def chk_term_during_write(tmp, mut=()):
    e = Env(tmp)
    hook = ('printf \'%s\\n\' "$body" >"$tmp" || die "write failed"',
            'kill -TERM $$; printf \'%s\\n\' "$body" >"$tmp" || die "write failed"')
    r = e.run(e.build(e.metric(GOOD), [hook, *mut]))
    must(r.returncode == 1, f"rc {r.returncode}")
    must(metric_lines(e) == {FAIL_PROM}, "a TERM before the rename must publish the failure line, whole")
    must(sorted(x.name for x in e.dir.iterdir()) == ["host_update.prom"], "temp left")


def _inject(tmp, anchor, where, mut):
    """Run with `kill -TERM $$` injected before/after the unique line `anchor` of the script."""
    e = Env(tmp)
    new = f"kill -TERM $$\n{anchor}" if where == "before" else f"{anchor}\nkill -TERM $$"
    r = e.run(e.build(e.metric(GOOD), [(anchor, new), *mut]))
    return e, r


def chk_term_after_cleanup(tmp, mut=()):
    # (a) just after the collector cleanup block, while the output is parsed
    e, r = _inject(tmp, CAP_ANCHOR, "before", mut)
    must(r.returncode == 1 and metric_lines(e) == {FAIL_PROM}, f"rc {r.returncode}, lines {e.lines()}")


def chk_term_before_rename(tmp, mut=()):
    # (b) immediately before the pre-rename check
    e, r = _inject(tmp, "# A HUP, INT or TERM that arrived since the collector run (parsing, sorting, writing) is honored", "before", mut)
    must(r.returncode == 1 and metric_lines(e) == {FAIL_PROM}, f"rc {r.returncode}, lines {e.lines()}")
    must(sorted(x.name for x in e.dir.iterdir()) == ["host_update.prom"], "temp left")


def chk_term_inside_critical_section(tmp, mut=()):
    # (d) immediately before the mv: the signal is dropped, the file is whole and healthy, exit 0
    e, r = _inject(tmp, 'mv -T -f -- "$tmp" "$target" || die "cannot publish $target_name"', "before", mut)
    must(r.returncode == 0, f"rc {r.returncode}")
    must(metric_lines(e) == GOOD_PROM, "a signal inside the critical section changed the published file")
    must(sorted(x.name for x in e.dir.iterdir()) == ["host_update.prom"], "temp left")


def chk_term_after_rename(tmp, mut=()):
    # (c) after the rename: the file is whole and untouched, the run still exits 1
    e, r = _inject(tmp, "# After the rename the file is whole and is not touched again;", "before", mut)
    must(r.returncode == 1, f"rc {r.returncode}")
    must(metric_lines(e) == GOOD_PROM, "a TERM after the rename must not touch the published file")


def chk_uid0(tmp, mut=()):
    e = Env(tmp)
    fid = e.fake("id.sh", "echo 0\n")
    fs = fake_stat(e, f"{e.dir}", uid=0, fd_uid=0)  # root-owned directory and capture: only the uid check can refuse
    r = e.run(e.build(e.metric(GOOD), [("id_bin=/usr/bin/id", f"id_bin={fid}"),
                                      ("stat_bin=/usr/bin/stat", f"stat_bin={fs}"), *mut]))
    must(r.returncode == 2 and not e.target.exists(), "uid 0 accepted")


def chk_bad_args(tmp, mut=()):
    e = Env(tmp)
    s = e.build(e.metric(GOOD), mut)
    bad = [
        (),
        (str(e.dir), "web-1"),
        (str(e.dir), "web-1", "weird"),
        (str(e.dir), "we b", "critical"),
        (str(e.dir), "web-1", "critical", "extra"),
        ("relative/dir", "web-1", "critical"),
        (str(e.dir) + "/../textfile", "web-1", "critical"),
        (str(tmp / "missing"), "web-1", "critical"),
    ]
    for a in bad:
        r = subprocess.run(["/bin/bash", str(s), *a], env={"PATH": "/usr/bin:/bin"}, capture_output=True, timeout=30)
        must(r.returncode == 2, f"args {a} gave rc {r.returncode}")
    must(list(e.dir.iterdir()) == [], "a refused run wrote something")
    r = e.run(s, "textfile", "web-1", "critical", cwd=tmp)  # relative, and it exists
    must(r.returncode == 2 and list(e.dir.iterdir()) == [], "a relative directory was accepted")


MKTEMP = 'tmp=$(mktemp --suffix=.tmp -- "$dir/.host_update.XXXXXXXX") || die "cannot create a temp file in TEXTFILE_DIR"'

CAP_READ = "IFS= read -r -d '' -N \"$((max_bytes + 1))\" -u 9 out || : # MUTATE:cap-read"
SIGTRAP ="trap 'got_sig=1' HUP INT TERM # MUTATE:sigtrap"

# name -> (check, one mutation, or a list of them)
MUTANTS = {
    "name-allowlist": (chk_dropping, ("(host_update|host_reboot|host_unattended)_[a-z_]{1,64}$'", "(host_update|host_reboot|host_unattended|[a-z]+)_[a-z_]{1,64}$'")),
    "tag-key-allowlist": (chk_dropping, ("*) return 1 ;; # MUTATE:tagkey", "*) ;;")),
    "value-strict": (chk_dropping, ("[0-9]{1,15})i$'", "[0-9.e-]{1,15})i$'")),
    "value-anchor": (chk_injection, ("[0-9]{1,15})i$'", "[0-9]{1,15})i'")),
    "host-must-match": (chk_dropping, ('[ -z "$h" ] && [ "$v" = "$label" ] || return 1', '[ -z "$h" ] || return 1')),
    "tier-must-match": (chk_dropping, ('[ -z "$ti" ] && [ "$v" = "$tier" ] || return 1', '[ -z "$ti" ] || return 1')),
    "duplicate": (chk_dropping, ('[ -z "${seen[$key]+x}" ] || return 1', "true")),
    "empty-tag": (chk_dropping, ("*, | *,,*) return 1 ;;", "*, | *,,*) ;;")),
    "never-echoed": (chk_never_echoed, ("dropped=$((dropped + 1))", 'dropped=$((dropped + 1)); echo "dropped: $line" >&2')),
    "nul-deleted": (chk_nul_bytes, ("| tr '\\0' '\\001'", "| tr -d '\\0'")),
    "success-canonical": (chk_check_success_canonical, ("then return 1; fi # MUTATE:canonical-success", "then :; fi")),
    "size-cap": (chk_oversize, ('if [ "${#out}" -gt "$max_bytes" ]; then oversize=1; out=""; fi', ":")),
    "size-measured-after-load": (chk_trailing_lf_padding, (CAP_READ, 'out=$(head -c "$((max_bytes + 1))" <"$cap")')),
    "cap-reopened-by-pathname": (chk_cap_swapped_after_reap, (CAP_READ, 'out=$(head -c "$((max_bytes + 1))" <"$cap")')),
    "cap-read-unbounded-by-one": (chk_cap_grown_after_reap, ('-N "$((max_bytes + 1))"', '-N "$max_bytes"')),
    "cap-fd-not-checked": (chk_cap_fd_not_regular, ('*) die "the capture is not a regular file of ours" ;;', "*) : ;;")),
    "success-duplicate": (chk_success_order, ('[ -n "${seen[$key]+x}" ] || ', "")),
    "success-all": (chk_success_order, ("if [ \"$conv_name\" = host_update_check_success ] && { [ -n \"${seen[$key]+x}\" ] || [ \"$conv_val\" != 1 ]; }; then", "if false; then")),
    "line-cap": (chk_too_many_lines, ('[ "$overflow" -ne 0 ]', "false")),
    "failure-line": (chk_failure_line, ("# MUTATE:failure-line", ";kept=()")),
    "rc-checked": (chk_failure_line, ('[ "$rc" -ne 0 ] ||', "false ||")),
    "success-required": (chk_rc0_without_success, ('[ "$ok1" -ne 1 ]', "false")),
    "timeout": (chk_timeout, ('"$timeout_bin" --kill-after=10s "${run_timeout}s"', "")),
    "atomic": (chk_atomic, (MKTEMP, 'tmp="$target"; : >"$target"')),
    "atomic-first-run": (chk_atomic_no_prior_file, (MKTEMP, 'tmp="$target"; : >"$target"')),
    "stale-cleanup": (chk_atomic, ('[ "$stale_owner" = "$me" ] && rm -f -- "$stale"', "true")),
    "mode-0644": (chk_convert, ('chmod 0644 -- "$tmp" || die "chmod failed" # MUTATE:chmod', "true")),
    # the world-writable check also refuses a symlink (stat reports the link's own 0777), so the
    # mutant removes both: the symlink check is the one that names the reason
    "symlink-dir": (chk_symlink_dir, [('[ ! -L "$dir" ] || die "TEXTFILE_DIR is a symlink"', "true"),
                                      ('[ $((8#$dir_mode & 8#0022)) -ne 0 ] &&', "false &&")]),
    "symlink-file": (chk_symlink_file, ('[ ! -L "$target" ] || die "$target_name is a symlink"', "true")),
    "not-regular-file": (chk_fifo_target, ('[ -f "$target" ] || die "$target_name is not a regular file"', "true")),
    "foreign-dir": (chk_foreign_dir, ('0 | "$me") ;;', '*) ;;')),
    "foreign-file": (chk_foreign_file, ('[ "$file_owner" = "$me" ] || die "$target_name is owned by another user"', "true")),
    "world-writable": (chk_world_writable_dir, ('[ $((8#$dir_mode & 8#0022)) -ne 0 ] &&', "false &&")),
    "group-writable": (chk_dir_modes, ('8#0022', '8#0002')),
    "sticky-accepts": (chk_dir_modes, ('[ $((8#$dir_mode & 8#1000)) -eq 0 ]', "true")),
    "term-trap": (chk_term_during_collector, (SIGTRAP, "trap 'exit 1' HUP INT TERM")),
    "term-trap-write": (chk_term_during_write, (SIGTRAP, "trap 'exit 1' HUP INT TERM")),
    "term-after-cleanup": (chk_term_after_cleanup, ('if [ "$got_sig" -ne 0 ] && [ "$failed" -eq 0 ]; then # MUTATE:pre-rename', "if false; then")),
    "term-before-rename": (chk_term_before_rename, ('if [ "$got_sig" -ne 0 ] && [ "$failed" -eq 0 ]; then # MUTATE:pre-rename', "if false; then")),
    "term-write-phase": (chk_term_during_write, ('if [ "$got_sig" -ne 0 ] && [ "$failed" -eq 0 ]; then # MUTATE:pre-rename', "if false; then")),
    "term-after-rename": (chk_term_after_rename, ('if [ "$got_sig" -ne 0 ]; then failed=1; fi # MUTATE:post-rename', "true")),
    "critical-section": (chk_term_inside_critical_section, ("trap '' HUP INT TERM # MUTATE:crit-begin", "true")),
    "term-kills-group": (chk_term_during_collector, [("    sig_job TERM\n", "    true\n"), ("    sig_job KILL\n", "    true\n")]),
    "uid0": (chk_uid0, ('[ "$me" -ne 0 ] || die', "true || die")),
    "dir-dotdot": (chk_bad_args, ("*/../*) die", "*/../*) true")),
    "tier-arg": (chk_bad_args, ('*) die "tier must be critical or standard" ;;', "*) true ;;")),
    "abs-path": (chk_bad_args, ("[[ $dir =~ $dir_re ]] || die", "true || die")),
}

CHECKS = [chk_convert, chk_dropping, chk_never_echoed, chk_injection, chk_oversize, chk_cap_swapped_after_reap, chk_cap_grown_after_reap, chk_cap_fd_not_regular, chk_trailing_lf_padding, chk_success_order, chk_nul_bytes, chk_check_success_canonical, chk_endless_output,
          chk_too_many_lines, chk_failure_line, chk_rc0_without_success, chk_missing_metric_script,
          chk_timeout, chk_replaces_old_file, chk_atomic, chk_atomic_no_prior_file, chk_symlink_dir,
          chk_symlink_file, chk_fifo_target, chk_foreign_dir, chk_foreign_file, chk_world_writable_dir, chk_dir_modes, chk_term_during_collector,
          chk_term_during_write, chk_term_after_cleanup, chk_term_before_rename, chk_term_after_rename, chk_term_inside_critical_section, chk_uid0, chk_bad_args]


def test_script_exists_and_is_executable():
    assert SCRIPT.is_file() and os.access(SCRIPT, os.X_OK)
    assert SCRIPT.read_text(encoding="utf-8").startswith("#!/bin/bash\n")


def test_uid_is_not_root_for_the_real_runs():
    if ME == 0:
        pytest.fail("run the tests as an unprivileged user: the script refuses uid 0")


@pytest.mark.parametrize("check", CHECKS, ids=lambda c: c.__name__)
def test_guard(check, tmp_path):
    check(tmp_path)


@pytest.mark.parametrize("name", sorted(MUTANTS))
def test_mutant_is_caught(name, tmp_path):
    check, mutation = MUTANTS[name]
    (tmp_path / "ok").mkdir()
    (tmp_path / "bad").mkdir()
    check(tmp_path / "ok")
    mutations = mutation if isinstance(mutation, list) else [mutation]
    with pytest.raises(AssertionError):
        check(tmp_path / "bad", mutations)


def test_mutants_cover_every_check():
    covered = {c for c, _ in MUTANTS.values()}
    # these are plain behavior checks; a mutant exists for every guard that can be mutated in one line
    assert {chk_dropping, chk_injection, chk_oversize, chk_failure_line, chk_atomic, chk_symlink_dir,
            chk_foreign_file, chk_uid0, chk_bad_args, chk_timeout} <= covered


# ------------------------------------------------------------------ the Grafana rules
def _rules():
    data = yaml.safe_load(RULES.read_text(encoding="utf-8"))
    assert data["apiVersion"] == 1
    (group,) = data["groups"]
    assert group["folder"] == "Update Alerts"
    return {r["uid"]: r for r in group["rules"]}


def check_rule_file(rules):
    assert set(rules) == {"update-host-lists-stale", "update-host-check-failing", "update-host-textfile-absent"}
    for uid, r in rules.items():
        assert r["isPaused"] is True, uid
        q = next(d for d in r["data"] if d["refId"] == "A")
        assert q["datasourceUid"] == "prometheus", uid
        assert q["model"]["datasource"] == {"type": "prometheus", "uid": "prometheus"}, uid
        assert "influx" not in str(r["data"]).lower(), uid
        assert r["labels"] == {"severity": "warning", "tier": "P2", "source": "host", "alert_group": "updates",
                               "update_alert": "true", "phone": "false"}, uid
        assert r["execErrState"] == "Alerting", uid
        # the absence rule is the only one that must stay quiet on an empty result (see its comment)
        want = "OK" if uid == "update-host-textfile-absent" else "Alerting"
        assert r["noDataState"] == want, uid


def test_rule_file_all_paused_prometheus_uid():
    check_rule_file(_rules())


def test_rule_file_check_bites():
    for mutate in (lambda r: r["update-host-lists-stale"].__setitem__("isPaused", False),
                   lambda r: r["update-host-check-failing"]["data"][0].__setitem__("datasourceUid", "influxdb-twingate"),
                   lambda r: r["update-host-textfile-absent"]["labels"].__setitem__("phone", "true"),
                   lambda r: r["update-host-textfile-absent"].__setitem__("noDataState", "Alerting"),
                   lambda r: r["update-host-check-failing"].__setitem__("noDataState", "OK")):
        rules = _rules()
        mutate(rules)
        with pytest.raises(AssertionError):
            check_rule_file(rules)


def test_rule_expressions_keep_their_meaning():
    rules = _rules()
    ex = {u: next(d for d in r["data"] if d["refId"] == "A")["model"]["expr"] for u, r in rules.items()}
    assert "host_update_lists_age_seconds" in ex["update-host-lists-stale"]
    assert "host_update_check_success" in ex["update-host-check-failing"]
    c = lambda u: next(d for d in rules[u]["data"] if d["refId"] == "C")["model"]["conditions"][0]["evaluator"]
    assert c("update-host-lists-stale") == {"type": "gt", "params": [172800]}
    assert c("update-host-check-failing") == {"type": "lt", "params": [1]}
    absent = ex["update-host-textfile-absent"]
    assert "node_textfile_mtime_seconds" in absent and "host_update" in absent and "10800" in absent
    assert "up{" in absent and "unless" in absent


def _absent_expr():
    return next(d for d in _rules()["update-host-textfile-absent"]["data"] if d["refId"] == "A")["model"]["expr"]


PLACEHOLDER = "NOT_ENROLLED_EDIT_ME"
INSTANCES = ("web-1:9100", "192.0.2.10:9100", "host.example:9100", "NONE", "", ":9100", "localhost:9100")
# One entry: a literal name with a port. A dot is only allowed as the two-backslash form `\\.` that the
# YAML text carries (single-quoted YAML keeps both backslashes; the PromQL string then reads `\\` as
# one backslash, so the regex has `\.`, a literal dot). A bare dot is a regex wildcard: refused.
ENTRY_RE = r"[A-Za-z0-9](?:[A-Za-z0-9-]|\\\\\.)*:[0-9]{2,5}"


def selector_regex(expr):
    assert re.search(r'unless on \(instance\)', expr), "no missing-file branch"
    sels = re.findall(r'up\{instance=~"([^"]*)"\}', expr)
    assert len(sels) == 2 and len(set(sels)) == 1, "the missing-file and the down branch need one enrolled selector"
    assert re.search(r'up\{instance=~"[^"]*"\}\) == 0\) \+ 1', expr), "no down branch (up == 0) for enrolled instances"
    assert "node_textfile_mtime_seconds" in expr and "10800" in expr  # the stale branch is kept
    return sels[0]


def promql_regex(rx):
    """The regex Prometheus really sees: the PromQL double-quoted string turns `\\\\` into `\\`."""
    return rx.replace("\\\\", "\\")


def make_validator(entry=ENTRY_RE, skip_empty=False):
    """Validator for an ENROLLED regex: one host:port, or (host:port|host:port|...): every entry a
    literal name with a port, dots written escaped, no wildcard, no anchor, no empty alternative."""
    def validate(rx):
        inner = rx[1:-1] if rx.startswith("(") and rx.endswith(")") else rx
        assert inner, "empty regex"
        for e in inner.split("|"):
            if skip_empty and not e:
                continue
            assert re.fullmatch(entry, e), f"bad entry {e!r}"
        return True
    return validate


def check_rule_enrollment(expr, validate=None):
    """The rule test: the missing-file branch carries EITHER the exact shipped placeholder OR an
    enrolled regex that the strict validator accepts; anything else fails."""
    rx = selector_regex(expr)
    if rx == PLACEHOLDER:
        return "placeholder"
    (validate or make_validator())(rx)
    return "enrolled"


ENROLL_OK = ["web-1:9100", r"192\\.0\\.2\\.10:9100", "(web-1:9100|db-1:9100)",
             r"(web-1:9100|192\\.0\\.2\\.10:9100|a\\.example:9100)"]
ENROLL_BAD = [".*", ".+", ".+:9100", "(a:9100||b:9100)", "(web-1:9100|)", "(|web-1:9100)", "web-1", "^web-1:9100",
              "web-1:9100$", "web-.*:9100", "(web-1:9100|.*)", "web-[0-9]:9100", "NOT_ENROLLED_EDIT_M.", PLACEHOLDER, "",
              "192.0.2.10:9100", "(a.example:9100|b:9100)", r"192\.0\.2\.10:9100"]
# names that an enrolled regex must NOT match: dots are literal, not wildcards
LOOKALIKES = {r"192\\.0\\.2\\.10:9100": ["192x0y2z10:9100", "192.0.2.1:9100"],
              r"a\\.example:9100": ["aXexample:9100"],
              "(web-1:9100|db-1:9100)": ["web-2:9100", "xweb-1:9100", "web-1:9100x"]}


def run_enroll_cases(validate):
    for rx in ENROLL_OK:
        validate(rx)
    for rx in ENROLL_BAD:
        try:
            validate(rx)
        except AssertionError:
            continue
        raise AssertionError(f"validator accepted {rx!r}")


def check_lookalikes(validate):
    for rx, bad in LOOKALIKES.items():
        validate(rx)
        for name in bad:
            if re.fullmatch(promql_regex(rx), name):
                raise AssertionError(f"{rx!r} matches the lookalike {name!r}")
    # the real thing still matches
    assert re.fullmatch(promql_regex(r"192\\.0\\.2\\.10:9100"), "192.0.2.10:9100")


def test_rule_file_is_unenrolled_or_validly_enrolled():
    check_rule_enrollment(_absent_expr())


def test_placeholder_constant_matches_nothing():
    # an immutable fixture: the text the repo ships before enrollment
    assert PLACEHOLDER == "NOT_ENROLLED_EDIT_ME"
    assert re.fullmatch(r"[A-Za-z0-9_]+", PLACEHOLDER), "metacharacter in the placeholder"
    for inst in INSTANCES:
        assert not re.fullmatch(PLACEHOLDER, inst), inst


def test_rule_test_accepts_enrollment_and_rejects_everything_else():
    ex = _absent_expr()
    base = selector_regex(ex)
    for rx in ENROLL_OK:
        assert check_rule_enrollment(ex.replace(f'up{{instance=~"{base}"}}', f'up{{instance=~"{rx}"}}')) == "enrolled"
    for rx in ENROLL_BAD:
        if rx == PLACEHOLDER:
            continue
        with pytest.raises(AssertionError):
            check_rule_enrollment(ex.replace(f'up{{instance=~"{base}"}}', f'up{{instance=~"{rx}"}}'))
    with pytest.raises(AssertionError):
        check_rule_enrollment(ex.replace(f'up{{instance=~"{base}"}}', "up"))


class MiniProm:
    """A tiny PromQL evaluator for exactly the shape of the absence rule: instant vectors (dicts keyed
    by label set), selectors with =, != and =~, time(), max/min by (...), arithmetic with a number,
    non-bool comparison filters, `unless on (...)`, `and`, `or`. No server needed; precedence is
    PromQL's (comparison binds tighter than and/unless, which bind tighter than or)."""
    TOK = re.compile(r'\s*(?:(?P<num>\d+(?:\.\d+)?)|(?P<str>"(?:[^"\\]|\\.)*")|(?P<op>==|!=|>=|<=|=~|[><=+\-(){},])|(?P<id>[A-Za-z_][A-Za-z0-9_:]*))')

    def __init__(self, samples, now):
        self.samples, self.now = samples, now

    def evaluate(self, expr):  # (a method of this mini parser; it never calls Python's eval)
        self.t, pos = [], 0
        expr = expr.strip()
        while pos < len(expr):
            m = self.TOK.match(expr, pos)
            assert m and m.end() > pos, f"cannot tokenize at {expr[pos:pos + 20]!r}"
            self.t.append(m.group(m.lastgroup))
            pos = m.end()
        self.i = 0
        v = self.p_or()
        assert self.i == len(self.t), f"trailing tokens {self.t[self.i:]}"
        return v

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else None

    def take(self, want=None):
        tok = self.peek()
        assert tok is not None and (want is None or tok == want), f"expected {want!r}, got {tok!r}"
        self.i += 1
        return tok

    def p_or(self):
        left = self.p_set()
        while self.peek() == "or":
            self.take()
            right = self.p_set()
            left = {**{k: v for k, v in right.items() if k not in left}, **left}  # left wins on equal label sets
        return left

    def p_set(self):
        left = self.p_cmp()
        while self.peek() in ("and", "unless"):
            kind = self.take()
            on = None
            if self.peek() == "on":
                self.take(); self.take("(")
                on = [self.take()]
                while self.peek() == ",":
                    self.take(); on.append(self.take())
                self.take(")")
            right = self.p_cmp()

            def key(k):
                return frozenset((a, b) for a, b in k if on is None or a in on)
            rk = {key(k) for k in right}
            left = {k: v for k, v in left.items() if (key(k) in rk) == (kind == "and")}
        return left

    def p_cmp(self):
        left = self.p_add()
        if self.peek() in ("==", "!=", ">", "<", ">=", "<="):
            op = self.take()
            assert self.peek() != "bool", "bool is not part of the shipped shape"
            right = self.p_add()
            assert isinstance(right, float)
            f = {"==": lambda a, b: a == b, "!=": lambda a, b: a != b, ">": lambda a, b: a > b,
                 "<": lambda a, b: a < b, ">=": lambda a, b: a >= b, "<=": lambda a, b: a <= b}[op]
            left = {k: v for k, v in left.items() if f(v, right)}
        return left

    def p_add(self):
        left = self.p_atom()
        while self.peek() in ("+", "-"):
            op = self.take()
            right = self.p_atom()
            sign = 1 if op == "+" else -1
            if isinstance(left, float):
                left = {k: left + sign * v for k, v in right.items()}
            else:
                left = {k: v + sign * right for k, v in left.items()}
        return left

    def p_atom(self):
        tok = self.take()
        if tok == "(":
            v = self.p_or()
            self.take(")")
            return v
        if re.fullmatch(r"\d+(\.\d+)?", tok):
            return float(tok)
        if tok == "time":
            self.take("("); self.take(")")
            return float(self.now)
        if tok in ("max", "min"):
            self.take("by"); self.take("(")
            by = [self.take()]
            while self.peek() == ",":
                self.take(); by.append(self.take())
            self.take(")"); self.take("(")
            inner = self.p_or()
            self.take(")")
            groups = {}
            for k, v in inner.items():
                groups.setdefault(frozenset((a, b) for a, b in k if a in by), []).append(v)
            return {k: (max if tok == "max" else min)(vs) for k, vs in groups.items()}
        return self.selector(tok)

    def selector(self, name):
        matchers = []
        if self.peek() == "{":
            self.take()
            while self.peek() != "}":
                lab, op, val = self.take(), self.take(), self.take()
                matchers.append((lab, op, val[1:-1].replace("\\\\", "\\")))
                if self.peek() == ",":
                    self.take()
            self.take("}")
        out = {}
        for s in self.samples:
            if s["name"] != name:
                continue
            ok = True
            for lab, op, val in matchers:
                got = s["labels"].get(lab, "")
                ok = ok and ((op == "=" and got == val) or (op == "!=" and got != val)
                             or (op == "=~" and re.fullmatch(val, got) is not None))
            if ok:
                out[frozenset(s["labels"].items())] = float(s["value"])
        return out


NOW = 1_000_000
ENROLLED = "(web-1:9100|db-1:9100)"


def _s(name, value, **labels):
    return {"name": name, "value": value, "labels": labels}


def _up(inst, v, job="node"):
    return _s("up", v, instance=inst, job=job)


def _mt(inst, age, file="host_update.prom"):
    return _s("node_textfile_mtime_seconds", NOW - age, instance=inst, job="node", file=file)


# name -> (samples, the set of instances that must fire)
ABSENCE_CASES = {
    "healthy": ([_up("web-1:9100", 1), _mt("web-1:9100", 100)], set()),
    "stale file": ([_up("web-1:9100", 1), _mt("web-1:9100", 20000)], {"web-1:9100"}),
    "up without file": ([_up("web-1:9100", 1)], {"web-1:9100"}),
    "down": ([_up("db-1:9100", 0)], {"db-1:9100"}),
    "unenrolled up without file": ([_up("cache-1:9100", 1)], set()),
    "unenrolled down": ([_up("cache-1:9100", 0)], set()),
    "multi-job": ([_up("web-1:9100", 0, job="Computers"), _up("db-1:9100", 1, job="node"), _up("cache-1:9100", 1, job="AI"),
                   _up("ok-1:9100", 1, job="Security"), _mt("ok-1:9100", 5)], {"web-1:9100", "db-1:9100"}),
    "one instance in two jobs, one up one down, file fresh": (
        [_up("web-1:9100", 1, job="a"), _up("web-1:9100", 0, job="b"), _mt("web-1:9100", 60)], set()),
    "two file series, one fresh one stale": (
        [_up("web-1:9100", 1), _mt("web-1:9100", 60), _mt("web-1:9100", 20000, file="/old/host_update.prom")], {"web-1:9100"}),
    "other file only": ([_up("web-1:9100", 1), _s("node_textfile_mtime_seconds", NOW - 5, instance="web-1:9100", file="apt.prom")],
                        {"web-1:9100"}),
}


def absence_results(expr):
    got = {}
    for name, (samples, _want) in ABSENCE_CASES.items():
        vec = MiniProm(samples, NOW).evaluate(expr)
        got[name] = {dict(k)["instance"] for k, v in vec.items() if v > 0}
    return got


def absence_expected():
    return {name: want for name, (_s_, want) in ABSENCE_CASES.items()}


def _enrolled_expr(expr=None):
    expr = expr or _absent_expr()
    return expr.replace(f'up{{instance=~"{PLACEHOLDER}"}}', f'up{{instance=~"{ENROLLED}"}}')


def _nth(text, needle, n):
    idx = -1
    for _ in range(n + 1):
        idx = text.index(needle, idx + 1)
    return idx


def test_absence_rule_evaluates_to_the_expected_instances():
    assert absence_results(_enrolled_expr()) == absence_expected()


def test_shipped_placeholder_fires_only_for_stale_files():
    got = absence_results(_absent_expr())
    assert got["stale file"] == {"web-1:9100"} and got["up without file"] == set() and got["down"] == set()


def test_absence_evaluator_catches_union_breaking_mutants():
    expr = _enrolled_expr()
    first = _nth(expr, " or ", 0)
    second = _nth(expr, " or ", 1)
    down = expr.index("== 0) + 1")
    stale_max = expr.index("max by (instance) (time()")
    mutants = {
        "first or -> and": expr[:first] + " and " + expr[first + 4:],
        "second or -> and": expr[:second] + " and " + expr[second + 4:],
        "min by in the down branch": expr[:expr.rindex("max by (instance) (up{", 0, down)] + "min" + expr[expr.rindex("max by (instance) (up{", 0, down) + 3:],
        "min by in the stale branch": expr[:stale_max] + "min" + expr[stale_max + 3:],
        "no + 1": expr.replace(" + 1)", ")", 1),
        "down compares == 1": expr.replace("== 0) + 1", "== 1) + 1", 1),
    }
    for name, bad in mutants.items():
        assert bad != expr, name
        assert absence_results(bad) != absence_expected(), f"mutant not caught: {name}"


def test_absence_rule_has_a_down_branch_and_an_honest_comment():
    expr = _absent_expr()
    selector_regex(expr)  # two enrolled selectors, the == 0 branch
    base = selector_regex(expr)
    no_down = expr.replace(f' or ((max by (instance) (up{{instance=~"{base}"}}) == 0) + 1)', "")
    assert no_down != expr
    with pytest.raises(AssertionError):
        check_rule_enrollment(no_down)
    text = " ".join(RULES.read_text(encoding="utf-8").split())
    assert "removed from the Prometheus config" in text, "the comment must name the one uncovered case"
    assert "covered by the existing node_exporter" not in text and "covered by the infrastructure host-down rules" not in text
    doc = " ".join(DOC.read_text(encoding="utf-8").split())
    assert "removed from the Prometheus config" in doc and "up == 0" in doc


def test_enrolled_validator_accepts_and_rejects():
    run_enroll_cases(make_validator())


def test_enrolled_dots_are_literal_not_wildcards():
    check_lookalikes(make_validator())


@pytest.mark.parametrize("name,kw", [
    ("wildcards", {"entry": r"[A-Za-z0-9.*+\[\]-]+:9100"}),
    ("anchors", {"entry": r"[\^A-Za-z0-9.-]+:9100\$?"}),
    ("no-port", {"entry": r"[A-Za-z0-9](?:[A-Za-z0-9-]|\\\\\.)*(:[0-9]{2,5})?"}),
    ("empty-alternative", {"skip_empty": True}),
    ("bare-dot", {"entry": r"[A-Za-z0-9](?:[A-Za-z0-9.-]|\\\\\.)*:[0-9]{2,5}"}),
])
def test_enrolled_validator_mutants_are_caught(name, kw):
    with pytest.raises(AssertionError):
        run_enroll_cases(make_validator(**kw))


def test_lookalike_check_bites_on_a_wildcard_dot():
    # a validator that lets an unescaped dot through accepts a regex that matches the lookalike
    v = make_validator(entry=r"[A-Za-z0-9][A-Za-z0-9.-]*:[0-9]{2,5}")
    with pytest.raises(AssertionError):
        check_lookalikes(lambda rx: v(rx if rx != r"192\\.0\\.2\\.10:9100" else "192.0.2.10:9100") or
                         [LOOKALIKES.__setitem__("x", [])])
    assert re.fullmatch("192.0.2.10:9100", "192x0y2z10:9100")  # why it matters


def test_documented_enrollment_example_passes_the_rule_test_inside_the_rule():
    doc = DOC.read_text(encoding="utf-8")
    ex = re.findall(r'up\{instance=~"([^"]+)"\}', doc)
    enrolled = [x for x in ex if x != PLACEHOLDER]
    assert enrolled, "the doc has no enrollment example"
    assert any("\\\\." in x for x in enrolled), "the doc must show an escaped-dot example"
    base = selector_regex(_absent_expr())
    for rx in enrolled:
        expr = _absent_expr().replace(f'up{{instance=~"{base}"}}', f'up{{instance=~"{rx}"}}')
        assert check_rule_enrollment(expr) == "enrolled", rx
        # the YAML text the doc shows, put into the real YAML file text, parses to the same regex
        text = RULES.read_text(encoding="utf-8").replace(PLACEHOLDER, rx) if PLACEHOLDER in RULES.read_text(encoding="utf-8") else None
        if text is not None:
            data = yaml.safe_load(text)
            parsed = next(d for g in data["groups"] for r in g["rules"] if r["uid"] == "update-host-textfile-absent"
                          for d in r["data"] if d["refId"] == "A")["model"]["expr"]
            assert selector_regex(parsed) == rx
        check_lookalikes_for(rx)


def check_lookalikes_for(rx):
    for name in ("192x0y2z10:9100", "hostXexample:9100", "aXexample:9100"):
        assert not re.fullmatch(promql_regex(rx), name), (rx, name)


def test_docs_have_the_enrollment_step():
    flat = " ".join(DOC.read_text(encoding="utf-8").split())
    assert "NOT_ENROLLED_EDIT_ME" in flat and "enroll" in flat.lower()
    assert "NOT_ENROLLED_EDIT_ME" in RULES.read_text(encoding="utf-8")
    assert "world-writable" in flat and "group" in flat and "SIGTERM" in flat


def test_router_allow_list_has_the_new_title():
    import json
    wf = json.loads((REPO_ROOT / "n8n" / "grafana-alert-router.json").read_text(encoding="utf-8"))
    js = next(n["parameters"]["jsCode"] for n in wf["nodes"] if "ALLOWED_ALERTNAMES = [" in n.get("parameters", {}).get("jsCode", ""))
    listed = set(re.findall(r"'([^']*)'", re.search(r"const ALLOWED_ALERTNAMES = \[(.*?)\];", js, re.S).group(1)))
    for r in _rules().values():
        assert r["title"] in listed, r["title"]


# ------------------------------------------------------------------ the systemd units
def test_units_are_sandboxed_hourly_and_scoped():
    svc = SERVICE.read_text(encoding="utf-8")
    tim = TIMER.read_text(encoding="utf-8")
    for needle in ("Type=oneshot", "User=siem-hostupdate", "StateDirectory=host-update-metric",
                   "NoNewPrivileges=yes", "ProtectSystem=strict", "TimeoutStartSec=", "TimeoutStopSec=",
                   "PrivateNetwork=yes", "ReadWritePaths=/var/lib/prometheus/node-exporter",
                   "ExecStart=/opt/siem/scripts/host-update-textfile.sh /var/lib/prometheus/node-exporter "):
        assert needle in svc, needle
    assert "RandomizedDelaySec=" in tim and "OnCalendar=hourly" in tim and "Unit=host-update-textfile.service" in tim
    assert "WantedBy=timers.target" in tim
    # only ONE ReadWritePaths entry: the textfile dir
    assert len(re.findall(r"^ReadWritePaths=", svc, re.M)) == 1


def _install_section():
    text = DOC.read_text(encoding="utf-8")
    a = text.index("### Install (idempotent")
    b = text.index("## What was verified")
    return text[a:b]


def command_lines(text):
    """The command lines of the fenced blocks of `text`, in order; comments and blank lines dropped,
    so a word that survives only in a comment or in prose does not count."""
    out = []
    for m in re.finditer(r"```(\w*)\n(.*?)```", text, re.S):
        if m.group(1) not in ("sh", "ini"):
            continue
        out += [ln.strip() for ln in m.group(2).splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    return out


def _at(lines, prefix, start=0):
    for i in range(start, len(lines)):
        if lines[i].startswith(prefix):
            return i
    raise AssertionError(f"missing step: {prefix}")


def check_install_steps(sec):
    """The install is a sequence of reviewed commands: validate TEXTDIR first; per layout back up
    before editing, validate, restart, require is-active AND the metrics check, all before the timer."""
    install, rollback = sec.split("Rollback (removes everything", 1)
    rb_main, rb_ne = rollback.split("**Rollback of the node_exporter step.**", 1)
    L = command_lines(install)
    assert _at(L, 'case "$TEXTDIR"') < _at(L, "install -d")
    timer = _at(L, "systemctl enable --now host-update-textfile.timer")
    run = _at(L, "systemctl start host-update-textfile.service")
    curl = _at(L, "curl -s http://127.0.0.1:9100/metrics | grep node_textfile_mtime_seconds")
    assert run < curl < timer
    # Debian package: backup, hand edit (no sed), exactly one ARGS line, restart, active, check, timer
    # the backup name is collision-resistant (seconds plus mktemp), the exact path is kept and printed
    bak = _at(L, "BAK=$(mktemp /etc/default/prometheus-node-exporter.bak-")
    assert "%Y%m%dT%H%M%S" in L[bak] and ".XXXXXX" in L[bak], "backup name is not collision-resistant"
    assert L[bak + 1] == 'cp -p /etc/default/prometheus-node-exporter "$BAK"'
    assert L[bak + 2] == 'echo "backup saved as: $BAK"'
    edit = _at(L, "sudoedit /etc/default/prometheus-node-exporter")
    chk = _at(L, "grep -c '^ARGS=' /etc/default/prometheus-node-exporter")
    rst = _at(L, "systemctl restart prometheus-node-exporter")
    act = _at(L, "systemctl is-active prometheus-node-exporter")
    assert run < bak < edit < chk < rst < act < curl
    assert not any(ln.startswith("sed -i") for ln in L), "an in-place sed edit of the config"
    # hand-installed binary: systemctl edit with a named drop-in, empty ExecStart then the full one
    ed = _at(L, "systemctl edit --drop-in=textfile node_exporter")
    hrst = _at(L, "systemctl restart node_exporter")
    hact = _at(L, "systemctl is-active node_exporter")
    assert run < ed < hrst < hact < curl
    e0 = _at(L, "ExecStart=")
    assert L[e0] == "ExecStart=" and L[e0 + 1].startswith("ExecStart=/") and "--collector.textfile.directory=" in L[e0 + 1]
    # rollbacks: the exact drop-in file only, the dated backup, and a check after each restart
    R = command_lines(rb_ne)
    assert "rm -f /etc/systemd/system/node_exporter.service.d/textfile.conf" in R
    assert not any(re.match(r"rm\s+-\w*r", ln) or "override.conf" in ln for ln in R), "removes more than the drop-in"
    assert _at(R, "systemctl restart node_exporter") < _at(R, "systemctl is-active node_exporter")
    # the rollback restores the path saved (and printed) at install time, through the variable
    assert _at(R, "BAK=") < _at(R, 'cp -p "$BAK" /etc/default/prometheus-node-exporter') \
        < _at(R, "systemctl restart prometheus-node-exporter") < _at(R, "systemctl is-active prometheus-node-exporter")
    assert not any(".bak-$(date" in ln or ".bak-2" in ln for ln in R + L), "a day-granularity backup name"
    assert "systemctl disable --now host-update-textfile.timer" in command_lines(rb_main)


def test_install_section_has_the_node_exporter_flag_step():
    check_install_steps(_install_section())


def _delete(sec, line):
    assert sec.count(line) >= 1, line
    return sec.replace(line + "\n", "", 1)


def _swap(sec, a, b):
    assert sec.count(a + "\n") >= 1 and sec.count(b + "\n") >= 1, (a, b)
    return sec.replace(a + "\n", "@@A@@\n", 1).replace(b + "\n", a + "\n", 1).replace("@@A@@\n", b + "\n", 1)


def test_install_step_check_bites():
    sec = _install_section()
    bak = 'BAK=$(mktemp /etc/default/prometheus-node-exporter.bak-"$(date +%Y%m%dT%H%M%S)".XXXXXX)'
    mutants = {
        "no backup": _delete(sec, bak),
        "backup after edit": _swap(sec, bak, "sudoedit /etc/default/prometheus-node-exporter"),
        "day-granularity clobbering backup": sec.replace(bak, "BAK=/etc/default/prometheus-node-exporter.bak-$(date +%Y%m%d)", 1),
        "rollback ignores the saved path": sec.replace('cp -p "$BAK" /etc/default/prometheus-node-exporter', "cp -p /etc/default/prometheus-node-exporter.bak-20261130 /etc/default/prometheus-node-exporter", 1),
        "no printed path": _delete(sec, 'echo "backup saved as: $BAK"'),
        "no ARGS validation": _delete(sec, "grep -c '^ARGS=' /etc/default/prometheus-node-exporter"),
        "no is-active (package)": _delete(sec, "systemctl is-active prometheus-node-exporter"),
        "no is-active (binary)": _delete(sec, "systemctl is-active node_exporter"),
        "no metrics check": _delete(sec, "curl -s http://127.0.0.1:9100/metrics | grep node_textfile_mtime_seconds"),
        "timer before is-active": _swap(sec, "systemctl is-active prometheus-node-exporter", "systemctl enable --now host-update-textfile.timer"),
        "timer before the metrics check": _swap(sec, "curl -s http://127.0.0.1:9100/metrics | grep node_textfile_mtime_seconds", "systemctl enable --now host-update-textfile.timer"),
        "no named drop-in": sec.replace("systemctl edit --drop-in=textfile node_exporter", "systemctl edit node_exporter"),
        "no TEXTDIR validation": sec.replace('case "$TEXTDIR" in', 'echo "$TEXTDIR" in', 1),
        "rollback removes the directory": sec.replace("rm -f /etc/systemd/system/node_exporter.service.d/textfile.conf", "rm -rf /etc/systemd/system/node_exporter.service.d"),
        "sed edit": sec.replace("sudoedit /etc/default/prometheus-node-exporter", "sed -i s/a/b/ /etc/default/prometheus-node-exporter", 1),
        "comment only": sec.replace("systemctl is-active node_exporter\n", "# systemctl is-active node_exporter\n", 1),
    }
    for name, bad in mutants.items():
        assert bad != sec, name
        with pytest.raises(AssertionError):
            check_install_steps(bad)


def test_doc_and_script_state_the_trusted_producer_boundary():
    flat = " ".join(DOC.read_text(encoding="utf-8").split()).lower()
    head = " ".join(SCRIPT.read_text(encoding="utf-8").split("set -u", 1)[0].split()).lower()
    for text in (flat, head):
        assert "trusted producer" in text
        assert "forge" in text and "native" in text and "gather error" in text
        assert "privileged publisher" in text
    assert "sticky" in flat and "host_update_" in flat and "one purpose" in flat


def test_shipped_compose_node_exporter_reads_the_host_textfile_dir():
    svc = yaml.safe_load((REPO_ROOT / "docker" / "docker-compose.yml").read_text(encoding="utf-8"))["services"]["node-exporter"]
    assert "--collector.textfile.directory=/host/var/lib/node_exporter/textfile_collector" in svc["command"]
    assert "/:/host:ro,rslave" in svc["volumes"]  # the one read-only root mount already carries the directory


def test_doc_describes_delivery_not_undecided():
    flat = " ".join(DOC.read_text(encoding="utf-8").split())
    assert "Delivery is not decided" not in flat
    assert "host-update-textfile.sh" in flat and "textfile" in flat.lower()
    assert "host-update-textfile.service" in flat
