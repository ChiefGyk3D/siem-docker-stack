"""Guards for issue #225 stage S1: scripts/wazuh-alert-export.sh, a read-only export of Wazuh alert counts.

The script runs against a fake curl and a fake doppler placed first on PATH in a scratch directory;
it is never pointed at a real network. The fakes record what the script gave them (curl's argv and
stdin) so the tests can prove the token reaches curl only on stdin and never reaches the output or
the exported file. WZ_SCRIPT_UNDER_TEST points the same tests at a mutated copy, to prove a guard bites.
"""
import json
import os
import shutil
import stat
import subprocess

import pytest

from conftest import REPO_ROOT

SCRIPT = os.environ.get("WZ_SCRIPT_UNDER_TEST") or str(REPO_ROOT / "scripts" / "wazuh-alert-export.sh")
TOKEN = "glsa_FAKEtokenValue0123456789"
BASE = "http://grafana.invalid:3000"

FAKE_CURL = r'''#!/usr/bin/env bash
printf '%s\n' "$@" > "$FAKE_DIR/curl.argv"
# real curl reads a default .curlrc unless -q is its first option; model that, so a missing -q is visible
if [ "${1:-}" != "-q" ]; then
    for rc in "${CURL_HOME:-/nonexistent}/.curlrc" "${HOME:-/nonexistent}/.curlrc"; do
        [ ! -e "$rc" ] || echo honored > "$FAKE_DIR/curlrc.honored"
    done
fi
cat > "$FAKE_DIR/curl.stdin"
env > "$FAKE_DIR/curl.env"
if [ -n "${FAKE_CURL_EXIT:-}" ]; then echo "curl: (28) timed out" >&2; exit "$FAKE_CURL_EXIT"; fi
cat "$FAKE_DIR/body.json"
printf '\n%s' "${FAKE_CURL_CODE:-200}"
'''
FAKE_DOPPLER = r'''#!/usr/bin/env bash
printf '%s\n' "$@" > "$FAKE_DIR/doppler.argv"
if [ -n "${FAKE_DOPPLER_FAIL:-}" ]; then echo "not logged in" >&2; exit 1; fi
cat "$FAKE_DIR/token.txt"
'''
SENT = "__wazuh_export_missing__"   # the reserved text the script asks OpenSearch to use for a missing value
FIELDS = ("rule.id", "rule.description", "rule.level", "agent.name", "Count")


def answer(rows, fields=FIELDS):
    """rows: list of (rule_id, description, level, agent, count)."""
    cols = [[r[i] for r in rows] for i in range(5)]
    return {"results": {"A": {"status": 200, "frames": [
        {"schema": {"fields": [{"name": n} for n in fields]}, "data": {"values": cols}}]}}}


GOOD = [("5710", "sshd: attempt to login using a non-existent user", 5, "web01", 120),
        ("5710", "sshd: attempt to login using a non-existent user", 5, "db01", 30),
        ("550", "Integrity checksum changed.", 7, "web01", 9),
        ("504", "Agent disconnected.", 3, "db01", 2)]


@pytest.fixture
def env(tmp_path):
    d = tmp_path / "fake"
    d.mkdir()
    for name, body in (("curl", FAKE_CURL), ("doppler", FAKE_DOPPLER)):
        p = d / name
        p.write_text(body)
        p.chmod(p.stat().st_mode | stat.S_IXUSR)
    (d / "token.txt").write_text(TOKEN)
    out = tmp_path / "out"
    e = dict(os.environ)
    e.update(PATH=f"{d}:{os.environ['PATH']}", FAKE_DIR=str(d), GRAFANA_BASE_URL=BASE,
             WAZUH_EXPORT_ALLOW_HTTP="1", WAZUH_DS_UID="wazuh-ds", WAZUH_EXPORT_DIR=str(out))
    for k in ("FAKE_CURL_EXIT", "FAKE_CURL_CODE", "FAKE_DOPPLER_FAIL"):
        e.pop(k, None)
    return e, d, out


def run(env, body=None, args=(), script=None, **extra):
    e, d, _ = env
    if body is not None:
        (d / "body.json").write_text(body if isinstance(body, str) else json.dumps(body))
    if "FAKE_TOKEN" in extra:
        (d / "token.txt").write_text(extra.pop("FAKE_TOKEN"))
    e = {**e, **extra}
    for k in [k for k, v in e.items() if v is None]:
        del e[k]
    return subprocess.run(["bash", *args, script or SCRIPT], capture_output=True, text=True, env=e,
                          stdin=subprocess.DEVNULL, timeout=60, check=False)


def exported(out):
    files = list(out.glob("*/alert-counts.json")) if out.exists() else []
    return files[0] if len(files) == 1 else None


def test_happy_path_prints_counts_and_writes_private_file(env):
    r = run(env, answer(GOOD))
    assert r.returncode == 0, r.stderr
    out = r.stdout
    assert "alerts: 161" in out and "rules: 3" in out and "agents: 2" in out
    assert "5710" in out and "Integrity checksum changed." in out and "504" in out
    f = exported(env[2])
    assert f is not None
    assert stat.S_IMODE(f.stat().st_mode) == 0o600 and stat.S_IMODE(f.parent.stat().st_mode) == 0o700
    data = json.loads(f.read_text())
    assert len(data["rows"]) == 4 and data["total"] == 161 and data["window_days"] == 30
    assert {"rule_id", "description", "level", "agent", "count"} <= set(data["rows"][0])
    assert str(f) in out
    assert r.stderr == ""


def test_query_payload_is_read_only_aggregation(env):
    r = run(env, answer(GOOD), WAZUH_EXPORT_DAYS="7")
    assert r.returncode == 0, r.stderr
    argv = (env[1] / "curl.argv").read_text().split("\n")
    assert BASE + "/api/ds/query" in argv and "--max-time" in argv and "-K" in argv
    payload = json.loads(argv[argv.index("--data-binary") + 1])
    q = payload["queries"][0]
    assert q["datasource"]["uid"] == "wazuh-ds" and payload["from"] == "now-7d"
    aggs = q["bucketAggs"]
    assert [a["field"] for a in aggs] == ["rule.id", "rule.description", "rule.level", "agent.name"]
    # description under rule id, level under description, agent under level (nested, not siblings)
    assert [a.get("parent") for a in aggs] == [None, aggs[0]["id"], aggs[1]["id"], aggs[2]["id"]]
    assert len({a["id"] for a in aggs}) == 4
    # a deliberate missing-value bucket for every dimension, so no alert is silently dropped
    assert [a["settings"]["missing"] for a in aggs] == [SENT, SENT, "-1", SENT]
    assert q["metrics"] == [{"id": "1", "type": "count"}]
    assert json.loads(exported(env[2]).read_text())["window_days"] == 7


def test_token_only_on_stdin_never_printed(env):
    r = run(env, answer(GOOD))
    assert r.returncode == 0
    d = env[1]
    assert TOKEN not in r.stdout and TOKEN not in r.stderr
    assert TOKEN not in (d / "curl.argv").read_text()
    assert TOKEN not in (d / "doppler.argv").read_text()
    assert f"Authorization: Bearer {TOKEN}" in (d / "curl.stdin").read_text()
    assert TOKEN not in exported(env[2]).read_text()
    curl_env = (d / "curl.env").read_text()
    assert TOKEN not in curl_env and not any(ln.startswith("TOK=") for ln in curl_env.splitlines())


def test_token_not_printed_under_shell_tracing(env):
    r = run(env, answer(GOOD), args=("-x",))
    assert r.returncode == 0, r.stderr
    assert TOKEN not in r.stdout + r.stderr


def test_token_not_printed_under_tracing_on_failure(env):
    r = run(env, "{not json", args=("-x",))
    assert r.returncode == 1
    assert TOKEN not in r.stdout + r.stderr


def test_missing_token_fails_closed(env):
    r = run(env, answer(GOOD), FAKE_DOPPLER_FAIL="1")
    assert r.returncode == 1 and r.stdout == "" and "token" in r.stderr
    assert not (env[1] / "curl.stdin").exists() and exported(env[2]) is None
    r = run(env, answer(GOOD), FAKE_TOKEN="")
    assert r.returncode == 1 and "empty" in r.stderr and not (env[1] / "curl.stdin").exists()


@pytest.mark.parametrize("tok", ['abc"def', "abc\\def", "abc\ndef", "abc\x07def"])
def test_token_with_header_breaking_characters_refused(env, tok):
    r = run(env, answer(GOOD), FAKE_TOKEN=tok)
    assert r.returncode == 1 and not (env[1] / "curl.stdin").exists()


def test_plain_http_needs_explicit_opt_in(env):
    for v in (None, "0", "yes", ""):
        r = run(env, answer(GOOD), WAZUH_EXPORT_ALLOW_HTTP=v)
        assert r.returncode == 1 and r.stdout == "" and "WAZUH_EXPORT_ALLOW_HTTP" in r.stderr
        assert not (env[1] / "curl.stdin").exists()


def test_https_and_loopback_need_no_opt_in(env):
    for base in ("https://grafana.invalid:3000", "http://127.0.0.1:3000", "http://localhost:3000", "http://[::1]:3000"):
        r = run(env, answer(GOOD), WAZUH_EXPORT_ALLOW_HTTP=None, GRAFANA_BASE_URL=base,
                WAZUH_EXPORT_STAMP="s" + str(abs(hash(base))))
        assert r.returncode == 0, (base, r.stderr)


@pytest.mark.parametrize("base", ["", "ftp://h", "http://h:3000?x=1", "http://u:p@h", "http://h/x y",
                                  "http://h/$(id)", "file:///etc/passwd"])
def test_bad_address_refused(env, base):
    r = run(env, answer(GOOD), GRAFANA_BASE_URL=base)
    assert r.returncode == 1 and not (env[1] / "curl.stdin").exists()


def test_loopback_lookalike_needs_opt_in(env):
    r = run(env, answer(GOOD), WAZUH_EXPORT_ALLOW_HTTP=None, GRAFANA_BASE_URL="http://127.0.0.1.evil.com:3000")
    assert r.returncode == 1 and not (env[1] / "curl.stdin").exists()


@pytest.mark.parametrize("k,v", [("WAZUH_DS_UID", ""), ("WAZUH_DS_UID", "a b"), ("WAZUH_DS_UID", 'x"y'),
                                 ("WAZUH_EXPORT_DAYS", "0"), ("WAZUH_EXPORT_DAYS", "91"), ("WAZUH_EXPORT_DAYS", "3d"),
                                 ("WAZUH_FIELD_RULE_ID", 'rule.id"}'), ("WAZUH_FIELD_AGENT", ""),
                                 ("WAZUH_EXPORT_DS_TYPE", "a b")])
def test_bad_settings_refused_before_token_read(env, k, v):
    r = run(env, answer(GOOD), **{k: v})
    assert r.returncode == 1 and not (env[1] / "doppler.argv").exists()


def test_hostile_rule_names_are_stripped_in_output_and_file(env):
    evil = "ev\x1b[31mil\x07 ‮desc⁦ \x85x\x00y"
    rows = [("1\x1b", evil, 7, "ag\x1b]0;t\x07ent‎", 5), ("2", "z" * 500, "9", "a", 4)]
    r = run(env, answer(rows))
    assert r.returncode == 0, r.stderr
    f = exported(env[2])
    for text in (r.stdout, f.read_text()):
        for ch in ("\x1b", "\x07", "‮", "⁦", "\x85", "\x00", "‎"):
            assert ch not in text
    assert "z" * 200 not in r.stdout
    assert max(len(x) for x in r.stdout.splitlines()) < 400
    assert json.loads(f.read_text())["total"] == 9


def test_curl_failure_fails_closed(env):
    r = run(env, answer(GOOD), FAKE_CURL_EXIT="28")
    assert r.returncode == 1 and r.stdout == "" and "curl failed" in r.stderr and exported(env[2]) is None


def test_http_error_fails_closed(env):
    r = run(env, answer(GOOD), FAKE_CURL_CODE="401")
    assert r.returncode == 1 and "HTTP 401" in r.stderr and exported(env[2]) is None


@pytest.mark.parametrize("code", ["401", "500"])
def test_http_error_body_with_the_token_is_never_echoed(env, code):
    body = json.dumps({"message": f"bad credentials: Bearer {TOKEN}", "echo": TOKEN})
    r = run(env, body, FAKE_CURL_CODE=code)
    assert r.returncode == 1 and f"HTTP {code}" in r.stderr and exported(env[2]) is None
    for frag in (TOKEN, TOKEN[:12], TOKEN[-12:], "bad credentials"):
        assert frag not in r.stdout + r.stderr


@pytest.mark.parametrize("body", [
    "{not json", "[]", "null", {"message": "x"}, {"results": {}}, {"results": {"A": {"error": "boom"}}},
    {"results": {"A": {"frames": "no"}}}, {"results": {"A": {"frames": []}, "B": {"frames": []}}},
    answer(GOOD, fields=("a", "b", "c", "d", "Count")),
    answer([("1", "d", "x", "a", 1)]),                      # level not numeric
    answer([("1", "d", 5, "a", -3)]),                       # negative count
    answer([("1", "d", 5, "a", "many")]),                   # non-numeric count
    answer([("1", "d", 5, "a", 1.5)]),                      # fractional count
    answer([(None, "d", 5, "a", 1)]),                       # null rule id
])
def test_malformed_answer_fails_closed(env, body):
    r = run(env, body)
    assert r.returncode == 1 and r.stdout == "" and r.stderr.startswith("wazuh-alert-export:")
    assert exported(env[2]) is None
    assert TOKEN not in r.stderr


def test_ragged_columns_fail_closed(env):
    body = answer(GOOD)
    body["results"]["A"]["frames"][0]["data"]["values"][4].pop()
    r = run(env, body)
    assert r.returncode == 1 and exported(env[2]) is None


def test_empty_result_is_reported_not_exported(env):
    r = run(env, answer([]))
    assert r.returncode == 1 and "no Wazuh alerts" in r.stderr and exported(env[2]) is None


@pytest.mark.parametrize("n", [20000, 20001])
def test_too_many_rows_refuses_truncated_export(env, n):
    # exactly the cap can be the truncation boundary, so it is refused too
    rows = [(str(i), "d", 5, "a", 1) for i in range(n)]
    r = run(env, answer(rows))
    assert r.returncode == 1 and "truncated" in r.stderr and exported(env[2]) is None


def test_just_under_the_row_cap_is_accepted(env):
    rows = [(str(i % 400), "d", 5, f"agent{i}", 1) for i in range(19999)]   # under every aggregation size
    r = run(env, answer(rows))
    assert r.returncode == 0, r.stderr
    assert json.loads(exported(env[2]).read_text())["total"] == 19999


def test_missing_agent_shown_as_none(env):
    r = run(env, answer([("1", "d", 5, None, 3), ("1", "d", 5, "", 2)]))
    assert r.returncode == 0, r.stderr
    rows = json.loads(exported(env[2]).read_text())["rows"]
    assert all(x["agent"] == "(none)" for x in rows)


def test_existing_output_directory_is_not_reused(env):
    out = env[2]
    r1 = run(env, answer(GOOD))
    assert r1.returncode == 0
    r2 = run(env, answer(GOOD), WAZUH_EXPORT_STAMP=next(out.iterdir()).name.removeprefix("wazuh-export-"))
    assert r2.returncode == 1 and "exists" in r2.stderr


def test_unknown_argument_refused(env):
    p = subprocess.run(["bash", SCRIPT, "--x"], capture_output=True, text=True, env=env[0],
                       stdin=subprocess.DEVNULL, timeout=30, check=False)
    assert p.returncode == 1 and "usage" in p.stderr


# ---- Daybreak round 1 -------------------------------------------------------------------------

def test_symlinked_output_parent_refused(env, tmp_path):
    real = tmp_path / "real"
    real.mkdir(mode=0o700)
    link = tmp_path / "link"
    link.symlink_to(real)
    for parent in (link, link / "sub"):
        r = run(env, answer(GOOD), WAZUH_EXPORT_DIR=str(parent))
        assert r.returncode == 1 and "symlink" in r.stderr
        assert not (env[1] / "doppler.argv").exists()
    assert list(real.iterdir()) == []


@pytest.mark.parametrize("mode", [0o770, 0o707, 0o777])
def test_shared_writable_output_parent_refused(env, tmp_path, mode):
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(mode)
    r = run(env, answer(GOOD), WAZUH_EXPORT_DIR=str(shared))
    assert r.returncode == 1 and "writable" in r.stderr
    assert list(shared.iterdir()) == []


def test_relative_output_parent_refused(env):
    r = run(env, answer(GOOD), WAZUH_EXPORT_DIR="rel/dir")
    assert r.returncode == 1 and "absolute" in r.stderr


def test_private_existing_output_parent_is_accepted(env, tmp_path):
    mine = tmp_path / "mine"
    mine.mkdir(mode=0o700)
    r = run(env, answer(GOOD), WAZUH_EXPORT_DIR=str(mine))
    assert r.returncode == 0, r.stderr


def test_failure_after_output_is_built_leaves_nothing(env):
    # a jq that fails only for the summary step (the call that takes --argjson top): the export must not be left behind
    fake = env[1] / "jq"
    fake.write_text('#!/usr/bin/env bash\nfor a in "$@"; do [ "$a" = top ] && exit 1; done\n'
                    f'exec {shutil.which("jq")} "$@"\n')
    fake.chmod(0o755)
    r = run(env, answer(GOOD))
    assert r.returncode == 1 and "could not format" in r.stderr
    out = env[2]
    assert out.exists() and list(out.iterdir()) == []


def _refused_saturated(r, env):
    assert r.returncode == 1 and "size limit" in r.stderr and r.stdout == "" and exported(env[2]) is None
    assert not env[2].exists() or list(env[2].iterdir()) == []


def test_description_aggregation_limit_refused(env):
    rows = [("1", f"description-{c}", 1 + i, "agent", 10 - i) for i, c in enumerate("abc")]
    _refused_saturated(run(env, answer(rows)), env)


def test_level_aggregation_limit_refused(env):
    rows = [("1", "same", lvl, "agent", 10) for lvl in (3, 4, 5)]
    _refused_saturated(run(env, answer(rows)), env)


def test_saturation_is_judged_on_raw_values_not_truncated_ones(env):
    prefix = "x" * 200   # three buckets that look identical after the text is cut to 200 characters
    rows = [("1", prefix + "-a", 5, "agent", 3), ("1", prefix + "-b", 5, "agent", 2), ("1", prefix + "-c", 5, "agent", 1)]
    _refused_saturated(run(env, answer(rows)), env)


def test_agent_aggregation_limit_refused_per_bucket(env):
    rows = [("1", "d", 5, f"agent{i}", 1) for i in range(200)]
    _refused_saturated(run(env, answer(rows)), env)
    # many agents across different buckets is fine: the limit applies per rule, description and level
    rows = [(str(i // 100), "d", 5, f"agent{i}", 1) for i in range(300)]
    r = run(env, answer(rows), WAZUH_EXPORT_STAMP="ok")
    assert r.returncode == 0, r.stderr


def test_rule_aggregation_limit_refused(env):
    _refused_saturated(run(env, answer([(str(i), "d", 5, "a", 1) for i in range(500)])), env)
    r = run(env, answer([(str(i), "d", 5, "a", 1) for i in range(499)]), WAZUH_EXPORT_STAMP="ok")
    assert r.returncode == 0, r.stderr


def test_all_four_configured_sizes_recorded_in_file(env):
    r = run(env, answer(GOOD))
    assert r.returncode == 0, r.stderr
    assert json.loads(exported(env[2]).read_text())["terms_sizes"] == {
        "rules": 500, "descriptions": 3, "levels": 3, "agents": 200}


def test_below_aggregation_limits_accepted(env):
    rows = [("1", "a", 3, "agent", 10), ("1", "b", 3, "agent", 5), ("2", "c", 3, "agent", 1), ("2", "c", 4, "agent", 1)]
    r = run(env, answer(rows))
    assert r.returncode == 0 and "WARNING" not in r.stdout


@pytest.mark.parametrize("bad", [
    answer([("1", "d", 16, "a", 1)]),                           # level above Wazuh's 0-15
    answer([("1", "d", "99", "a", 1)]),
    answer([("1", "d", 5, "a", 9007199254740992)]),             # count beyond 2^53-1
    answer([("1", "d", 5, "a", 9007199254740993)]),
])
def test_out_of_range_numbers_refused(env, bad):
    r = run(env, bad)
    assert r.returncode == 1 and exported(env[2]) is None


def test_huge_exponent_number_refused(env):
    body = json.dumps(answer([("1", "d", 5, "a", 1)])).replace("[1]]", "[1e999]]")
    assert "1e999" in body
    r = run(env, body)
    assert r.returncode == 1 and exported(env[2]) is None


def test_total_beyond_safe_integer_refused(env):
    r = run(env, answer([("1", "d", 5, "a", 5 * 10**15), ("2", "d", 5, "a", 5 * 10**15)]))
    assert r.returncode == 1 and exported(env[2]) is None


def test_numbers_at_the_bounds_are_accepted(env):
    r = run(env, answer([("1", "d", 15, "a", 9007199254740991), ("2", "d", 0, "a", 0)]))
    assert r.returncode == 0, r.stderr


# ---- Daybreak round 2 -------------------------------------------------------------------------

def _unsafe_ancestor(tmp_path, mode):
    shared = tmp_path / "shared"
    shared.mkdir()
    inner = shared / "mine"
    inner.mkdir(mode=0o700)
    shared.chmod(mode)
    return shared, inner


@pytest.mark.parametrize("mode", [0o770, 0o707, 0o777])
def test_unsafe_ancestor_refused_even_when_parent_is_private(env, tmp_path, mode):
    shared, inner = _unsafe_ancestor(tmp_path, mode)
    try:
        for target in (inner, inner / "new" / "deeper"):
            r = run(env, answer(GOOD), WAZUH_EXPORT_DIR=str(target))
            assert r.returncode == 1 and "writable" in r.stderr
            assert not (env[1] / "doppler.argv").exists()
        assert list(inner.iterdir()) == []
    finally:
        shared.chmod(0o700)


def test_mutant_without_ancestor_check_lets_unsafe_ancestor_through(env, tmp_path):
    # proves the guard test above bites: with the ancestor check dropped the same layout is accepted
    src = open(SCRIPT).read()
    marker = 'check_ancestor "$acc"'
    assert src.count(marker) == 1
    mutant = tmp_path / "mutant.sh"
    mutant.write_text(src.replace(marker, ":"))
    shared, inner = _unsafe_ancestor(tmp_path, 0o777)
    try:
        r = run(env, answer(GOOD), script=str(mutant), WAZUH_EXPORT_DIR=str(inner))
        assert r.returncode == 0, r.stderr
    finally:
        shared.chmod(0o700)


def _stale(parent, name, age=7200, mode=0o700):
    d = parent / name
    d.mkdir()
    (d / "alert-counts.json").write_text("{}")
    d.chmod(mode)
    t = os.stat(d).st_mtime - age
    os.utime(d, (t, t))
    return d


def test_stale_temp_dirs_of_a_killed_run_are_removed_by_the_next_run(env):
    out = env[2]
    out.mkdir(mode=0o700)
    stale = _stale(out, ".wazuh-export-tmp.AbC123")
    fresh = _stale(out, ".wazuh-export-tmp.fresh1", age=0)            # may belong to a running export
    odd = _stale(out, ".wazuh-export-tmp.not-valid")                  # name is not mktemp's shape
    open_mode = _stale(out, ".wazuh-export-tmp.Open12", mode=0o755)   # not owner-only
    target = out.parent / "elsewhere"
    target.mkdir()
    (target / "keep").write_text("x")
    link = out / ".wazuh-export-tmp.Link12"
    link.symlink_to(target)
    r = run(env, answer(GOOD))
    assert r.returncode == 0, r.stderr
    assert not stale.exists()
    assert fresh.exists() and odd.exists() and open_mode.exists()
    assert link.is_symlink() and (target / "keep").exists()


# ---- Copilot review on PR 278 -----------------------------------------------------------------

def test_curl_gets_dash_q_first_and_ignores_a_hostile_curlrc(env, tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    (home / ".curlrc").write_text("trace-ascii = /dev/stderr\n")
    r = run(env, answer(GOOD), HOME=str(home), CURL_HOME=str(home))
    assert r.returncode == 0, r.stderr
    argv = (env[1] / "curl.argv").read_text().split("\n")
    assert argv[0] == "-q"
    assert not (env[1] / "curlrc.honored").exists()
    assert TOKEN not in r.stdout + r.stderr


def test_missing_values_are_flagged_and_stay_distinct_from_real_values(env):
    # real values that look like the display labels must not merge with genuinely missing ones
    rows = [("1", SENT, 5, SENT, 7), ("1", "(blank)", 5, "(none)", 11), ("2", "(missing)", 5, "(missing)", 13),
            (SENT, "d", 5, "web01", 2), ("(missing)", "d", 5, "web01", 3)]
    r = run(env, answer(rows))
    assert r.returncode == 0, r.stderr
    got = json.loads(exported(env[2]).read_text())["rows"]
    key = {(x["rule_id"], x["rule_id_missing"], x["description"], x["description_missing"],
            x["agent"], x["agent_missing"]): x["count"] for x in got}
    assert key == {
        ("1", False, "(blank)", True, "(none)", True): 7,
        ("1", False, "(blank)", False, "(none)", False): 11,
        ("2", False, "(missing)", False, "(missing)", False): 13,
        ("(missing)", True, "d", False, "web01", False): 2,
        ("(missing)", False, "d", False, "web01", False): 3}


def test_empty_description_and_agent_count_as_missing(env):
    r = run(env, answer([("1", None, 5, "", 2)]))
    assert r.returncode == 0, r.stderr
    x = json.loads(exported(env[2]).read_text())["rows"][0]
    assert x["description_missing"] is True and x["agent_missing"] is True


def test_alerts_without_a_rule_level_are_refused_not_dropped(env):
    r = run(env, answer([("1", "d", -1, "a", 4)]))      # the level sentinel: such alerts exist
    assert r.returncode == 1 and "level" in r.stderr and exported(env[2]) is None


@pytest.mark.parametrize("body", [
    answer(GOOD, fields=("a", TOKEN, "c", "d", "Count")),                       # token echoed as a column name
    answer(GOOD, fields=(TOKEN + "x", "b", "c", "d", "Count")),
    {"results": {"A": {"frames": [TOKEN]}}},                                    # token where jq must index
    {"results": {"A": {"frames": [{"schema": {"fields": TOKEN}, "data": {"values": [TOKEN]}}]}}},
    TOKEN,                                                                      # not JSON at all
])
def test_parse_failure_never_echoes_response_text(env, body):
    r = run(env, body if not isinstance(body, str) else '{"x": "' + body + '" nope')
    assert r.returncode == 1 and r.stderr.startswith("wazuh-alert-export:")
    for frag in (TOKEN, TOKEN[:12], TOKEN[-12:]):
        assert frag not in r.stdout + r.stderr
    assert exported(env[2]) is None
