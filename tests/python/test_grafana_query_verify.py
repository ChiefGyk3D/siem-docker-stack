"""lib-grafana-query.sh: query and url checks through a fake ssh and curl."""

import os
import re
import subprocess
from pathlib import Path

import pytest

import grafana_fakes as gf

ROOT = Path(__file__).resolve().parents[2]
LIB = ROOT / "scripts/live-deploy/lib-grafana-query.sh"

FAKE_SSH = """#!/usr/bin/env python3
import os, shlex, sys
command = sys.argv[-1]
with open(os.path.join(os.environ['G_STATE_DIR'], 'ssh.log'), 'a') as log:
    log.write(command + '\\n' + ' '.join(sys.argv) + '\\n')
words = shlex.split(command)
index = words.index('curl')
os.execv(sys.executable, [sys.executable, os.environ['FAKE_GRAFANA'], *words[index + 1:]])
"""

DRIVER = """set -euo pipefail
grafana=grafana REMOTE_TIMEOUT=30 host=user@example key=/example/key
remote() { timeout "${2:-$REMOTE_TIMEOUT}" ssh -i "$key" -o BatchMode=yes -- "$host" "$1"; }
grafana_token_private=${GRAFANA_VERIFY_TOKEN-}
unset GRAFANA_VERIFY_TOKEN
source "$LIB"
"$@"
"""


def call(tmp_path, *args, token=gf.TOKEN, **env):
    ssh = tmp_path / "ssh"
    ssh.write_text(FAKE_SSH)
    ssh.chmod(0o755)
    fake = gf.write_fake(tmp_path)
    environment = dict(os.environ, PATH=f"{tmp_path}:{os.environ['PATH']}", LIB=str(LIB),
                       **gf.base_env(tmp_path, fake), G_RESTARTED="1", **env)
    if token is None:
        environment.pop("GRAFANA_VERIFY_TOKEN")
    else:
        environment["GRAFANA_VERIFY_TOKEN"] = token
    result = subprocess.run(["bash", "-c", DRIVER, "driver", *args], capture_output=True, text=True,
                            env=environment, timeout=30)
    log = tmp_path / "ssh.log"
    return result, log.read_text() if log.exists() else ""


def query(tmp_path, case, uid="influxdb-pfsense", **env):
    return call(tmp_path, "grafana_datasource_query_check", uid, G_QUERY_POST=case, **env)


@pytest.mark.parametrize("case,rc,summary", [
    ("ok", 0, "status=200 class=ok rows=1"),
    ("403", 1, "status=403 class=auth rows=0"),
    ("401", 1, "status=401 class=auth rows=0"),
    ("downstream400", 1, "status=400 class=query_error rows=0"),
    ("500", 1, "status=500 class=server rows=0"),
    ("empty", 1, "status=200 class=empty rows=0"),
    ("empty_columns", 1, "status=200 class=empty rows=0"),
    ("no_frames", 1, "status=200 class=empty rows=0"),
    ("error200", 1, "status=200 class=query_error rows=0"),
    ("html", 1, "status=200 class=bad_response rows=0"),
    ("status500_frames", 1, "status=200 class=query_error rows=0"),
    ("no_status_ok", 0, "status=200 class=ok rows=1"),
    ("ragged", 1, "status=200 class=bad_response rows=0"),
    ("values_not_list", 1, "status=200 class=bad_response rows=0"),
    ("column_not_list", 1, "status=200 class=bad_response rows=0"),
    ("frames_not_list", 1, "status=200 class=bad_response rows=0"),
])
def test_query_check_classifies_responses(tmp_path, case, rc, summary):
    result, _ = query(tmp_path, case)
    assert result.returncode == rc, result.stderr
    assert result.stdout.strip() == summary
    assert gf.TOKEN not in result.stdout + result.stderr
    # Only the summary is printed, never the raw body or the downstream text.
    assert "connection refused" not in result.stdout + result.stderr
    assert "Permissions needed" not in result.stdout + result.stderr


def test_token_only_on_stdin_never_in_argv(tmp_path):
    result, log = query(tmp_path, "ok")
    assert result.returncode == 0
    assert "curl" in log and "-H @-" in log
    assert gf.TOKEN not in log
    assert "Authorization" not in log


def test_request_shape(tmp_path):
    _, log = query(tmp_path, "ok", uid="influxdb-unifi")
    command = log.splitlines()[0]
    assert "-X POST" in command and "http://localhost:3000/api/ds/query" in command
    assert '"datasource":{"uid":"influxdb-unifi"}' in command
    assert '"query":"SHOW MEASUREMENTS LIMIT 1"' in command and '"from":"now-5m"' in command


def test_wrong_token_is_refused_by_the_fake(tmp_path):
    result, _ = query(tmp_path, "ok", token="glsa_someOTHERtoken0123456789")
    assert result.returncode == 1 and "class=auth" in result.stdout


@pytest.mark.parametrize("token", [None, "", "short", "bad token with space", "tok\nen12345678", "x$(id)abcdefgh"])
def test_missing_or_bad_token_makes_no_request(tmp_path, token):
    result, log = query(tmp_path, "ok", token=token)
    assert result.returncode == 1
    assert "GRAFANA_VERIFY_TOKEN" in result.stderr
    assert log == ""
    if token:
        assert token not in result.stdout + result.stderr


@pytest.mark.parametrize("uid", ["", "a b", "a;id", "$(id)", "a'b", 'a"b', "../x", "a" * 41, "a\nb"])
def test_bad_uid_is_refused_before_ssh(tmp_path, uid):
    for function in ("grafana_datasource_query_check", "grafana_datasource_url"):
        result, log = call(tmp_path, function, uid)
        assert result.returncode == 1 and "invalid datasource uid" in result.stderr
        assert log == ""


def test_wrong_arity_is_refused(tmp_path):
    result, log = call(tmp_path, "grafana_datasource_query_check", "a", "b")
    assert result.returncode == 1 and log == ""


def test_url_prints_only_the_url(tmp_path):
    result, log = call(tmp_path, "grafana_datasource_url", "influxdb-pfsense", G_URL_POST=gf.NEW_URL)
    assert result.returncode == 0
    assert result.stdout == gf.NEW_URL + "\n"
    assert "/api/datasources/uid/influxdb-pfsense" in log and "-X GET" in log
    assert gf.TOKEN not in log


@pytest.mark.parametrize("status", ["401", "403"])
def test_url_refused_prints_no_url(tmp_path, status):
    result, _ = call(tmp_path, "grafana_datasource_url", "influxdb-pfsense", G_DS=status)
    assert result.returncode == 1
    assert result.stdout == ""
    assert f"status={status} class=auth" in result.stderr


TRACE_DRIVER = """set -euo pipefail
grafana=grafana REMOTE_TIMEOUT=30 host=user@example key=/example/key
remote() { timeout "${2:-$REMOTE_TIMEOUT}" ssh -i "$key" -o BatchMode=yes -- "$host" "$1"; }
grafana_token_private=${GRAFANA_VERIFY_TOKEN-}
unset GRAFANA_VERIFY_TOKEN
source "$LIB"
set -x
"$@"
"""


@pytest.mark.parametrize("function,args", [
    ("grafana_datasource_query_check", ("influxdb-pfsense",)),
    ("grafana_datasource_url", ("influxdb-pfsense",)),
    ("grafana_token_check", ()),
    ("_grafana_token_ok", ()),
])
def test_functions_refuse_under_xtrace_without_expanding_the_token(tmp_path, function, args):
    ssh = tmp_path / "ssh"
    ssh.write_text(FAKE_SSH)
    ssh.chmod(0o755)
    fake = gf.write_fake(tmp_path)
    environment = dict(os.environ, PATH=f"{tmp_path}:{os.environ['PATH']}", LIB=str(LIB),
                       **gf.base_env(tmp_path, fake), G_RESTARTED="1")
    result = subprocess.run(["bash", "-c", TRACE_DRIVER, "driver", function, *args], capture_output=True,
                            text=True, env=environment, timeout=30)
    assert result.returncode == 1
    assert gf.TOKEN not in result.stdout + result.stderr
    assert not (tmp_path / "ssh.log").exists()


def test_user_check(tmp_path):
    ok, _ = call(tmp_path, "grafana_token_check")
    assert ok.returncode == 0
    denied, _ = call(tmp_path, "grafana_token_check", G_USER="403")
    assert denied.returncode == 1 and "class=auth" in denied.stdout
    assert not re.search(r"sa-viewer", denied.stdout + denied.stderr)
