"""Apply preflight must fail closed and never alter the remote host."""

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

import grafana_fakes as gf

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/live-deploy/apply-influx-alias.sh"
CID = "a" * 64
OTHER = "b" * 64

FAKE_SSH = """#!/usr/bin/env python3
import json, os, sys
scenario = os.environ['SCENARIO']
command = sys.argv[-1]
with open(os.environ['FAKE_SSH_LOG'], 'a') as log:
    log.write(command + '\\n')
if scenario == 'ssh_down':
    sys.exit(255)
if ' curl ' in command:
    import shlex
    words = shlex.split(command)
    os.execv(sys.executable, [sys.executable, os.environ['FAKE_GRAFANA'], *words[words.index('curl') + 1:]])
if "compose -f 'docker-compose.yml' ps -q" in command:
    if scenario == 'no_container':
        sys.exit(0)
    print(os.environ['CID'])
elif '[ -f ' in command and '[ ! -L ' in command and 'sha256sum' not in command:
    sys.exit(0)
elif '.Mounts' in command:
    if 'grafana' in command:
        assert 'println (json .Source) (json .Destination)' in command
        for source, dest in json.loads(os.environ['MOUNTS']):
            print(json.dumps(source), json.dumps(dest))
    else:
        assert '.Destination' in command and '/var/lib/influxdb' in command
        if scenario != 'missing_mount':
            print('tmpfs' if scenario == 'temporary' else 'volume', '"/data"')
elif 'GF_PATHS_PROVISIONING' in command:
    print('/etc/grafana/provisioning')
elif 'SHOW MEASUREMENTS' in command:
    print('name,name\\nmeasurements,first')
elif "range .Config.Env" in command:
    assert '{{println .}}' not in command
    auth = {'auth_enabled': 'true', 'auth_unset': None}.get(scenario, 'true' if scenario.startswith('enabled_') else 'false')
    if auth is not None:
        print(auth)
    if scenario == 'auth_twice':
        print('true')
elif 'INFLUX_PASSWORD' in command:
    import shlex
    names = ('GRAFANA_INFLUX_USER', 'GRAFANA_INFLUX_PASSWORD') if 'grafana' in command else ('INFLUX_USERNAME', 'INFLUX_PASSWORD')
    env = {name: 'x' for name in names} if scenario != 'auth_enabled' else {}
    if scenario[8:] in names:
        env[scenario[8:]] = ''
    os.execve('/bin/sh', shlex.split(command)[3:], env)
elif 'docker ps -aq' in command:
    print(os.environ['CID'] + ' /influx influxdb abc')
    if scenario == 'alias_owned':
        print(os.environ['OTHER'] + ' /other other siem-influxdb')
    elif scenario == 'name_owned':
        print(os.environ['OTHER'] + ' /siem-influxdb x')
    elif scenario == 'self_owned':
        print(os.environ['CID'][:12] + ' /influx siem-influxdb')
    else:
        print(os.environ['OTHER'] + ' /other other')
elif 'SHOW DATABASES' in command:
    if scenario == 'query_fails':
        sys.exit(1)
    if scenario == 'query_empty':
        print('name,name')
    else:
        print('name,name\\ndatabases,_internal\\ndatabases,siem')
else:
    sys.exit(97)
"""


DS = "/srv/grafana/provisioning/datasources"
PARENT = ("/srv/grafana/provisioning", "/etc/grafana/provisioning")


def run(tmp_path, scenario, mounts=((DS, "/etc/grafana/provisioning/datasources"),), directory=DS, extra=(),
        token=gf.TOKEN, script=SCRIPT, bash_flags=(), **grafana_env):
    log = tmp_path / "calls"
    ssh = tmp_path / "ssh"
    ssh.write_text(FAKE_SSH)
    ssh.chmod(0o755)
    env = dict(os.environ, PATH=f"{tmp_path}:{os.environ['PATH']}",
               MOUNTS=json.dumps(mounts), FAKE_SSH_LOG=str(log), SCENARIO=scenario, CID=CID, OTHER=OTHER,
               **gf.base_env(tmp_path, gf.write_fake(tmp_path)), **grafana_env)
    if token is None:
        env.pop("GRAFANA_VERIFY_TOKEN")
    else:
        env["GRAFANA_VERIFY_TOKEN"] = token
    result = subprocess.run(
        ["bash", *bash_flags, str(script), "--apply", "--host", "user@example", "--key", "/example/key",
         "--compose-dir", "/example/compose", "--service", "influxdb",
         "--grafana-container", "grafana", "--network", "example-network",
         "--datasources-dir", directory, *extra],
        capture_output=True, text=True, env=env, timeout=20,
    )
    calls = log.read_text().splitlines() if log.exists() else []
    return result, calls


def assert_read_only(calls):
    for call in calls:
        assert not ("docker compose " in call and " up " in call)
        for forbidden in ("cat >", "docker compose up", "restart", " rm ", "sed -i",
                          " mv ", " cp ", "docker network connect", "docker stop"):
            assert forbidden not in call, call


def test_preflight_passes_then_attempts_backup_checksum(tmp_path):
    # The stub knows only the preflight commands; the first later call fails.
    result, calls = run(tmp_path, "ok")
    assert "Preflight passed." in result.stdout
    assert result.returncode != 0
    assert len(calls) == 16
    assert "sha256sum" in calls[15]
    assert_read_only(calls[:15])


@pytest.mark.parametrize("mounts,expected", [
    ([(DS, "/etc/grafana/provisioning/datasources")], "/etc/grafana/provisioning/datasources"),
    ([PARENT], "/etc/grafana/provisioning/datasources"),
    ([PARENT, ("/srv/grafana", "/other")], "/etc/grafana/provisioning/datasources"),
    ([("/srv/grafana", "/other"), PARENT], "/etc/grafana/provisioning/datasources"),
])
def test_grafana_container_path(tmp_path, mounts, expected):
    result, _ = run(tmp_path, "ok", mounts)
    assert "Preflight passed." in result.stdout
    assert f"Preflight: Grafana datasource directory: {expected}" in result.stdout.splitlines()


@pytest.mark.parametrize("mounts", [
    [],
    [("/srv/other", "/other")],
    [("/srv/grafana/prov", "/other")],
    [PARENT, (PARENT[0], "/duplicate")],
    [(PARENT[0], "")],
    [(PARENT[0], "/bad/../dest")],
])
def test_refuse_missing_or_ambiguous_mount(tmp_path, mounts):
    result, calls = run(tmp_path, "ok", mounts)
    assert result.returncode != 0
    assert "PREFLIGHT FAILED" in result.stderr and "Grafana mount" in result.stderr
    assert "STEP 1 FAILED" in result.stderr
    assert "Preflight passed." not in result.stdout and "Step 2" not in result.stdout
    assert calls
    assert_read_only(calls)


@pytest.mark.parametrize("directory", [DS + "/..", DS + "/.", DS + "/", DS + "//sub"])
def test_refuse_non_normalized_directory_before_ssh(tmp_path, directory):
    result, calls = run(tmp_path, "ok", directory=directory)
    assert result.returncode != 0 and "Invalid path" in result.stderr
    assert not calls


def test_own_alias_is_not_a_conflict(tmp_path):
    result, _ = run(tmp_path, "self_owned")
    assert "Preflight passed." in result.stdout


@pytest.mark.parametrize("scenario,message", [
    ("missing_mount", "/var/lib/influxdb"),
    ("temporary", "/var/lib/influxdb"),
    ("auth_enabled", "INFLUX_USERNAME and INFLUX_PASSWORD"),
    ("enabled_INFLUX_USERNAME", "INFLUX_USERNAME and INFLUX_PASSWORD"),
    ("enabled_INFLUX_PASSWORD", "INFLUX_USERNAME and INFLUX_PASSWORD"),
    ("enabled_GRAFANA_INFLUX_USER", "GRAFANA_INFLUX_USER and GRAFANA_INFLUX_PASSWORD"),
    ("enabled_GRAFANA_INFLUX_PASSWORD", "GRAFANA_INFLUX_USER and GRAFANA_INFLUX_PASSWORD"),
    ("auth_unset", "not set exactly once"),
    ("auth_twice", "not set exactly once"),
    ("alias_owned", "already held by another container"),
    ("name_owned", "is named"),
    ("query_fails", "database query failed"),
    ("query_empty", "no databases"),
    ("no_container", "exactly one running container"),
    ("ssh_down", "over SSH"),
])
def test_preflight_refuses_without_remote_writes(tmp_path, scenario, message):
    result, calls = run(tmp_path, scenario)
    assert result.returncode != 0
    assert "Preflight passed." not in result.stdout
    assert "PREFLIGHT FAILED" in result.stderr and message in result.stderr
    assert "STEP 1 FAILED" in result.stderr
    assert "Step 2" not in result.stdout
    assert calls
    assert_read_only(calls)


def test_guard_bites_on_a_write_command():
    with pytest.raises(AssertionError):
        assert_read_only(["cd /x && docker compose up -d"])


def test_authenticated_preflight_uses_container_credentials(tmp_path):
    result, calls = run(tmp_path, "enabled_ok")
    assert "Preflight passed." in result.stdout
    assert_read_only(calls)
    queries = [call for call in calls if " influx " in call]
    assert len(queries) == 3
    assert all(" influx -execute " in q or " influx -database " in q for q in queries)
    assert all("-password" not in q and "-username" not in q for q in queries)


@pytest.mark.parametrize("option", ["--service", "--compose-network", "--alias"])
@pytest.mark.parametrize("value", ["Upper", "has.dot"])
def test_reject_editor_names_before_ssh(tmp_path, option, value):
    result, calls = run(tmp_path, "ok", extra=(option, value))
    assert result.returncode != 0 and "Invalid" in result.stderr
    assert not calls


def grafana_calls(calls):
    return [call for call in calls if " curl " in call]


def test_preflight_proves_the_verification_method_first(tmp_path):
    # Today's live state: the url is wrong and the query fails downstream (400).
    result, calls = run(tmp_path, "ok")
    assert "Preflight passed." in result.stdout
    paths = [c.split("http://localhost:3000")[1].split("'")[0] for c in grafana_calls(calls)]
    assert paths == ["/api/user", "/api/datasources/uid/influxdb-pfsense", "/api/ds/query",
                     "/api/datasources/uid/influxdb-unifi", "/api/ds/query"]
    assert gf.TOKEN not in "".join(calls) + result.stdout + result.stderr


def test_preflight_accepts_a_working_query(tmp_path):
    result, _ = run(tmp_path, "ok", G_QUERY_PRE="ok")
    assert "Preflight passed." in result.stdout


def test_missing_token_refuses_before_any_ssh(tmp_path):
    for value in (None, ""):
        result, calls = run(tmp_path, "ok", token=value)
        assert result.returncode != 0 and "GRAFANA_VERIFY_TOKEN" in result.stderr
        assert "STEP 1 FAILED" in result.stderr and not calls


@pytest.mark.parametrize("value", ["bad token", "short", "tok\nen12345678", "x$(id)abcdefgh"])
def test_malformed_token_refuses_before_any_ssh(tmp_path, value):
    result, calls = run(tmp_path, "ok", token=value)
    assert result.returncode != 0 and "invalid format" in result.stderr
    assert "STEP 1 FAILED" in result.stderr and not calls
    assert value not in result.stdout + result.stderr


@pytest.mark.parametrize("env,message", [
    ({"G_USER": "403"}, "refused by GET /api/user"),
    ({"G_USER": "401"}, "refused by GET /api/user"),
    ({"G_DS": "403"}, "cannot read datasource"),
    ({"G_QUERY_PRE": "403"}, "query endpoint did not answer"),
    ({"G_QUERY_PRE": "401"}, "query endpoint did not answer"),
    ({"G_QUERY_PRE": "500"}, "query endpoint did not answer"),
    ({"G_QUERY_PRE": "html"}, "query endpoint did not answer"),
])
def test_preflight_refuses_a_token_that_cannot_verify(tmp_path, env, message):
    result, calls = run(tmp_path, "ok", **env)
    assert result.returncode != 0
    assert "PREFLIGHT FAILED" in result.stderr and message in result.stderr
    assert "STEP 1 FAILED" in result.stderr
    assert "Preflight passed." not in result.stdout and "Step 2" not in result.stdout
    assert gf.TOKEN not in "".join(calls) + result.stdout + result.stderr
    assert_read_only(calls)
    assert not any("sha256sum" in call for call in calls[-1:])


def test_wrong_token_is_refused_in_preflight(tmp_path):
    result, _ = run(tmp_path, "ok", token="glsa_someOTHERtoken0123456789")
    assert result.returncode != 0 and "refused by GET /api/user" in result.stderr


TEMPLATE = ROOT / "docker/grafana/provisioning/datasources/alerting-influx.yml"


def tree_with_template(tmp_path, transform):
    """Copy the tool tree with a modified datasource template; return the script path."""
    live = tmp_path / "tree/scripts/live-deploy"
    live.parent.mkdir(parents=True)
    shutil.copytree(SCRIPT.parent, live)
    target = tmp_path / "tree/docker/grafana/provisioning/datasources"
    target.mkdir(parents=True)
    (target / "alerting-influx.yml").write_text(transform(TEMPLATE.read_text()))
    return live / SCRIPT.name


def datasource_paths(calls):
    return [c.split("http://localhost:3000")[1].split("'")[0] for c in grafana_calls(calls)]


def test_template_with_a_third_uid_is_checked_for_all_three(tmp_path):
    extra = (
        "\n  - name: InfluxDB-third-alerts\n    uid: influxdb-third\n    type: influxdb\n"
        "    access: proxy\n    url: $INFLUXDB_ALERTING_URL\n    database: third\n"
    )
    script = tree_with_template(tmp_path, lambda text: text.rstrip("\n") + "\n" + extra)
    result, calls = run(tmp_path, "ok", script=script)
    assert "Preflight passed." in result.stdout, result.stderr
    paths = datasource_paths(calls)
    assert "/api/datasources/uid/influxdb-third" in paths
    assert paths.count("/api/ds/query") == 3


def test_renamed_uid_is_checked_under_the_new_name(tmp_path):
    script = tree_with_template(tmp_path, lambda text: text.replace("influxdb-unifi", "influxdb-unifi-v2"))
    result, calls = run(tmp_path, "ok", script=script)
    assert "Preflight passed." in result.stdout, result.stderr
    paths = datasource_paths(calls)
    assert "/api/datasources/uid/influxdb-unifi-v2" in paths
    assert "/api/datasources/uid/influxdb-unifi" not in paths


def test_empty_datasource_list_refuses(tmp_path):
    script = tree_with_template(tmp_path, lambda text: "apiVersion: 1\n\ndatasources: []\n")
    result, calls = run(tmp_path, "ok", script=script)
    assert result.returncode != 0
    assert "PREFLIGHT FAILED" in result.stderr and "STEP 1 FAILED" in result.stderr
    assert "Preflight passed." not in result.stdout
    assert not datasource_paths(calls)
    assert_read_only(calls)


@pytest.mark.parametrize("bad", ["a b", "a" * 41, "dollar$x", "semi;x"])
def test_uid_outside_the_charset_refuses(tmp_path, bad):
    script = tree_with_template(tmp_path, lambda text: text.replace("influxdb-unifi", f'"{bad}"'))
    result, calls = run(tmp_path, "ok", script=script)
    assert result.returncode != 0
    assert "PREFLIGHT FAILED" in result.stderr and "datasource UID" in result.stderr
    assert not datasource_paths(calls)
    assert_read_only(calls)


def test_xtrace_flag_refuses_and_never_prints_the_token(tmp_path):
    result, calls = run(tmp_path, "ok", bash_flags=("-x",))
    assert result.returncode == 2
    assert "shell tracing" in result.stderr and "token" in result.stderr
    assert gf.TOKEN not in result.stdout + result.stderr
    assert not calls


def test_inherited_xtrace_refuses_and_never_prints_the_token(tmp_path):
    result, calls = run(tmp_path, "ok", SHELLOPTS="xtrace")
    assert result.returncode == 2
    assert "shell tracing" in result.stderr
    assert gf.TOKEN not in result.stdout + result.stderr
    assert not calls


def test_normal_run_is_not_blocked_by_the_trace_guard(tmp_path):
    result, _ = run(tmp_path, "ok")
    assert "Preflight passed." in result.stdout
    assert "shell tracing" not in result.stderr
