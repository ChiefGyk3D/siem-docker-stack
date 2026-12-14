"""Apply preflight must fail closed and never alter the remote host."""

import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/live-deploy/apply-influx-alias.sh"
CID = "a" * 64
OTHER = "b" * 64

FAKE_SSH = """#!/usr/bin/env python3
import os, sys
scenario = os.environ['SCENARIO']
command = sys.argv[-1]
with open(os.environ['FAKE_SSH_LOG'], 'a') as log:
    log.write(command + '\\n')
if scenario == 'ssh_down':
    sys.exit(255)
if 'compose ps -q' in command:
    if scenario == 'no_container':
        sys.exit(0)
    print(os.environ['CID'])
elif '[ -f ' in command and '[ ! -L ' in command:
    sys.exit(0)
elif '.Mounts' in command:
    if 'grafana' in command:
        assert '.Source' in command and '/example/datasources' in command
        if scenario != 'wrong_source':
            print('/provisioned')
    else:
        assert '.Destination' in command and '/var/lib/influxdb' in command
        if scenario != 'missing_mount':
            print('tmpfs' if scenario == 'temporary' else 'volume')
elif "range .Config.Env" in command:
    print('PATH=/bin')
    auth = {'auth_enabled': 'true', 'auth_unset': None}.get(scenario, 'false')
    if auth is not None:
        print('INFLUXDB_HTTP_AUTH_ENABLED=' + auth)
    if scenario == 'auth_twice':
        print('INFLUXDB_HTTP_AUTH_ENABLED=true')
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


def run(tmp_path, scenario):
    log = tmp_path / "calls"
    ssh = tmp_path / "ssh"
    ssh.write_text(FAKE_SSH)
    ssh.chmod(0o755)
    env = dict(os.environ, PATH=f"{tmp_path}:{os.environ['PATH']}",
               FAKE_SSH_LOG=str(log), SCENARIO=scenario, CID=CID, OTHER=OTHER)
    result = subprocess.run(
        ["bash", str(SCRIPT), "--apply", "--host", "user@example", "--key", "/example/key",
         "--compose-dir", "/example/compose", "--service", "influxdb",
         "--grafana-container", "grafana", "--network", "example-network",
         "--datasources-dir", "/example/datasources"],
        capture_output=True, text=True, env=env, timeout=20,
    )
    calls = log.read_text().splitlines() if log.exists() else []
    return result, calls


def assert_read_only(calls):
    for call in calls:
        for forbidden in ("cat >", "docker compose up", "restart", " rm ", "sed -i",
                          " mv ", " cp ", "docker network connect", "docker stop"):
            assert forbidden not in call, call


def test_preflight_passes_then_attempts_backup_checksum(tmp_path):
    # The stub knows only the preflight commands; the first later call fails.
    result, calls = run(tmp_path, "ok")
    assert "Preflight passed." in result.stdout
    assert result.returncode != 0
    assert len(calls) == 8
    assert "sha256sum" in calls[7]
    assert_read_only(calls[:7])


def test_own_alias_is_not_a_conflict(tmp_path):
    result, _ = run(tmp_path, "self_owned")
    assert "Preflight passed." in result.stdout


@pytest.mark.parametrize("scenario,message", [
    ("wrong_source", "Grafana mount"),
    ("missing_mount", "/var/lib/influxdb"),
    ("temporary", "/var/lib/influxdb"),
    ("auth_enabled", "not explicitly off"),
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
