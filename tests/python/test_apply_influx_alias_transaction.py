"""Backup, alias edit, influxdb recreate and verified rollback.

The fake ssh runs the remote command in a local bash against a sandbox
directory. A fake docker and a fake cp sit first on PATH. Nothing touches a
real host.
"""

import hashlib
import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/live-deploy/apply-influx-alias.sh"
OLD = "a" * 64
NEW = "c" * 64
OTHER = "b" * 64
ALIAS = "siem-influxdb"

COMPOSE = """services:
  influxdb:
    image: influxdb:1.8
    networks:
      example:
        aliases:
          - influx
  grafana:
    image: grafana/grafana
networks:
  example: {}
"""

FAKE_SSH = """#!/usr/bin/env bash
echo "${@: -1}" >> "$FAKE_LOG/ssh"
if [ "$SCENARIO" = ssh_down ]; then exit 255; fi
exec bash -c "${@: -1}"
"""

# Corrupts the Nth copy when asked, otherwise behaves like cp.
FAKE_CP = """#!/usr/bin/env bash
n=$(( $(cat "$FAKE_LOG/cp_count" 2>/dev/null || echo 0) + 1 ))
echo "$n" > "$FAKE_LOG/cp_count"
/bin/cp "$@" || exit $?
if [ "$n" = "${CORRUPT_CP:-0}" ]; then
    for last; do :; done
    echo garbage >> "$last"
fi
"""

FAKE_DOCKER = r"""#!/usr/bin/env bash
echo "$*" >> "$FAKE_LOG/docker"
cf="$COMPOSE_FILE"
has_alias() { grep -q "$ALIAS" "$cf"; }
state() { if has_alias && [ -e "$FAKE_LOG/recreated" ]; then echo new; else echo old; fi; }
cur_cid() { if [ -e "$FAKE_LOG/recreated" ]; then cat "$FAKE_LOG/recreated"; else echo "$OLD"; fi; }
cur_ip() { if [ "$(cur_cid)" = "$NEW" ]; then echo 192.0.2.3; else echo 192.0.2.2; fi; }
case "$1 $2" in
"compose ps") cur_cid ;;
"compose config")
    if [ "$SCENARIO" = config_fails ] && has_alias; then echo bad >&2; exit 1; fi ;;
"compose up")
    n=$(( $(cat "$FAKE_LOG/up_count" 2>/dev/null || echo 0) + 1 ))
    echo "$n" > "$FAKE_LOG/up_count"
    if [ "$SCENARIO" = recreate_fails ] && has_alias; then exit 1; fi
    if [[ "$SCENARIO" == *rollback_fails ]] && ! has_alias; then exit 1; fi
    if has_alias; then echo "$NEW" > "$FAKE_LOG/recreated"; else rm -f "$FAKE_LOG/recreated"; fi ;;
"ps -aq") echo "$(cur_cid)"; echo "$OTHER" ;;
"inspect -f")
    tmpl=$3; shift 3
    case "$tmpl" in
    *Config.Env*) echo PATH=/bin; echo INFLUXDB_HTTP_AUTH_ENABLED=false ;;
    *IPAddress*) cur_ip ;;
    *Aliases*)
        for id; do
            if [ "$id" = "$OTHER" ]; then echo "$id /other other"
            elif has_alias; then echo "$id /influx influx $ALIAS"
            else echo "$id /influx influx"; fi
        done ;;
    esac ;;
"exec "*)
    case "$*" in
    *getent*)
        if [ "$SCENARIO" = alias_unresolved ]; then exit 2; fi
        if [[ "$SCENARIO" == alias_wrong* ]]; then echo "192.0.2.99 $ALIAS"; exit 0; fi
        if [ "$SCENARIO" = alias_two ]; then echo "$(cur_ip) $ALIAS"; echo "192.0.2.77 $ALIAS"; exit 0; fi
        if has_alias; then echo "$(cur_ip) $ALIAS"; else exit 2; fi ;;
    *influx*) echo "name,name"; echo "databases,_internal" ;;
    esac ;;
*) echo "unexpected docker call: $*" >&2; exit 97 ;;
esac
"""


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run(tmp_path, scenario="ok", corrupt_cp=0, compose_text=COMPOSE):
    bin_dir = tmp_path / "bin"
    log = tmp_path / "log"
    comp = tmp_path / "compose"
    bin_dir.mkdir()
    log.mkdir()
    comp.mkdir()
    (comp / "docker-compose.yml").write_text(compose_text)
    target = comp / "docker-compose.yml"
    if os.geteuid() == 0:
        os.chown(target, 65534, 65534)
    target.chmod(0o640)
    before = target.stat()
    if scenario == "write_fails":
        writer = bin_dir / "cat"
        writer.write_text("""#!/bin/sh
if [ "$#" = 0 ]; then echo partial; exit 1; fi
exec /bin/cat "$@"
""")
        writer.chmod(0o755)
    for name, body in (("ssh", FAKE_SSH), ("docker", FAKE_DOCKER), ("cp", FAKE_CP)):
        (bin_dir / name).write_text(body)
        (bin_dir / name).chmod(0o755)
    env = dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}", FAKE_LOG=str(log),
               SCENARIO=scenario, OLD=OLD, NEW=NEW, OTHER=OTHER, ALIAS=ALIAS,
               COMPOSE_FILE=str(comp / "docker-compose.yml"), CORRUPT_CP=str(corrupt_cp),
               APPLY_POLL_SLEEP="0", TMPDIR=str(tmp_path))
    result = subprocess.run(
        ["bash", str(SCRIPT), "--apply", "--host", "user@example", "--key", "/example/key",
         "--compose-dir", str(comp), "--service", "influxdb",
         "--grafana-container", "grafana", "--network", "example-network",
         "--compose-network", "example",
         "--datasources-dir", "/example/datasources"],
        capture_output=True, text=True, env=env, timeout=60,
    )
    docker = (log / "docker").read_text().splitlines() if (log / "docker").exists() else []
    after = target.stat()
    assert (after.st_mode, after.st_uid, after.st_gid) == (before.st_mode, before.st_uid, before.st_gid)
    return result, comp, docker


def backups(comp):
    return sorted(comp.glob("docker-compose.yml.bak-*"))


def test_happy_path_applies_alias_then_stops_before_datasource(tmp_path):
    result, comp, docker = run(tmp_path)
    assert result.returncode != 0
    assert "Datasource install is not wired yet" in result.stderr
    assert "ROLLED BACK" not in result.stdout + result.stderr
    live = (comp / "docker-compose.yml").read_text()
    assert ALIAS in live
    (bak,) = backups(comp)
    assert bak.read_text() == COMPOSE
    ups = [c for c in docker if c.startswith("compose up")]
    assert ups == ["compose up -d --no-deps --force-recreate influxdb"]
    assert not any(c.startswith(("restart", "stop", "rm", "compose down")) for c in docker)
    assert "compose config -q" in docker
    assert not list(comp.glob("*.new")) and not list(comp.glob("*.alias.*"))


@pytest.mark.parametrize("scenario", ["config_fails", "recreate_fails", "alias_unresolved",
                                      "alias_wrong", "alias_two"])
def test_failure_after_edit_rolls_back_and_verifies(tmp_path, scenario):
    result, comp, docker = run(tmp_path, scenario)
    out = result.stdout + result.stderr
    assert result.returncode != 0
    assert "ROLLED BACK" in out and "ROLLBACK FAILED" not in out
    assert "not wired yet" not in out
    assert (comp / "docker-compose.yml").read_text() == COMPOSE
    ups = [c for c in docker if c.startswith("compose up")]
    if scenario == "config_fails":
        assert ups == []
    else:
        assert len(ups) == 2
        assert (tmp_path / "log" / "recreated").exists() is False


def test_rollback_itself_failing_prints_rollback_failed(tmp_path):
    result, comp, docker = run(tmp_path, "alias_wrong_and_rollback_fails")
    out = result.stdout + result.stderr
    assert result.returncode != 0
    assert "ROLLBACK FAILED" in result.stderr
    assert "ROLLED BACK" not in out


def test_failed_write_cleans_staging_and_restores_original(tmp_path, live_temps):
    result, comp, docker = run(tmp_path, "write_fails")
    assert result.returncode != 0
    assert "could not write the new compose file" in result.stderr
    assert "ROLLED BACK" in result.stderr
    assert (comp / "docker-compose.yml").read_bytes() == COMPOSE.encode()
    staged, restored = live_temps()
    assert staged.parent == restored.parent == comp
    assert set(comp.iterdir()) == {comp / "docker-compose.yml", *backups(comp)}
    assert not any(c.startswith("compose up") for c in docker)


def test_backup_mismatch_stops_before_any_change(tmp_path):
    result, comp, docker = run(tmp_path, corrupt_cp=1)
    assert result.returncode != 0
    assert "backup does not match" in result.stderr
    assert (comp / "docker-compose.yml").read_text() == COMPOSE
    assert [c for c in docker if c.startswith("compose up")] == []


def test_restore_checksum_mismatch_is_rollback_failed(tmp_path):
    result, comp, docker = run(tmp_path, "config_fails", corrupt_cp=2)
    assert result.returncode != 0
    assert "ROLLBACK FAILED" in result.stderr
    assert "ROLLED BACK" not in result.stdout + result.stderr


def test_unsupported_compose_changes_nothing(tmp_path):
    result, comp, docker = run(tmp_path, compose_text="services:\n  other:\n    image: x\n")
    assert result.returncode != 0
    assert "alias edit failed" in result.stderr
    assert (comp / "docker-compose.yml").read_text() == "services:\n  other:\n    image: x\n"
    assert [c for c in docker if c.startswith("compose up")] == []
