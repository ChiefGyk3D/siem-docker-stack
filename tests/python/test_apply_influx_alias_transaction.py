"""Compose alias and Grafana datasource deployment with verified rollback.

The fake ssh runs the remote command in a local bash against a sandbox
directory. A fake docker and a fake cp sit first on PATH. Nothing touches a
real host.
"""

import fcntl
import hashlib
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

import grafana_fakes as gf

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/live-deploy/apply-influx-alias.sh"
OLD = "a" * 64
NEW = "c" * 64
OTHER = "b" * 64
ALIAS = "siem-influxdb"
REAL_TIMEOUT = shutil.which("timeout")
REAL_PYTHON3 = shutil.which("python3")

TEMPLATE = ROOT / "docker/grafana/provisioning/datasources/alerting-influx.yml"
RENDERED = TEMPLATE.read_text().replace("$INFLUXDB_ALERTING_URL", f"http://{ALIAS}:8086")
ORIGINAL = "datasources: []\n"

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

FAKE_SSH = r"""#!/usr/bin/env bash
umask 022
cmd=${@: -1}
echo "$cmd" >> "$FAKE_LOG/ssh"
/usr/bin/env >> "$FAKE_LOG/env.ssh"
lock=$FAKE_LOG/lock
cmd=${cmd//\/run\/siem-influx-alias.lock/$lock}
if [[ $SCENARIO == swap_backup && $cmd == *"cp -p"* ||
      $SCENARIO == swap_replace && $cmd == *"mv -fT"* && ! -L $COMPOSE_FILE ]]; then
    mv "$COMPOSE_FILE" "$COMPOSE_FILE.original"
    ln -s "$COMPOSE_FILE.original" "$COMPOSE_FILE"
fi
if [[ $SCENARIO == late_* && ! -e $FAKE_LOG/command ]]; then
    case "$SCENARIO:$cmd" in
        late_restart:*"docker restart"*|late_replace:*"mv -fT"*|late_recreate:*"docker compose "*" up "*|late_snapshot:*bak-snapshot-*)
            cat > "$FAKE_LOG/queued"
            printf '%s' "$cmd" > "$FAKE_LOG/command"
            exit 255 ;;
    esac
fi
if [[ $SCENARIO == snapshot_disconnect && $cmd == *bak-snapshot-* && ! -e $FAKE_LOG/disconnected ]]; then
    bash -c "$cmd" || exit 98
    touch "$FAKE_LOG/disconnected"
    exit 255
fi
if [[ $SCENARIO == lock_link && ! -L $lock ]]; then ln -s "$DS" "$lock"; fi
if [[ $SCENARIO == queued && $cmd == "bash -s -- 'install' "* ]]; then
    cat > "$FAKE_LOG/queued"
    echo "$cmd" > "$FAKE_LOG/command"
    exit 255
fi
if [[ $SCENARIO == queued && $cmd == *"docker restart"* ]]; then
    bash -c "$(cat "$FAKE_LOG/command")" < "$FAKE_LOG/queued" >/dev/null
    echo "$?" > "$FAKE_LOG/late_status"
fi
if [[ $SCENARIO == rollback_busy && -f $FAKE_LOG/block ]]; then
    exec 8<>"$lock"
    flock -n 8 || exit 98
fi
if [ "$SCENARIO" = ssh_down ]; then exit 255; fi
if [[ $SCENARIO == lost* && $cmd == "bash -s -- 'install' "* ]]; then
    bash -c "$cmd" || exit 98
    cp "$DS" "$FAKE_LOG/installed"
    exit 255
fi
exec bash -c "$cmd"
"""

# Corrupts the Nth copy when asked, otherwise behaves like cp.
FAKE_CP = """#!/usr/bin/env bash
n=$(( $(cat "$FAKE_LOG/cp_count" 2>/dev/null || echo 0) + 1 ))
echo "$n" > "$FAKE_LOG/cp_count"
if [[ $n == 1 ]]; then stat -c %a "${@: -1}" > "$FAKE_LOG/mode"; fi
if [[ ${@: -1} == *bak-snapshot-* ]]; then
    if [[ ! -f $FAKE_LOG/lock ]] || flock -n "$FAKE_LOG/lock" true; then echo open; else echo locked; fi >> "$FAKE_LOG/copy_locks"
fi
/bin/cp "$@" || exit $?
if [ "$n" = "${CORRUPT_CP:-0}" ]; then
    for last; do :; done
    echo garbage >> "$last"
fi
"""

FAKE_DOCKER = r"""#!/usr/bin/env bash
echo "$*" >> "$FAKE_LOG/docker"
/usr/bin/env >> "$FAKE_LOG/env.docker"
cf="$COMPOSE_FILE"
if [[ $1 == compose ]]; then
    [[ $2 == -f && $PWD/$3 == "$cf" ]] || exit 98
    shift 3
    set -- compose "$@"
fi
has_alias() { grep -q "$ALIAS" "$cf"; }
state() { if has_alias && [ -e "$FAKE_LOG/recreated" ]; then echo new; else echo old; fi; }
cur_cid() { if [ -e "$FAKE_LOG/recreated" ]; then cat "$FAKE_LOG/recreated"; else echo "$OLD"; fi; }
cur_ip() { if [ "$(cur_cid)" = "$NEW" ]; then echo 192.0.2.3; else echo 192.0.2.2; fi; }
case "$1 $2" in
"compose ps") cur_cid ;;
"compose config")
    if [[ $SCENARIO == rollback_busy ]] && has_alias; then touch "$FAKE_LOG/block"; exit 1; fi
    if [ "$SCENARIO" = config_fails ] && has_alias; then echo bad >&2; exit 1; fi ;;
"compose up")
    if [[ ! -f $FAKE_LOG/lock ]] || flock -n "$FAKE_LOG/lock" true; then echo open; else echo locked; fi >> "$FAKE_LOG/up_locks"
    n=$(( $(cat "$FAKE_LOG/up_count" 2>/dev/null || echo 0) + 1 ))
    echo "$n" > "$FAKE_LOG/up_count"
    if [ "$SCENARIO" = recreate_fails ] && has_alias; then exit 1; fi
    if [[ "$SCENARIO" == *rollback_fails ]] && ! has_alias; then exit 1; fi
    if has_alias; then echo "$NEW" > "$FAKE_LOG/recreated"; else rm -f "$FAKE_LOG/recreated"; fi ;;
"ps -aq") echo "$(cur_cid)"; echo "$OTHER" ;;
"inspect -f")
    tmpl=$3; shift 3
    case "$tmpl" in
    *Mounts*)
        if [[ $1 == grafana ]]; then
            [[ $tmpl == *"println (json .Source) (json .Destination)"* ]] || exit 98
            printf '"%s" "/mounted/datasources"\n' "${DS%/*}"
        else
            [[ $tmpl == *".Destination"* && $tmpl == *"/var/lib/influxdb"* ]] || exit 98
            if [[ $tmpl != *".Source"* ]]; then echo bind
            elif [[ $(state) == new && $SCENARIO == source_change ]]; then echo 'bind "/other"'
            elif [[ $(state) == new && $SCENARIO == type_change ]]; then echo 'volume "/data"'
            else echo 'bind "/data"'; fi
        fi ;;
    *Config.Env*) echo false ;;
    *StartedAt*) cat "$FAKE_LOG/start" ;;
    *IPAddress*) cur_ip ;;
    *Aliases*)
        for id; do
            if [ "$id" = "$OTHER" ]; then echo "$id /other other"
            elif has_alias; then echo "$id /influx influx $ALIAS"
            else echo "$id /influx influx"; fi
        done ;;
    esac ;;
"restart grafana")
    if flock -n "$FAKE_LOG/lock" true; then echo open; else echo locked; fi >> "$FAKE_LOG/restart_locks"
    if [ -e "$FAKE_LOG/start" ]; then
        echo 2026-01-01T00:00:02Z > "$FAKE_LOG/start"
        touch "$FAKE_LOG/restoring"
    else
        echo 2026-01-01T00:00:01Z > "$FAKE_LOG/start"
    fi
    if [ -f "$DS" ]; then cat "$DS"; else echo absent; fi >> "$FAKE_LOG/snapshots"
    if [[ "$SCENARIO" == restart_fails && ! -e "$FAKE_LOG/restoring" ]]; then exit 1; fi ;;
"logs --since")
    [[ "$3" == "$(cat "$FAKE_LOG/start")" && "$4" == grafana ]] || exit 98
    if [ ! -e "$FAKE_LOG/restoring" ]; then
        case "$SCENARIO" in
            provisioning_missing) rm -- "$DS"; exit 1 ;;
            provisioning_mode) chmod 0644 "$DS"; exit 1 ;;
            provisioning_corrupt) echo corrupt > "$DS".bak-snapshot-*; exit 1 ;;
            provisioning*) echo 'logger=provisioning.datasources level=error msg="Unable to provision"' >&2 ;;
            evaluation) echo 'logger=ngalert.scheduler level=error msg="Failed to evaluate rule"' ;;
            logs_fail) exit 1 ;;
            eval_after_queries)
                # The first scan (right after the restart) is clean; the
                # alert rule error is logged only by the later scan.
                n=$(( $(cat "$FAKE_LOG/logs_count" 2>/dev/null || echo 0) + 1 ))
                echo "$n" > "$FAKE_LOG/logs_count"
                if (( n >= 2 )); then
                    echo 'logger=ngalert.scheduler level=error msg="Failed to evaluate rule"'
                fi ;;
        esac
    fi
    # Grafana 12.4 logs the provisioning update at debug level only, so the
    # default log carries no datasource line at all.
    echo 'logger=settings level=info msg="Starting"'
    echo 'logger=other level=error msg="unrelated"' ;;
"exec "*)
    case "$*" in
    *" curl "*)
        # Grafana API through the fake: new datasource state only after the apply restart.
        if [[ -e "$FAKE_LOG/start" && ! -e "$FAKE_LOG/restoring" ]]; then export G_RESTARTED=1; fi
        shift 4
        exec python3 "$FAKE_GRAFANA" "$@" ;;
    *sha256sum*)
        [[ $2 == grafana && ${@: -1} == /mounted/datasources/alerting-influx.yml ]] || exit 98
        if [[ $SCENARIO == stale_file && ! -e "$FAKE_LOG/restoring" ]]; then
            echo stale | sha256sum
        else sha256sum "$DS"; fi ;;
    *GF_PATHS_PROVISIONING*)
        if [[ $SCENARIO == wrong_path ]]; then echo /wrong; else echo /mounted; fi ;;
    *api/health*)
        [[ "$2" == grafana ]] || exit 97
        if [[ "$SCENARIO" == timeout && ! -e "$FAKE_LOG/restoring" ]]; then exit 1; fi
        if [[ "$SCENARIO" == provisioning_unhealthy && -e "$FAKE_LOG/restoring" ]]; then exit 1; fi
        echo '{"database": "ok"}' ;;
    *getent*)
        if [ "$SCENARIO" = alias_unresolved ]; then exit 2; fi
        if [[ "$SCENARIO" == alias_wrong* ]]; then echo "192.0.2.99 $ALIAS"; exit 0; fi
        if [ "$SCENARIO" = alias_two ]; then echo "$(cur_ip) $ALIAS"; echo "192.0.2.77 $ALIAS"; exit 0; fi
        if has_alias; then echo "$(cur_ip) $ALIAS"; else exit 2; fi ;;
    *"SHOW MEASUREMENTS"*)
        [[ $4 == -database && ($5 == siem || $5 == _internal) ]] || exit 98
        echo name,name
        echo measurements,first
        if [[ $(state) == old || $SCENARIO != fewer || $5 != siem ]]; then echo measurements,second; fi
        if [[ $(state) == new && $5 == _internal ]]; then echo measurements,third; fi ;;
    *influx*)
        echo "name,name"
        if [[ $(state) == new ]]; then
            echo "databases,_internal"
            if [[ $SCENARIO == changed_db ]]; then echo databases,other
            elif [[ $SCENARIO != lost_db ]]; then echo databases,siem; fi
        else
            echo databases,siem
            echo databases,_internal
        fi ;;
    esac ;;
*) echo "unexpected docker call: $*" >&2; exit 97 ;;
esac
"""


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run(tmp_path, scenario="ok", corrupt_cp=0, compose_text=COMPOSE, lock_content=None, compose_file=None,
        **grafana_env):
    file_args = ["--compose-file", compose_file] if compose_file else []
    compose_file = compose_file or "docker-compose.yml"
    bin_dir = tmp_path / "bin"
    log = tmp_path / "log"
    comp = tmp_path / "compose"
    bin_dir.mkdir()
    log.mkdir()
    if lock_content is not None:
        (log / "lock").write_bytes(lock_content)
        (log / "lock").chmod(0o600)
    comp.mkdir()
    ds = tmp_path / "datasources" / "alerting-influx.yml"
    ds.parent.mkdir(mode=0o700)
    if scenario not in ("evaluation", "lost_absent"):
        ds.write_text(RENDERED if scenario.endswith("unchanged") else ORIGINAL)
    if scenario in ("provisioning_missing", "provisioning_mode"):
        if os.geteuid() == 0:
            os.chown(ds, 65534, 65534)
        ds.chmod(0o640)
    if scenario == "install_refused":
        ds.write_text("uid: unrelated\n")
    (comp / compose_file).write_text(compose_text)
    target = comp / compose_file
    if os.geteuid() == 0:
        os.chown(target, 65534, 65534)
    target.chmod(0o640)
    if scenario == "symlink":
        target.symlink_to(target.rename(comp / "original.yml"))
    elif scenario == "directory":
        target.unlink()
        target.mkdir()
    before = target.stat()
    if scenario == "mode_ignored":
        chmod = bin_dir / "chmod"
        chmod.write_text("""#!/usr/bin/env bash
if [[ ${@: -1} == "$COMPOSE_FILE".bak-* ]]; then exit 0; fi
exec /bin/chmod "$@"
""")
        chmod.chmod(0o755)
    if scenario == "write_fails":
        writer = bin_dir / "cat"
        writer.write_text("""#!/bin/sh
if [ "$#" = 0 ]; then echo partial; exit 1; fi
exec /bin/cat "$@"
""")
        writer.chmod(0o755)
    move = """#!/usr/bin/env bash
if [[ ${@: -1} == "$COMPOSE_FILE" ]]; then
    if [[ ! -f $FAKE_LOG/lock ]] || flock -n "$FAKE_LOG/lock" true; then echo open; else echo locked; fi >> "$FAKE_LOG/move_locks"
fi
if [[ ${@: -1} == "$DS" ]]; then
    if [[ ! -f $FAKE_LOG/lock ]] || flock -n "$FAKE_LOG/lock" true; then echo open; else echo locked; fi >> "$FAKE_LOG/locks"
fi
exec /bin/mv "$@"
"""
    remove = """#!/usr/bin/env bash
if [[ $* == *bak-snapshot-* ]]; then
    if [[ ! -f $FAKE_LOG/lock ]] || flock -n "$FAKE_LOG/lock" true; then echo open; else echo locked; fi >> "$FAKE_LOG/remove_locks"
fi
exec /bin/rm "$@"
"""
    dumper = """#!/bin/sh
/usr/bin/env >> "$FAKE_LOG/env.%s"
exec %s "$@"
"""
    for name, body in (("rm", remove), ("mv", move), ("ssh", FAKE_SSH), ("docker", FAKE_DOCKER), ("cp", FAKE_CP),
                       ("timeout", dumper % ("timeout", REAL_TIMEOUT)),
                       ("python3", dumper % ("python3", REAL_PYTHON3)),
                       ("sleep", "#!/bin/sh\nexit 0\n")):
        (bin_dir / name).write_text(body)
        (bin_dir / name).chmod(0o755)
    env = dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}", FAKE_LOG=str(log),
               SCENARIO=scenario, DS=str(ds), OLD=OLD, NEW=NEW, OTHER=OTHER, ALIAS=ALIAS,
               COMPOSE_FILE=str(comp / compose_file), CORRUPT_CP=str(corrupt_cp),
               REMOTE_TIMEOUT="1" if scenario in ("busy", "rollback_busy") else "60", APPLY_POLL_SLEEP="1", TMPDIR=str(tmp_path),
               **{**gf.base_env(log, gf.write_fake(log)), **grafana_env})
    if scenario == "busy":
        lock = (log / "lock").open("x")
        os.fchmod(lock.fileno(), 0o600)
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        result = subprocess.run(
            ["bash", str(SCRIPT), "--apply", "--host", "user@example", "--key", "/example/key",
             "--compose-dir", str(comp), "--service", "influxdb",
             "--grafana-container", "grafana", "--network", "example-network",
             "--compose-network", "example", *file_args,
             "--datasources-dir", str(ds.parent)],
            capture_output=True, text=True, env=env, timeout=60,
        )
    finally:
        if scenario == "busy":
            lock.close()
    if scenario.startswith("late_"):
        assert result.returncode == 1 and "ROLLED BACK" in result.stderr, result.stderr
        late = subprocess.run(["bash", "-c", (log / "command").read_text()],
                              input=(log / "queued").read_bytes(), env=env, timeout=5)
        assert late.returncode != 0
    docker = (log / "docker").read_text().splitlines() if (log / "docker").exists() else []
    for cmd in docker:
        if cmd.startswith("compose "):
            assert cmd.startswith(f"compose -f {compose_file} ")
    docker = [cmd.replace(f"compose -f {compose_file} ", "compose ", 1) for cmd in docker if " curl " not in cmd]
    after = target.stat()
    assert (after.st_mode, after.st_uid, after.st_gid) == (before.st_mode, before.st_uid, before.st_gid)
    return result, comp, docker


def backups(comp):
    return sorted(comp.glob("docker-compose.yml.bak-*"))


def test_happy_path_applies_alias_then_datasource(tmp_path):
    result, comp, docker = run(tmp_path)
    assert result.returncode == 0, result.stderr
    ds = tmp_path / "datasources" / "alerting-influx.yml"
    assert ds.read_text() == RENDERED
    backup, = ds.parent.glob("alerting-influx.yml.bak-*")
    assert backup.read_text() == ORIGINAL
    assert (tmp_path / "log/snapshots").read_text() == RENDERED
    assert "getent hosts" in docker[docker.index("restart grafana") - 1]
    assert "sha256sum" in docker[-4]
    assert "/api/health" in docker[-3]
    assert docker[-2] == docker[-1] == "logs --since 2026-01-01T00:00:01Z grafana"
    assert "ROLLED BACK" not in result.stdout + result.stderr
    live = (comp / "docker-compose.yml").read_text()
    assert ALIAS in live
    (bak,) = backups(comp)
    assert bak.read_text() == COMPOSE
    ups = [c for c in docker if c.startswith("compose up")]
    assert ups == ["compose up -d --no-deps --force-recreate influxdb"]
    assert [c for c in docker if c.startswith("restart")] == ["restart grafana"]
    assert not any(c.startswith(("stop", "rm", "compose down")) for c in docker)
    assert "compose config -q" in docker
    assert not list(comp.glob("*.new")) and not list(comp.glob("*.alias.*"))


@pytest.mark.parametrize("scenario", ["config_fails", "recreate_fails", "alias_unresolved",
                                      "alias_wrong", "alias_two", "lost_db", "changed_db"])
def test_failure_after_edit_rolls_back_and_verifies(tmp_path, scenario):
    result, comp, docker = run(tmp_path, scenario)
    out = result.stdout + result.stderr
    assert result.returncode != 0
    assert "ROLLED BACK" in out and "ROLLBACK FAILED" not in out
    assert "not wired yet" not in out
    assert not any(c.startswith("restart") for c in docker)
    assert (tmp_path / "datasources/alerting-influx.yml").read_text() == ORIGINAL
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


def test_unchanged_still_checks_grafana(tmp_path):
    result, _, docker = run(tmp_path, "unchanged")
    assert result.returncode == 0, result.stderr
    assert docker.count("restart grafana") == 1
    assert docker[-1].startswith("logs --since")
    assert not list((tmp_path / "datasources").glob("*.bak-*"))


@pytest.mark.parametrize("scenario", ["provisioning", "evaluation", "timeout", "logs_fail",
                                      "provisioning_unchanged", "install_refused", "restart_fails",
                                      "stale_file"])
def test_grafana_failure_restores_before_compose(tmp_path, scenario):
    result, comp, docker = run(tmp_path, scenario)
    assert result.returncode == 1 and "ROLLED BACK" in result.stderr, result.stderr
    assert (comp / "docker-compose.yml").read_text() == COMPOSE
    assert docker.count("restart grafana") == (1 if scenario == "install_refused" else 2)
    assert docker.count("compose up -d --no-deps --force-recreate influxdb") == 2
    last_restart = max(i for i, c in enumerate(docker) if c == "restart grafana")
    assert any(c.startswith("compose up") for c in docker[last_restart + 1:])
    expected = {"evaluation": "absent\n", "provisioning_unchanged": RENDERED,
                "install_refused": "uid: unrelated\n"}.get(scenario, ORIGINAL)
    first = "" if scenario == "install_refused" else RENDERED
    assert (tmp_path / "log/snapshots").read_text() == first + expected
    if scenario == "timeout":
        assert sum("/api/health" in c for c in docker[:last_restart]) == 30


@pytest.mark.parametrize("scenario", ["provisioning_unhealthy", "provisioning_corrupt"])
def test_failed_grafana_recovery_still_restores_compose(tmp_path, scenario):
    result, comp, docker = run(tmp_path, scenario)
    assert result.returncode == 3 and "ROLLBACK FAILED" in result.stderr
    assert (comp / "docker-compose.yml").read_text() == COMPOSE
    assert docker.count("compose up -d --no-deps --force-recreate influxdb") == 2

@pytest.mark.parametrize("scenario", ["symlink", "directory"])
def test_compose_must_be_regular_before_backup(tmp_path, scenario):
    result, comp, _ = run(tmp_path, scenario)
    assert "PREFLIGHT FAILED" in result.stderr and "regular" in result.stderr
    assert not backups(comp)
    assert (comp / "docker-compose.yml").is_symlink() == (scenario == "symlink")


@pytest.mark.parametrize("scenario", ["lost_existing", "lost_absent"])
def test_lost_install_response_restores_prior_state(tmp_path, scenario):
    result, comp, _ = run(tmp_path, scenario)
    assert (tmp_path / "log/installed").read_text() == RENDERED
    assert result.returncode == 1 and "ROLLED BACK" in result.stderr
    ds = tmp_path / "datasources/alerting-influx.yml"
    assert not ds.exists() if scenario == "lost_absent" else ds.read_text() == ORIGINAL
    assert not list(ds.parent.glob("*.bak-snapshot-*"))
    assert (comp / "docker-compose.yml").read_text() == COMPOSE


def test_snapshot_retained_if_recovery_fails(tmp_path):
    result, _, _ = run(tmp_path, "provisioning_unhealthy")
    assert result.returncode == 3
    snapshot, = (tmp_path / "datasources").glob("*.bak-snapshot-*")
    assert snapshot.read_text() == ORIGINAL


def test_bad_snapshot_stops_before_install(tmp_path):
    result, comp, docker = run(tmp_path, corrupt_cp=2)
    assert result.returncode == 1 and "could not verify datasource snapshot" in result.stderr
    assert "ROLLED BACK" in result.stderr
    assert "restart grafana" not in docker
    assert (comp / "docker-compose.yml").read_text() == COMPOSE
    assert (tmp_path / "datasources/alerting-influx.yml").read_text() == ORIGINAL
    assert not list((tmp_path / "datasources").glob("*.bak-*"))


@pytest.mark.parametrize("scenario", ["source_change", "type_change", "fewer"])
def test_identity_change_rolls_back(tmp_path, scenario):
    result, comp, _ = run(tmp_path, scenario)
    assert result.returncode == 1 and "ROLLED BACK" in result.stderr
    assert (comp / "docker-compose.yml").read_text() == COMPOSE
    assert (tmp_path / "datasources/alerting-influx.yml").read_text() == ORIGINAL


def test_wrong_provisioning_path(tmp_path):
    result, comp, _ = run(tmp_path, "wrong_path")
    assert "PREFLIGHT FAILED" in result.stderr and not backups(comp)


def test_backup_creation_mode(tmp_path):
    result, comp, _ = run(tmp_path)
    assert result.returncode == 0
    assert (tmp_path / "log/mode").read_text().strip() == "600"
    assert backups(comp)[0].stat().st_mode & 0o7777 == 0o600


def test_incorrect_backup_mode_stops_before_edit(tmp_path):
    result, comp, docker = run(tmp_path, "mode_ignored")
    assert result.returncode == 1 and "PREFLIGHT FAILED" in result.stderr
    assert (comp / "docker-compose.yml").read_text() == COMPOSE
    assert not any(c.startswith("compose up") for c in docker)


@pytest.mark.parametrize("scenario", ["late_replace", "late_recreate", "late_snapshot"])
def test_late_work_refused_after_rollback(tmp_path, scenario):
    _, comp, docker = run(tmp_path, scenario)
    assert (comp / "docker-compose.yml").read_text() == COMPOSE
    assert not list((tmp_path / "datasources").glob("*.bak-snapshot-*"))
    assert sum(c.startswith("compose up") for c in docker) == {
        "late_replace": 0, "late_recreate": 1, "late_snapshot": 2,
    }[scenario]


@pytest.mark.parametrize("operation", ["move", "up", "copy", "remove", "restart"])
def test_mutations_hold_lock(tmp_path, operation):
    result, _, _ = run(tmp_path, "provisioning")
    assert "ROLLED BACK" in result.stderr
    count = 2 if operation in ("move", "up", "restart") else 1
    assert (tmp_path / "log" / f"{operation}_locks").read_text().splitlines() == ["locked"] * count


@pytest.mark.parametrize("scenario", ["swap_backup", "swap_replace"])
def test_late_symlink(tmp_path, scenario):
    result, comp, _ = run(tmp_path, scenario)
    assert result.returncode != 0 and (comp / "docker-compose.yml").is_symlink()
    assert (comp / "docker-compose.yml.original").read_text() == COMPOSE


def test_snapshot_disconnect(tmp_path):
    result, _, _ = run(tmp_path, "snapshot_disconnect")
    assert (tmp_path / "log/disconnected").exists()
    assert "ROLLED BACK" in result.stderr
    assert not list((tmp_path / "datasources").glob("*.bak-snapshot-*"))


@pytest.mark.parametrize("scenario", ["busy", "lock_link"])
def test_lock_unavailable(tmp_path, scenario):
    result, comp, _ = run(tmp_path, scenario)
    assert result.returncode == 3 and "ROLLBACK FAILED" in result.stderr
    assert (comp / "docker-compose.yml").read_text() == COMPOSE
    assert (tmp_path / "datasources/alerting-influx.yml").read_text() == ORIGINAL


def test_rollback_lock_timeout_stops_before_restore(tmp_path):
    result, comp, docker = run(tmp_path, "rollback_busy")
    assert (tmp_path / "log/block").exists()
    assert result.returncode == 3 and "ROLLBACK FAILED" in result.stderr
    assert "ROLLED BACK" not in result.stderr
    assert ALIAS in (comp / "docker-compose.yml").read_text()
    assert not any(c.startswith("compose up") for c in docker)


def test_locked_replacements(tmp_path):
    result, _, _ = run(tmp_path, "provisioning")
    assert "ROLLED BACK" in result.stderr
    assert (tmp_path / "log/locks").read_text().splitlines() == ["locked", "locked"]
    assert (tmp_path / "log/lock").stat().st_mode & 0o777 == 0o600


def test_queued_install_cannot_publish_after_rollback_check(tmp_path):
    result, _, _ = run(tmp_path, "queued")
    assert "ROLLED BACK" in result.stderr
    assert (tmp_path / "log/late_status").read_text().strip() != "0"
    assert (tmp_path / "datasources/alerting-influx.yml").read_text() == ORIGINAL


@pytest.mark.parametrize("content", [b"a" * 32 + b"\n", b"done-invalid", b"revoked-" + b"a" * 32 + b"\n\n"])
def test_issue_preserves_active_or_invalid_ticket(tmp_path, content):
    result, comp, docker = run(tmp_path, lock_content=content)
    lock = tmp_path / "log/lock"
    assert result.returncode != 0
    assert lock.read_bytes() == content
    assert "another run is active or was abandoned" in result.stderr
    assert "after confirming no run is active" in result.stderr
    assert f"truncate -s 0 {lock}" in result.stderr
    assert (comp / "docker-compose.yml").read_text() == COMPOSE
    assert "restart grafana" not in docker


@pytest.mark.parametrize("content", [b"", b"done-" + b"a" * 32, b"revoked-" + b"b" * 32 + b"\n"])
def test_issue_accepts_idle_lock_and_marks_done(tmp_path, content):
    result, _, _ = run(tmp_path, lock_content=content)
    assert result.returncode == 0, result.stderr
    assert re.fullmatch(rb"done-[0-9a-f]{32}\n", (tmp_path / "log/lock").read_bytes())


def grafana_requests(tmp_path):
    """(method, path, uid) for every fake Grafana API call, in order."""
    out = []
    for line in (tmp_path / "log/docker").read_text().splitlines():
        if " curl " not in line:
            continue
        path = line.split("http://localhost:3000")[1].split()[0].strip("'")
        uid = re.search(r'"uid":"([^"]+)"', line)
        out.append(("POST" if "-X POST" in line else "GET", path, uid.group(1) if uid else path.rsplit("/", 1)[-1]))
    return out


def post_restart(requests, minimum_preflight=5):
    return requests[minimum_preflight:]


def assert_token_unseen(tmp_path, result):
    for name in ("docker", "ssh"):
        assert gf.TOKEN not in (tmp_path / "log" / name).read_text()
    assert gf.TOKEN not in result.stdout + result.stderr


def test_success_queries_each_datasource_after_the_restart(tmp_path):
    result, _, docker = run(tmp_path)
    assert result.returncode == 0, result.stderr
    requests = grafana_requests(tmp_path)
    assert requests[:5] == [("GET", "/api/user", "user"),
                            ("GET", "/api/datasources/uid/influxdb-pfsense", "influxdb-pfsense"),
                            ("POST", "/api/ds/query", "influxdb-pfsense"),
                            ("GET", "/api/datasources/uid/influxdb-unifi", "influxdb-unifi"),
                            ("POST", "/api/ds/query", "influxdb-unifi")]
    assert [r[:2] for r in post_restart(requests)] == [
        ("GET", "/api/datasources/uid/influxdb-pfsense"), ("POST", "/api/ds/query"),
        ("GET", "/api/datasources/uid/influxdb-unifi"), ("POST", "/api/ds/query")]
    # The checks run after the restart and its health and log checks.
    restart = docker.index("restart grafana")
    assert any("/api/health" in c for c in docker[restart:])
    assert "query ok (status=200 class=ok rows=1)" in result.stdout
    assert_token_unseen(tmp_path, result)


def test_no_log_line_wait_remains():
    text = (ROOT / "scripts/live-deploy/apply-influx-alias.sh").read_text()
    assert "updating datasource from configuration" not in text
    assert "inserting datasource from configuration" not in text


@pytest.mark.parametrize("case", ["403", "401", "500", "downstream400", "empty", "no_frames", "html"])
def test_query_failure_after_restart_rolls_back(tmp_path, case):
    result, comp, docker = run(tmp_path, G_QUERY_POST=case)
    assert result.returncode == 1 and "ROLLED BACK" in result.stderr, result.stderr
    assert "query failed" in result.stderr
    assert (comp / "docker-compose.yml").read_text() == COMPOSE
    assert (tmp_path / "datasources/alerting-influx.yml").read_text() == ORIGINAL
    assert docker.count("restart grafana") == 2
    assert_token_unseen(tmp_path, result)
    assert "connection refused" not in result.stdout + result.stderr


def test_url_mismatch_rolls_back_without_querying(tmp_path):
    result, comp, _ = run(tmp_path, G_URL_POST=gf.OLD_URL)
    assert result.returncode == 1 and "ROLLED BACK" in result.stderr, result.stderr
    assert "url check failed" in result.stderr
    assert (comp / "docker-compose.yml").read_text() == COMPOSE
    requests = post_restart(grafana_requests(tmp_path))
    assert len(requests) == 10 and all(r[0] == "GET" for r in requests)


def test_retry_succeeds_on_the_third_try(tmp_path):
    result, _, _ = run(tmp_path, G_QUERY_POST="flaky:2")
    assert result.returncode == 0, result.stderr
    assert "ROLLED BACK" not in result.stderr
    queries = [r for r in post_restart(grafana_requests(tmp_path)) if r[0] == "POST"]
    assert [q[2] for q in queries].count("influxdb-pfsense") == 3
    assert [q[2] for q in queries].count("influxdb-unifi") == 3
    assert "attempt 2 of 5" in result.stderr and "attempt 3 of 5" not in result.stderr


def test_retry_exhausts_after_five_tries_and_rolls_back(tmp_path):
    result, comp, _ = run(tmp_path, G_QUERY_POST="downstream400")
    assert result.returncode == 1 and "ROLLED BACK" in result.stderr
    queries = [r for r in post_restart(grafana_requests(tmp_path)) if r[0] == "POST"]
    assert len(queries) == 10
    assert (comp / "docker-compose.yml").read_text() == COMPOSE
    assert "Datasource url or query verification failed." in result.stderr


@pytest.mark.parametrize("env,message", [
    ({"G_USER": "403"}, "refused by GET /api/user"),
    ({"G_DS": "403"}, "cannot read datasource"),
    ({"G_QUERY_PRE": "403"}, "query endpoint did not answer"),
    ({"GRAFANA_VERIFY_TOKEN": ""}, "GRAFANA_VERIFY_TOKEN"),
])
def test_preflight_refusal_changes_nothing(tmp_path, env, message):
    result, comp, docker = run(tmp_path, **env)
    assert result.returncode == 1 and "PREFLIGHT FAILED" in result.stderr and message in result.stderr
    assert "STEP 1 FAILED" in result.stderr
    assert not backups(comp) and (comp / "docker-compose.yml").read_text() == COMPOSE
    assert not any(c.startswith(("compose up", "restart")) for c in docker)
    assert not (tmp_path / "log/lock").exists()
    if env.get("GRAFANA_VERIFY_TOKEN") != "":
        assert_token_unseen(tmp_path, result)


def test_late_apply_restart_refused_after_rollback(tmp_path):
    _, comp, docker = run(tmp_path, "late_restart")
    assert docker.count("restart grafana") == 1
    assert (tmp_path / "log/snapshots").read_text() == ORIGINAL
    assert (comp / "docker-compose.yml").read_text() == COMPOSE


def test_custom_compose_file_through_rollback(tmp_path):
    result, comp, _ = run(tmp_path, "alias_wrong", compose_file="custom.yml")
    assert "ROLLED BACK" in result.stderr
    assert (comp / "custom.yml").read_text() == COMPOSE
    commands = (tmp_path / "log/docker").read_text().splitlines()
    compose = [cmd for cmd in commands if cmd.startswith("compose ")]
    assert all(cmd.startswith("compose -f custom.yml ") for cmd in compose)
    assert compose.count("compose -f custom.yml config -q") == 2
    assert sum(" up " in cmd for cmd in compose) == 2
    assert sum(" ps " in cmd for cmd in compose) >= 2


@pytest.mark.parametrize("scenario", ["provisioning_missing", "provisioning_mode"])
def test_rollback_restores_snapshot_metadata(tmp_path, scenario):
    result, _, _ = run(tmp_path, scenario)
    assert result.returncode == 1 and "ROLLED BACK" in result.stderr
    ds = tmp_path / "datasources/alerting-influx.yml"
    assert ds.read_text() == ORIGINAL
    st = ds.stat()
    assert st.st_mode & 0o7777 == 0o640
    assert (st.st_uid, st.st_gid) == ((65534, 65534) if os.geteuid() == 0 else (os.geteuid(), os.getegid()))


def test_evaluation_error_after_the_queries_rolls_back(tmp_path):
    # Health and the first log scan are clean and every query succeeds, but a
    # rule evaluation error shows up in the later scan.
    result, comp, docker = run(tmp_path, "eval_after_queries")
    assert result.returncode == 1 and "ROLLED BACK" in result.stderr, result.stderr
    assert "query ok" in result.stdout
    assert "Compose alias and Grafana datasource applied and verified." not in result.stdout
    assert (comp / "docker-compose.yml").read_text() == COMPOSE
    assert (tmp_path / "datasources/alerting-influx.yml").read_text() == ORIGINAL
    assert docker.count("restart grafana") == 2
    assert (tmp_path / "log/logs_count").read_text().strip() == "2"


def test_clean_logs_after_the_queries_still_succeed(tmp_path):
    result, _, docker = run(tmp_path)
    assert result.returncode == 0, result.stderr
    assert sum(c.startswith("logs --since") for c in docker) == 2
    assert "ROLLED BACK" not in result.stderr


def test_observe_wait_is_bounded_and_validated(tmp_path):
    result, _, _ = run(tmp_path, APPLY_OBSERVE_WAIT="61")
    assert result.returncode == 1 and "Invalid APPLY_OBSERVE_WAIT" in result.stderr


def test_token_is_not_in_any_child_environment_when_private_name_is_inherited(tmp_path):
    # bash keeps an inherited variable's export flag on assignment: a
    # pre-exported grafana_token_private must not carry the token to children.
    result, _, _ = run(tmp_path, grafana_token_private="old")
    assert result.returncode == 0, result.stderr
    dumps = sorted((tmp_path / "log").glob("env.*"))
    assert {d.name for d in dumps} >= {"env.ssh", "env.docker", "env.timeout", "env.python3"}
    for dump in dumps:
        text = dump.read_text()
        assert text.strip(), dump.name
        assert "grafana_token_private" not in text, dump.name
        assert gf.TOKEN not in text, dump.name


def test_token_is_not_in_any_child_environment(tmp_path):
    result, _, _ = run(tmp_path)
    assert result.returncode == 0, result.stderr
    dumps = sorted((tmp_path / "log").glob("env.*"))
    assert {d.name for d in dumps} >= {"env.ssh", "env.docker", "env.timeout", "env.python3"}
    for dump in dumps:
        text = dump.read_text()
        assert text.strip(), dump.name
        assert "GRAFANA_VERIFY_TOKEN" not in text, dump.name
        assert gf.TOKEN not in text, dump.name
