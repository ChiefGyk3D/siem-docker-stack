import os
import pathlib
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
LIB = ROOT / 'scripts/live-deploy/lib-datasource-install.sh'
TEMPLATE = ROOT / 'docker/grafana/provisioning/datasources/alerting-influx.yml'


@pytest.fixture
def env(tmp_path):
    template = tmp_path / 'template.yml'
    template.write_bytes(TEMPLATE.read_bytes())
    live = tmp_path / 'live'
    live.mkdir(mode=0o700)
    return template, live


def call(function, *args):
    return subprocess.run(['bash', '-c', 'source "$1"; shift; "$@"', 'bash', str(LIB), function, *map(str, args)], capture_output=True, text=True)


def snapshot(live):
    return {p.name: (p.read_bytes() if p.is_file() else None, p.lstat().st_mode) for p in live.iterdir()}


def test_install_render_and_backup(env):
    template, live = env
    target = live / 'alerting-influx.yml'
    old = b'datasources:\n  - uid: influxdb-pfsense\n'
    target.write_bytes(old)
    target.chmod(0o644)
    result = call('datasource_install', template, live, 'influx-test')
    assert result.returncode == 0, result.stderr
    backup = pathlib.Path(result.stdout.strip().splitlines()[-1])
    assert backup.parent == live and backup.name.startswith('alerting-influx.yml.bak-')
    assert backup.read_bytes() == old and backup.stat().st_mode & 0o777 == 0o600
    assert target.read_bytes() == template.read_bytes().replace(b'$INFLUXDB_ALERTING_URL', b'http://influx-test:8086')
    assert target.stat().st_mode & 0o777 == 0o644
    assert set(p.name for p in live.iterdir()) == {target.name, backup.name}


def test_nochange(env):
    template, live = env
    assert call('datasource_install', template, live, 'influx').returncode == 0
    before = snapshot(live)
    result = call('datasource_install', template, live, 'influx')
    assert result.returncode == 0 and result.stdout.strip() == 'NOCHANGE'
    assert snapshot(live) == before


@pytest.mark.parametrize('case', ['alias', 'missing_token', 'missing_dir', 'symlink_dir', 'group_writable', 'world_writable', 'symlink_file', 'directory_file', 'extra_uid', 'backup_collision'])
def test_refusals(env, tmp_path, case):
    template, live = env
    target = live / 'alerting-influx.yml'
    alias = 'influx'
    if case == 'alias':
        alias = '../bad'
    elif case == 'missing_token':
        template.write_text('no token\n')
    elif case == 'missing_dir':
        live = tmp_path / 'missing'
    elif case == 'symlink_dir':
        link = tmp_path / 'link'
        link.symlink_to(live, target_is_directory=True)
        live = link
    elif case == 'group_writable':
        live.chmod(0o775)
    elif case == 'world_writable':
        live.chmod(0o757)
    elif case == 'symlink_file':
        target.symlink_to(template)
    elif case == 'directory_file':
        target.mkdir()
    elif case == 'extra_uid':
        target.write_text('datasources:\n  - uid: unexpected\n')
    elif case == 'backup_collision':
        target.write_text('datasources:\n  - uid: influxdb-pfsense\n')
        # Freeze the timestamp through a command in PATH.
        bindir = tmp_path / 'bin'
        bindir.mkdir()
        date = bindir / 'date'
        date.write_text('#!/bin/sh\nprintf "20260101T000000Z\\n"\n')
        date.chmod(0o755)
        (live / 'alerting-influx.yml.bak-20260101T000000Z').write_text('keep')
        os.environ['PATH'] = str(bindir) + ':' + os.environ['PATH']
    before = snapshot(live) if live.exists() else None
    try:
        result = call('datasource_install', template, live, alias)
    finally:
        if case == 'backup_collision':
            os.environ['PATH'] = os.environ['PATH'].split(':', 1)[1]
    assert result.returncode != 0
    assert (snapshot(live) if live.exists() else None) == before


def test_rollback_restore(env, live_temps):
    template, live = env
    target = live / 'alerting-influx.yml'
    old = b'datasources:\n  - uid: influxdb-unifi\n# exact bytes\n'
    target.write_bytes(old)
    if os.geteuid() == 0:
        os.chown(target, 65534, 65534)
    target.chmod(0o640)
    before = target.stat()
    result = call('datasource_install', template, live, 'influx')
    assert result.returncode == 0, result.stderr
    installed = target.stat()
    backup = result.stdout.strip().splitlines()[-1]
    assert call('datasource_rollback', live, backup).returncode == 0
    assert target.read_bytes() == old
    for current in (installed, target.stat()):
        assert (current.st_mode, current.st_uid, current.st_gid) == (before.st_mode, before.st_uid, before.st_gid)
    staged, restored = live_temps()
    assert staged.parent == restored.parent == live
    assert not staged.exists() and not restored.exists()


def check_partial_render(env, tmp_path, monkeypatch):
    template, live = env
    target = live / 'alerting-influx.yml'
    target.write_bytes(b'datasources: []\n')
    before = snapshot(live)
    writer = tmp_path / 'sed'
    writer.write_text('#!/bin/sh\necho partial\necho partial-render >&2\nexit 1\n')
    writer.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path), prepend=os.pathsep)
    result = call('datasource_install', template, live, 'influx')
    assert 'partial-render' in result.stderr
    assert result.returncode != 0
    assert snapshot(live) == before


def test_partial_render_without_path_fixture(env, tmp_path, monkeypatch):
    check_partial_render(env, tmp_path, monkeypatch)


def test_partial_render_leaves_original(env, tmp_path, live_temps, monkeypatch):
    _, live = env
    check_partial_render(env, tmp_path, monkeypatch)
    staged, = live_temps()
    assert staged.parent == live
    assert not staged.exists()


def test_rollback_new(env):
    template, live = env
    assert call('datasource_install', template, live, 'influx').returncode == 0
    assert call('datasource_rollback', live, 'NONE').returncode == 0
    assert list(live.iterdir()) == []


def test_rollback_bad_name(env):
    _, live = env
    backup = live / 'other'
    backup.write_text('bad')
    before = snapshot(live)
    assert call('datasource_rollback', live, backup).returncode != 0
    assert snapshot(live) == before


def test_missing_target_without_metadata_fails_closed(env):
    _, live = env
    backup = live / 'alerting-influx.yml.bak-snapshot-test'
    backup.write_text('datasources: []\n')
    before = snapshot(live)
    result = call('datasource_rollback', live, backup)
    assert result.returncode != 0 and 'ROLLBACK FAILED' in result.stderr
    assert snapshot(live) == before


@pytest.mark.parametrize('content', [
    'datasources:\n  - name: unrelated\n',
    'datasources:\n  - uid: influxdb-unifi\n  - name: unrelated\n',
    'datasources:\n  - name: unrelated\n  - uid: influxdb-pfsense\n',
    'datasources:\n  - name: unrelated\n    jsonData:\n      uid: influxdb-unifi\n',
    'datasources: [{name: unrelated}]\n',
    'datasources:\n  - uid: influxdb-unifi#other\n',
    'datasources:\n  - name: "unrelated\n    uid: influxdb-unifi\n    text: end"\n',
    'other: value\n',
])
def test_refuse_unidentified_datasources(env, content):
    template, live = env
    (live / 'alerting-influx.yml').write_text(content)
    before = snapshot(live)
    assert call('datasource_install', template, live, 'influx').returncode != 0
    assert snapshot(live) == before
