"""Offline contract tests for the owner-run InfluxDB alias deployment."""

import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/live-deploy/apply-influx-alias.sh"


def invoke(tmp_path, *extra, environment=None):
    ssh = tmp_path / "ssh"
    marker = tmp_path / "ssh-called"
    ssh.write_text(f"#!/bin/sh\nprintf called > '{marker}'\nexit 99\n")
    ssh.chmod(0o755)
    env = dict(os.environ, PATH=f"{tmp_path}:{os.environ['PATH']}", GRAFANA_VERIFY_TOKEN="glsa_TESTtoken0123456789abcdef")
    if environment:
        env.update(environment)
    args = ["bash", str(SCRIPT), "--host", "user@example", "--key", "/example/key",
            "--compose-dir", "/example/compose", "--service", "influxdb",
            "--grafana-container", "grafana", "--network", "example-network",
            "--datasources-dir", "/example/datasources", *extra]
    result = subprocess.run(args, text=True, capture_output=True, env=env, timeout=10)
    return result, marker


def test_plan_never_calls_ssh(tmp_path):
    result, marker = invoke(tmp_path)
    assert result.returncode == 0, result.stderr
    assert not marker.exists()
    assert "plan" in result.stdout.lower()
    for step in ("alerting-influx.yml", "restart only Grafana", "/api/health",
                 "snapshot", "mount", "symlink", "database names", "SHA-256",
                 "provisioning", "rule evaluation", "restore", "compose", "0600", "ticket", "GRAFANA_VERIFY_TOKEN"):
        assert step in result.stdout


@pytest.mark.parametrize("option,value", [
    ("--host", "user@example;id"),
    ("--key", "/example/key $(id)"),
    ("--compose-dir", "/example/../other"),
    ("--service", "influxdb;id"),
    ("--grafana-container", "grafana\nother"),
    ("--network", "-bad"),
    ("--datasources-dir", "/example/dir;id"),
    ("--alias", "192.0.2.1"),
])
def test_bad_argument_is_rejected_before_ssh(tmp_path, option, value):
    result, marker = invoke(tmp_path, option, value)
    assert result.returncode != 0
    assert not marker.exists()
    assert "invalid" in result.stderr.lower()


def test_bare_ipv4_influx_url_is_rejected(tmp_path):
    result, marker = invoke(tmp_path, environment={"INFLUX_URL": "http://192.0.2.1:8086"})
    assert result.returncode != 0
    assert not marker.exists()
    assert "influx_url" in result.stderr.lower()

LIB = ROOT / "scripts/live-deploy/lib-compose-alias.sh"


def transform(tmp_path, content, service="influxdb", network="siem-net", alias="siem-influxdb"):
    path = tmp_path / "compose.yml"
    path.write_bytes(content)
    result = subprocess.run(
        ["bash", "-c", 'source "$1"; compose_add_alias "$2" "$3" "$4" "$5"',
         "bash", str(LIB), str(path), service, network, alias],
        capture_output=True, timeout=10,
    )
    return result, path.read_bytes()


@pytest.mark.parametrize("network_block,expected", [
    (b"      - siem-net # keep\n", b"      siem-net: # keep\n        aliases:\n          - siem-influxdb\n"),
    (b"      siem-net:\n", b"      siem-net:\n        aliases:\n          - siem-influxdb\n"),
    (b"      siem-net:\n        aliases:\n          - existing # keep\n", b"      siem-net:\n        aliases:\n          - existing # keep\n          - siem-influxdb\n"),
])
def test_compose_shapes_and_idempotence(tmp_path, network_block, expected):
    before = b"# header\nservices:\n  influxdb:\n    networks:\n" + network_block + b"  grafana: # other\n    image: example\n"
    result, after = transform(tmp_path, before)
    assert result.returncode == 0, result.stderr
    assert after == before.replace(network_block, expected)
    result, again = transform(tmp_path, after)
    assert result.returncode == 0, result.stderr
    assert again == after


@pytest.mark.parametrize("content,service,network,alias", [
    (b"services:\n  other:\n    networks:\n      - siem-net\n", "influxdb", "siem-net", "siem-influxdb"),
    (b"services:\n  influxdb:\n    networks:\n      - siem-net\n  influxdb:\n    networks:\n      - siem-net\n", "influxdb", "siem-net", "siem-influxdb"),
    (b"services:\n  influxdb:\n    image: example\n", "influxdb", "siem-net", "siem-influxdb"),
    (b"services:\n  influxdb:\n    networks:\n      - other\n", "influxdb", "siem-net", "siem-influxdb"),
    (b"services:\n  influxdb:\n    networks: [siem-net]\n", "influxdb", "siem-net", "siem-influxdb"),
    (b"services:\n  influxdb:\n    networks:\n      siem-net:\n        ipv4_address: example\n", "influxdb", "siem-net", "siem-influxdb"),
    (b"services:\r\n  influxdb:\r\n    networks:\r\n      - siem-net\r\n", "influxdb", "siem-net", "siem-influxdb"),
    (b"services:\n\tinfluxdb:\n    networks:\n      - siem-net\n", "influxdb", "siem-net", "siem-influxdb"),
    (b"services:\n  influxdb:\n    networks:\n      - siem-net\n", "BAD", "siem-net", "siem-influxdb"),
    (b"services:\n  influxdb:\n    networks:\n      - siem-net\n", "influxdb", "bad.network", "siem-influxdb"),
    (b"services:\n  influxdb:\n    networks:\n      - siem-net\n", "influxdb", "siem-net", "-bad"),
])
def test_compose_refuses_without_changes(tmp_path, content, service, network, alias):
    result, after = transform(tmp_path, content, service, network, alias)
    assert result.returncode == 1
    assert len(result.stderr.splitlines()) == 1
    assert after == content

@pytest.mark.parametrize("name,limit", [("REMOTE_TIMEOUT", 600), ("APPLY_POLL_SLEEP", 30)])
@pytest.mark.parametrize("value", ["", "0", "-1", "1.5", "1s", "9" * 40, "over"])
def test_invalid_bounds_before_ssh(tmp_path, name, limit, value):
    result, marker = invoke(tmp_path, "--apply", environment={
        name: str(limit + 1) if value == "over" else value,
    })
    assert result.returncode and name in result.stderr
    assert not marker.exists()


@pytest.mark.parametrize("timeout,delay", [("1", "1"), ("600", "30")])
def test_valid_bounds_reach_ssh(tmp_path, timeout, delay):
    _, marker = invoke(tmp_path, "--apply", environment={
        "REMOTE_TIMEOUT": timeout, "APPLY_POLL_SLEEP": delay,
    })
    assert marker.exists()
