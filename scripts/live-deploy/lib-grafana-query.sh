#!/usr/bin/env bash
# Grafana datasource verification through the Grafana HTTP API.
#
# Sourced by apply-influx-alias.sh, which provides: remote (ssh helper),
# $grafana (container name) and $REMOTE_TIMEOUT. The Viewer service account
# token comes from the operator environment variable GRAFANA_VERIFY_TOKEN; the
# caller moves it into the non-exported shell variable grafana_token_private
# before any subprocess, and this library reads only that private variable.
# It travels only on ssh stdin as one header line read by `curl -H @-` inside
# the Grafana container. It is never in argv, never printed, and never part
# of an error message. The raw response is parsed by python3 -I and only the
# status, an error class and a row count are printed.

# Every function that expands the token refuses under xtrace, which would print it.
_grafana_token_ok() {
    [[ $- != *x* ]] || return 1
    [[ -n ${grafana_token_private-} && ${grafana_token_private} =~ ^[A-Za-z0-9_.=-]{8,512}$ ]]
}

_grafana_uid_ok() {
    [[ ${1-} =~ ^[A-Za-z0-9_-]{1,40}$ ]]
}

# Parse "<body>\n<http status>" from stdin. Modes: query, url, plain.
_grafana_parse() {
    python3 -I -c '
import json
import re
import sys

mode = sys.argv[1]
raw = sys.stdin.read()
body, _, code = raw.rstrip("\n").rpartition("\n")
try:
    status = int(code)
except ValueError:
    status = 0
try:
    doc = json.loads(body)
except ValueError:
    doc = None
if not isinstance(doc, dict):
    doc = {}


def report(cls, rows=0):
    out = sys.stderr if mode == "url" else sys.stdout
    print("status=%d class=%s rows=%d" % (status, cls, rows), file=out)
    sys.exit(0 if cls == "ok" else 1)


if status in (401, 403):
    report("auth")
if status == 0:
    report("transport")
if mode == "url":
    url = doc.get("url")
    if status == 200 and isinstance(url, str) and re.fullmatch(r"https?://[A-Za-z0-9_.:/-]{1,200}", url):
        print(url)
        sys.exit(0)
    report("client" if status < 500 else "server")
if mode == "plain":
    report("ok" if status == 200 else ("client" if status < 500 else "server"))
results = doc.get("results")
result = results.get("A") if isinstance(results, dict) else None
if not isinstance(result, dict):
    result = {}
    if status == 200:
        report("bad_response")
if result.get("error"):
    if status in (200, 400):
        report("query_error")
if status >= 500:
    report("server")
if status != 200:
    report("client")
if "status" in result and (type(result["status"]) is not int or result["status"] != 200):
    report("query_error")
frames = result.get("frames")
if not isinstance(frames, list):
    report("bad_response")
if not frames:
    report("empty")
frame = frames[0]
data = frame.get("data") if isinstance(frame, dict) else None
values = data.get("values") if isinstance(data, dict) else None
if not isinstance(values, list) or not all(isinstance(col, list) for col in values):
    report("bad_response")
if not values:
    report("empty")
if len({len(col) for col in values}) != 1:
    report("bad_response")
rows = len(values[0])
report("ok" if rows >= 1 else "empty", rows)
' "$1"
}

# _grafana_call MODE METHOD PATH [BODY]: one authenticated request. Prints the
# parsed summary (or the url) and returns 0 only on success.
_grafana_call() {
    local mode=$1 method=$2 path=$3 body=${4-} raw cmd
    if [[ $- == *x* ]]; then
        printf '%s\n' 'Refusing to use the Grafana token with shell tracing on.' >&2
        return 1
    fi
    if ! _grafana_token_ok; then
        printf '%s\n' 'GRAFANA_VERIFY_TOKEN is missing or has an invalid format.' >&2
        return 1
    fi
    cmd="docker exec -i '$grafana' curl -sS -m 20 -X $method -w '\\n%{http_code}' -H @-"
    if [[ -n $body ]]; then
        cmd+=" -H 'Content-Type: application/json' --data-raw '$body'"
    fi
    cmd+=" 'http://localhost:3000$path'"
    if ! raw=$(printf 'Authorization: Bearer %s\n' "$grafana_token_private" | remote "$cmd" 2>/dev/null); then
        if [[ $mode == url ]]; then
            printf '%s\n' 'status=0 class=transport rows=0' >&2
        else
            printf '%s\n' 'status=0 class=transport rows=0'
        fi
        return 1
    fi
    _grafana_parse "$mode" <<<"$raw"
}

# grafana_datasource_query_check UID
grafana_datasource_query_check() {
    (($# == 1)) && _grafana_uid_ok "$1" || {
        printf '%s\n' 'invalid datasource uid' >&2
        return 1
    }
    local body
    body='{"from":"now-5m","to":"now","queries":[{"refId":"A","datasource":{"uid":"'$1'"},"rawQuery":true,"query":"SHOW MEASUREMENTS LIMIT 1","resultFormat":"table"}]}'
    _grafana_call query POST /api/ds/query "$body"
}

# grafana_datasource_url UID: prints only the url field.
grafana_datasource_url() {
    (($# == 1)) && _grafana_uid_ok "$1" || {
        printf '%s\n' 'invalid datasource uid' >&2
        return 1
    }
    _grafana_call url GET "/api/datasources/uid/$1"
}

# grafana_token_check: GET /api/user must answer 200.
grafana_token_check() {
    _grafana_call plain GET /api/user
}
