"""Shared fake Grafana HTTP API for the datasource verification tests.

The response shapes were measured on Grafana 12.4.0 with a Viewer service
account token. Addresses are documentation placeholders. The fake runs in
place of `docker exec grafana curl ...`: it reads the header line from stdin
(as `curl -H @-` does) and prints the body, a newline and the HTTP status,
as `curl -w '\\n%{http_code}'` does.
"""

import json

TOKEN = "glsa_TESTtoken0123456789abcdef"
OLD_URL = "http://192.0.2.4:8086"
NEW_URL = "http://siem-influxdb:8086"

USER_BODY = {"id": 7, "login": "sa-viewer", "isServiceAccount": True}
DOWNSTREAM_400 = {"results": {"A": {
    "error": 'Get "http://192.0.2.4:8086/query?db=pfsense&q=SHOW+MEASUREMENTS+LIMIT+1": '
             "dial tcp 192.0.2.4:8086: connect: connection refused",
    "errorSource": "downstream", "status": 502}}}
QUERY_OK = {"results": {"A": {"status": 200, "frames": [{
    "schema": {"refId": "A", "name": "measurements", "fields": [
        {"name": "Time", "type": "time"}, {"name": "Value", "type": "string"}]},
    "data": {"values": [[1700000000000], ["cpu"]]}}]}}}
QUERY_EMPTY = {"results": {"A": {"status": 200, "frames": [{
    "schema": {"refId": "A", "fields": []}, "data": {"values": []}}]}}}
QUERY_EMPTY_COLUMNS = {"results": {"A": {"status": 200, "frames": [{
    "schema": {"refId": "A", "fields": []}, "data": {"values": [[], []]}}]}}}
QUERY_NO_FRAMES = {"results": {"A": {"status": 200, "frames": []}}}
QUERY_200_WITH_ERROR = {"results": {"A": {"error": "boom", "status": 500, "frames": [{
    "data": {"values": [[1], ["cpu"]]}}]}}}
QUERY_STATUS_500_WITH_FRAMES = {"results": {"A": {"status": 500, "frames": [{
    "data": {"values": [["x"]]}}]}}}
QUERY_NO_STATUS_OK = {"results": {"A": {"frames": [{"data": {"values": [[1], ["cpu"]]}}]}}}
QUERY_RAGGED_COLUMNS = {"results": {"A": {"status": 200, "frames": [{
    "data": {"values": [[1, 2], ["cpu"]]}}]}}}
QUERY_VALUES_NOT_LIST = {"results": {"A": {"status": 200, "frames": [{"data": {"values": "x"}}]}}}
QUERY_COLUMN_NOT_LIST = {"results": {"A": {"status": 200, "frames": [{"data": {"values": [[1], "cpu"]}}]}}}
QUERY_FRAMES_NOT_LIST = {"results": {"A": {"status": 200, "frames": {"data": {"values": [[1]]}}}}}
FORBIDDEN = {"message": "Permissions needed: datasources:query", "messageId": "accesscontrol.permissionDenied"}
UNAUTHORIZED = {"message": "Unauthorized", "messageId": "auth.unauthorized"}
SERVER_ERROR = {"message": "Internal Server Error"}


def datasource_body(uid, url):
    return {"id": 3, "uid": uid, "name": "InfluxDB-" + uid, "type": "influxdb", "url": url,
            "access": "proxy", "database": "pfsense", "readOnly": True}


# name -> (HTTP status, body)
QUERY_CASES = {
    "ok": (200, QUERY_OK),
    "downstream400": (400, DOWNSTREAM_400),
    "403": (403, FORBIDDEN),
    "401": (401, UNAUTHORIZED),
    "500": (500, SERVER_ERROR),
    "empty": (200, QUERY_EMPTY),
    "empty_columns": (200, QUERY_EMPTY_COLUMNS),
    "no_frames": (200, QUERY_NO_FRAMES),
    "error200": (200, QUERY_200_WITH_ERROR),
    "html": (200, "<html>not json</html>"),
    "status500_frames": (200, QUERY_STATUS_500_WITH_FRAMES),
    "no_status_ok": (200, QUERY_NO_STATUS_OK),
    "ragged": (200, QUERY_RAGGED_COLUMNS),
    "values_not_list": (200, QUERY_VALUES_NOT_LIST),
    "column_not_list": (200, QUERY_COLUMN_NOT_LIST),
    "frames_not_list": (200, QUERY_FRAMES_NOT_LIST),
}

# The fake itself, written to disk by write_fake(). Environment:
#   G_STATE_DIR  scratch directory for call counters
#   G_RESTARTED  "1" once Grafana runs with the new datasource file
#   G_USER, G_DS            HTTP status for GET /api/user, GET /api/datasources/uid/*
#   G_QUERY_PRE/POST        query case before/after the restart (default downstream400/ok)
#                           "flaky:N" fails the first N calls per uid, then succeeds
#   G_URL_PRE/POST          url field before/after the restart
FAKE_SCRIPT = r'''
import json, os, sys
sys.path.insert(0, os.environ["G_FAKES_DIR"])
import grafana_fakes as f

args = sys.argv[1:]
method = "GET"
body = ""
for i, word in enumerate(args):
    if word == "-X":
        method = args[i + 1]
    if word == "--data-raw":
        body = args[i + 1]
url = args[-1]
path = url.split("localhost:3000", 1)[1]
header = sys.stdin.read()
env = os.environ.get
restarted = env("G_RESTARTED") == "1"


def reply(status, doc):
    text = doc if isinstance(doc, str) else json.dumps(doc)
    sys.stdout.write(text + "\n" + str(status))
    sys.exit(0)


if header.strip() != "Authorization: Bearer " + f.TOKEN:
    reply(401, f.UNAUTHORIZED)
if path == "/api/user":
    status = int(env("G_USER", "200"))
    reply(status, f.USER_BODY if status == 200 else (f.FORBIDDEN if status == 403 else f.UNAUTHORIZED))
if path.startswith("/api/datasources/uid/"):
    uid = path.rsplit("/", 1)[1]
    status = int(env("G_DS", "200"))
    if status != 200:
        reply(status, f.FORBIDDEN)
    url_value = env("G_URL_POST", f.NEW_URL) if restarted else env("G_URL_PRE", f.OLD_URL)
    reply(200, f.datasource_body(uid, url_value))
if path == "/api/ds/query" and method == "POST":
    uid = json.loads(body)["queries"][0]["datasource"]["uid"]
    case = env("G_QUERY_POST", "ok") if restarted else env("G_QUERY_PRE", "downstream400")
    if case.startswith("flaky:"):
        counter = os.path.join(env("G_STATE_DIR"), "flaky-" + uid)
        n = int(open(counter).read()) if os.path.exists(counter) else 0
        open(counter, "w").write(str(n + 1))
        case = "downstream400" if n < int(case.split(":")[1]) else "ok"
    status, doc = f.QUERY_CASES[case]
    reply(status, doc)
reply(404, {"message": "not found"})
'''


def write_fake(directory):
    """Write the fake into directory and return its path."""
    path = directory / "fake_grafana.py"
    path.write_text(FAKE_SCRIPT)
    return path


def base_env(directory, fake):
    import os
    return {"G_STATE_DIR": str(directory), "G_FAKES_DIR": os.path.dirname(os.path.abspath(__file__)),
            "FAKE_GRAFANA": str(fake), "GRAFANA_VERIFY_TOKEN": TOKEN}
