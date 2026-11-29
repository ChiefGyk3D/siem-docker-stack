# Wazuh alert export (issue #225, stage S1)

`scripts/wazuh-alert-export.sh` counts the Wazuh alerts in the indexer for a chosen window, grouped by
rule id, rule description, rule level and agent. It is the read-only baseline for refining the Wazuh and
security alerts: it shows which rules fire, how often and on which agents, so later stages can set
thresholds from data. It classifies, tunes and enables nothing, and no Wazuh or security alert reaches the
phone because of it.

It makes one aggregation query through Grafana's `/api/ds/query` endpoint with the Grafana Viewer token
from the secret manager on your machine. The token is never printed (not even under `bash -x`, which the
script switches off), never on a command line, never exported to a child process and never written to a
file. It asks only for counts, so no raw log content (`full_log`, `data.*`) is fetched, printed or stored.

## Run it (on your laptop)

```bash
GRAFANA_BASE_URL=<your Grafana address, e.g. https://host:3000> WAZUH_DS_UID=<Wazuh datasource uid> bash scripts/wazuh-alert-export.sh
```

For plain `http://` to a private address you trust, say so on purpose by adding `WAZUH_EXPORT_ALLOW_HTTP=1`.
https and loopback addresses need no opt-in. Needs `jq`, `curl` and a logged-in `doppler` (token
`GRAFANA_VIEWER_TOKEN`, project `homelab`, config `prd_network`). Find the datasource uid in Grafana under
Connections, Data sources (the uid is in the address of the Wazuh data source page).

## What you get

- The terminal shows counts and names only: the window, total alerts, number of rules and agents, alerts per
  level, and the 25 busiest rules (rule id, level, alert count, number of agents, description).
- The full table goes to `~/.local/share/siem-docker-stack-dev/wazuh-export-<timestamp>/alert-counts.json`
  (folder mode 0700, file mode 0600, outside the repo; keep it out of git). Each row has `rule_id`,
  `description`, `level`, `agent` and `count`. Rule and agent names are untrusted text: control, bidi and
  zero-width characters are stripped and long text is cut before it is printed or stored.
- Nothing is left behind when anything goes wrong: the export is built in a private temporary folder
  (`.wazuh-export-tmp.XXXXXX` inside the output parent) and renamed into place only after every step worked.
  The script exits 1 with one line on stderr for: a missing or empty token, a curl failure or timeout (60 s),
  a non-200 answer, a malformed or unexpected answer, an empty result, 20000 or more rows (the answer may be
  truncated), a rule level outside 0 to 15, a count (or total) above 2^53-1, or an aggregation that reached
  its size (see below). One exception: SIGKILL, power loss or a shell crash cannot be caught, so the
  temporary folder can stay behind. The next run removes such leftovers: only a real folder (not a symlink)
  named exactly like mktemp's `.wazuh-export-tmp.` plus six letters or digits, owned by you, mode 0700 and
  older than an hour (so a running export is never touched).
- The output path (`WAZUH_EXPORT_DIR`) must be absolute with no symlink in it. Every existing folder on it,
  the parent and all its ancestors, must be owned by you or root and not writable by group or others (a
  root-owned folder with the sticky bit, like `/tmp`, is the one exception), and the parent itself must be
  yours and private. Anything else is refused before the token is read. Residual risk, stated plainly: this is
  a check by path name, not by held file descriptors, so a process running as your own user (or root) can
  still swap a folder between the check and its use. A same-user attacker is outside what this script defends.

## Settings (environment)

| Variable | Default | Meaning |
|---|---|---|
| `GRAFANA_BASE_URL` | required | Grafana address, `http(s)://host[:port][/path]` |
| `WAZUH_DS_UID` | required | Grafana datasource uid of the Wazuh indexer |
| `WAZUH_EXPORT_DAYS` | 30 | Window, 1 to 90 days |
| `WAZUH_EXPORT_QUERY` | all alerts | Optional Lucene filter |
| `WAZUH_EXPORT_DIR` | `~/.local/share/siem-docker-stack-dev` | Parent folder for the private export |
| `WAZUH_EXPORT_ALLOW_HTTP` | unset | `1` allows plain http to a non-loopback host |
| `WAZUH_EXPORT_DS_TYPE` | `grafana-opensearch-datasource` | Datasource type string |
| `WAZUH_FIELD_RULE_ID`, `_DESC`, `_LEVEL`, `_AGENT` | `rule.id`, `rule.description`, `rule.level`, `agent.name` | Field names |
| `WAZUH_TIME_FIELD` | `@timestamp` | Time field |

### Trust assumption

The script sends the Viewer token to whatever `GRAFANA_BASE_URL` names. Set it yourself on the command
line and do not take it from a file or a shared shell profile you do not control.

## Unverified (S1 has not yet run against the live system)

- The datasource uid and type, the field names (`rule.description`, `agent.name` and the time field are the
  usual Wazuh names but are not confirmed in this repo) and the shape of the answer (one table frame with the
  four fields plus `Count`). If a name is wrong the script says the answer columns are not the expected
  ones; set the variables above and run again. Error lines never quote text from the response (a hostile or
  misconfigured endpoint could put the token in it), so they are fixed sentences.
- The terms sizes (500 rules, 3 descriptions per rule, 3 levels per description, 200 agents per rule,
  description and level) are fixed in the script and recorded in the JSON (`terms_sizes`). If an aggregation
  reaches its size, buckets may be missing, so the script refuses the answer and writes nothing (judged on the
  raw values, before any text is cut short). Narrow the window or add a `WAZUH_EXPORT_QUERY` filter and run again.
- The query nests the four terms aggregations in order (rule id, then description under it, level under that,
  agent under that) by listing them in that order and giving each one a `parent` field naming the one before.
  That is how the Grafana OpenSearch query model is understood here, but the `parent` field name and the
  exact table shape Grafana returns for it were not checked against a live Grafana. Each aggregation also
  carries a `missing` bucket (a reserved text, `__wazuh_export_missing__`, for text fields; `-1` for the level) so an
  alert lacking a field is counted, not dropped. Rows built from it carry `rule_id_missing`,
  `description_missing` and `agent_missing` booleans (shown as `(missing)`, `(blank)`, `(none)`), so they stay
  apart from a real value that is literally named `(blank)` or `(none)`; an empty description or agent counts
  as missing too. An alert with no level makes the script refuse the answer (levels are 0 to 15). Residual:
  OpenSearch merges the missing bucket with a real value equal to the reserved text; none is expected.
  Whether the live datasource honors `missing` for these field types is also unverified.
- curl is started with `-q` as its first option, so a `.curlrc` in your home folder (for example one that
  turns on tracing) is ignored, as in `scripts/secure-curl.sh`.
- The first live run is the verification. Record the result in issue #225.

## Next stages (not part of this script)

S2 classifies each rule, S3 tunes thresholds and exclusions, S4 enables, and only the owner's own message
approves a rule to page the phone. Until then, Wazuh and security alerts stay off the phone. Drop the
Viewer access when S1 is done.
