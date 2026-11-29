#!/usr/bin/env bash
# Read-only export of Wazuh alert counts (issue #225, stage S1). Run on the owner's laptop:
#
#   GRAFANA_BASE_URL=<your Grafana address> WAZUH_DS_UID=<Wazuh datasource uid> \
#     bash scripts/wazuh-alert-export.sh
#
# Asks Grafana's datasource query endpoint (/api/ds/query) for the Wazuh alerts already in the
# indexer and counts them, for the chosen window, grouped by rule id, rule description, rule level
# and agent name. It writes the full table to a private file (mode 0600 in a 0700 folder, outside
# the repo) and prints only counts and names: totals, counts per level and the busiest rules. No
# raw log content (no full_log, no data.* fields) is requested, so none can be printed or stored.
#
# This is stage S1 only: it classifies nothing, tunes nothing and enables nothing.
#
# Security model, same as the Grafana rules-export script:
#   - The Viewer token is read from the secret manager on this machine. It is never printed,
#     never in a command line and never written to a file; curl gets it on stdin (-K -).
#   - Read-only: one POST that only runs an aggregation query. The address comes from the
#     environment (GRAFANA_BASE_URL); https is always accepted, plain http only for loopback or
#     with WAZUH_EXPORT_ALLOW_HTTP=1 (a private network you trust).
#   - Fails closed with a clear message on any error (nothing is left behind on failure: the export is built in a temporary folder and renamed into place last; only SIGKILL or power loss can strand one, and the next run removes it). Bounded
#     runtime (curl --max-time, --max-filesize) and bounded result size (MAX_ROWS).
#   - Rule names, descriptions and agent names are untrusted text: control, bidi, zero-width and C1
#     characters are stripped, and the text is cut short, before it is printed or stored.
#
# UNVERIFIED (not checked against the live system; the plan only says "OpenSearch read on
# wazuh-alerts-*"), so each is configurable:
#   - the Grafana datasource uid of the Wazuh indexer: WAZUH_DS_UID (required, no default);
#   - the datasource type string: WAZUH_EXPORT_DS_TYPE (default grafana-opensearch-datasource);
#   - the field names: WAZUH_FIELD_RULE_ID (rule.id), WAZUH_FIELD_DESC (rule.description),
#     WAZUH_FIELD_LEVEL (rule.level), WAZUH_FIELD_AGENT (agent.name), WAZUH_TIME_FIELD (@timestamp).
#     The plan and scripts/deploy-grafana-alerts.py use rule.id and rule.level; rule.description,
#     agent.name and the time field are the usual Wazuh names but were not seen in the repo;
#   - the shape of the Grafana answer: one table frame whose columns are named after the four
#     fields plus "Count". The script refuses any other shape (it never prints text from the response);
#   - the terms sizes (500 rules, 3 descriptions per rule, 3 levels per description, 200 agents per
#     level); when any aggregation reaches its size the answer may be missing buckets, so the script
#     refuses it (judged on the raw values, before any text is cut) and writes nothing.
# Optional: WAZUH_EXPORT_DAYS (1 to 90, default 30), WAZUH_EXPORT_QUERY (a Lucene filter, default
# all alerts), WAZUH_EXPORT_DIR (default ~/.local/share/siem-docker-stack-dev), WAZUH_EXPORT_STAMP.
set -euo pipefail
# Never trace this script: a trace line would print the token. This also undoes bash -x and an
# inherited SHELLOPTS=xtrace before anything secret is read.
set +x

MAX_ROWS=20000       # an answer of this many rows or more may have been cut short: refuse it
# Reserved text the missing-value bucket of the text fields carries. It is never shown: a row built from it is
# flagged (rule_id_missing, description_missing, agent_missing) so it stays apart from a real value that merely
# looks like a display label such as "(blank)" or "(none)". Residual: OpenSearch merges the bucket with a
# real value equal to this reserved text, which no real Wazuh field is expected to hold.
MISSING_STR="__wazuh_export_missing__"
MISSING_NUM=-1           # the same for the numeric level field (refused: level must be 0 to 15)
MAX_LEVEL=15         # Wazuh rule levels run 0 to 15
MAX_COUNT=9007199254740991   # 2^53-1: beyond this jq arithmetic loses precision
TERMS_RULES=500
TERMS_DESC=3
TERMS_LEVEL=3
TERMS_AGENT=200
TOP_RULES=25

die() { echo "wazuh-alert-export: $*" >&2; exit 1; }

command -v jq > /dev/null 2>&1 || die "jq is required"
command -v curl > /dev/null 2>&1 || die "curl is required"
[ "$#" -eq 0 ] || die "usage: wazuh-alert-export.sh (no arguments; settings come from the environment, see the header)"

# ---- settings, all checked before the token is read -------------------------------------------
BASE="${GRAFANA_BASE_URL-}"
[ -n "$BASE" ] || die "GRAFANA_BASE_URL is not set; set it to your Grafana address (http(s)://host[:port])"
BASE="${BASE%/}"
URL_RE='^(https?)://(\[::1\]|[A-Za-z0-9._-]+)(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$'
[[ "$BASE" =~ $URL_RE ]] || die "GRAFANA_BASE_URL is not a plain http(s)://host[:port][/path] address"
URL_SCHEME="${BASH_REMATCH[1]}"
URL_HOST="${BASH_REMATCH[2]}"

# The address named here receives the Viewer token, so it must be trusted configuration.
is_loopback() {
    local oct
    case "$1" in
        localhost | '[::1]') return 0 ;;
        127.*.*.*)
            [[ "$1" =~ ^127(\.[0-9]{1,3}){3}$ ]] || return 1
            for oct in ${1//./ }; do [ "$((10#$oct))" -le 255 ] || return 1; done
            return 0 ;;
    esac
    return 1
}
if [ "$URL_SCHEME" = http ] && ! is_loopback "$URL_HOST" && [ "${WAZUH_EXPORT_ALLOW_HTTP-}" != 1 ]; then
    die "GRAFANA_BASE_URL is plain http to a non-loopback host, which would send the token unencrypted; use https, or set WAZUH_EXPORT_ALLOW_HTTP=1 if you trust that network"
fi

check_name() { # name value regex what
    [[ "$2" =~ $3 ]] || die "$1 is not valid ($4)"
}
DS_UID="${WAZUH_DS_UID-}"
[ -n "$DS_UID" ] || die "WAZUH_DS_UID is not set; set it to the Grafana datasource uid of the Wazuh indexer"
check_name WAZUH_DS_UID "$DS_UID" '^[A-Za-z0-9_-]{1,64}$' "letters, digits, _ and - only"
DS_TYPE="${WAZUH_EXPORT_DS_TYPE-grafana-opensearch-datasource}"
check_name WAZUH_EXPORT_DS_TYPE "$DS_TYPE" '^[A-Za-z0-9_.-]{1,64}$' "letters, digits, _ . - only"
FIELD_RE='^[A-Za-z0-9_.@-]{1,64}$'
F_ID="${WAZUH_FIELD_RULE_ID-rule.id}";          check_name WAZUH_FIELD_RULE_ID "$F_ID" "$FIELD_RE" "a field name"
F_DESC="${WAZUH_FIELD_DESC-rule.description}";  check_name WAZUH_FIELD_DESC "$F_DESC" "$FIELD_RE" "a field name"
F_LEVEL="${WAZUH_FIELD_LEVEL-rule.level}";      check_name WAZUH_FIELD_LEVEL "$F_LEVEL" "$FIELD_RE" "a field name"
F_AGENT="${WAZUH_FIELD_AGENT-agent.name}";      check_name WAZUH_FIELD_AGENT "$F_AGENT" "$FIELD_RE" "a field name"
F_TIME="${WAZUH_TIME_FIELD-@timestamp}";        check_name WAZUH_TIME_FIELD "$F_TIME" "$FIELD_RE" "a field name"
DAYS="${WAZUH_EXPORT_DAYS-30}"
check_name WAZUH_EXPORT_DAYS "$DAYS" '^[0-9]{1,2}$' "a whole number of days, 1 to 90"
DAYS=$((10#$DAYS))
{ [ "$DAYS" -ge 1 ] && [ "$DAYS" -le 90 ]; } || die "WAZUH_EXPORT_DAYS is not valid (a whole number of days, 1 to 90)"
LUCENE="${WAZUH_EXPORT_QUERY-}"
case "$LUCENE" in
    *[[:cntrl:]]*) die "WAZUH_EXPORT_QUERY has control characters" ;;
esac
[ "${#LUCENE}" -le 500 ] || die "WAZUH_EXPORT_QUERY is longer than 500 characters"
STAMP="${WAZUH_EXPORT_STAMP-$(date +%Y%m%d-%H%M%S)}"
check_name WAZUH_EXPORT_STAMP "$STAMP" '^[A-Za-z0-9_-]{1,40}$' "letters, digits, _ and - only"
OUT_PARENT="${WAZUH_EXPORT_DIR-${HOME:?HOME is not set}/.local/share/siem-docker-stack-dev}"
[ -n "$OUT_PARENT" ] || die "WAZUH_EXPORT_DIR is empty"
OUT_DIR="$OUT_PARENT/wazuh-export-$STAMP"
[ ! -e "$OUT_DIR" ] || die "$OUT_DIR already exists; not reusing it"

# The output path must be absolute, hold no symlink, and every existing folder on it (the parent
# itself and all its ancestors) must be owned by you or by root and not writable by group or others;
# the one exception is a root-owned folder with the sticky bit (like /tmp). The parent itself must be
# yours and private. Otherwise someone else could rename a folder on the path and redirect the export.
# Residual, stated plainly: this is a check by path name, so a process running as your own user (or
# root) can still swap things between the check and the use, and a same-user attacker is out of scope.
check_ancestor() { # an existing path that is not a symlink
    local path="$1" perm owner IFS=$' \t\n'
    read -r perm _ owner _ <<< "$(LC_ALL=C ls -ldn -- "$path")"
    { [ "$owner" = "$(id -u)" ] || [ "$owner" = 0 ]; } || die "$path is owned by another user; refusing it in the output path"
    if [ "${perm:5:1}" = w ] || [ "${perm:8:1}" = w ]; then
        { [ "$owner" = 0 ] && [[ "${perm:9:1}" == [tT] ]]; } \
            || die "$path is group or world writable (and not a root-owned sticky folder); refusing it in the output path"
    fi
}
check_parent() {
    local p="$OUT_PARENT" part acc="" perm
    [[ "$p" == /* ]] || die "WAZUH_EXPORT_DIR must be an absolute path"
    check_ancestor /
    local IFS=/
    for part in $p; do
        [ -n "$part" ] || continue
        acc="$acc/$part"
        if [ -L "$acc" ]; then die "$acc is a symlink; refusing it in the output path"; fi
        [ -e "$acc" ] || break
        check_ancestor "$acc"
    done
    if [ -e "$p" ]; then
        [ -d "$p" ] || die "$p is not a directory"
        [ -O "$p" ] || die "$p is not owned by you"
        perm=$(LC_ALL=C ls -ld -- "$p")
        [ "${perm:5:1}" != w ] && [ "${perm:8:1}" != w ] || die "$p is group or world writable; use a private folder"
    fi
}
check_parent

# ---- the token ----------------------------------------------------------------------------------
TOK=$(doppler secrets get GRAFANA_VIEWER_TOKEN --plain --project homelab --config prd_network 2> /dev/null) \
    || die "could not read the token from the secret manager"
[ -n "$TOK" ] || die "the token is empty"
case "$TOK" in
    *[[:cntrl:]]* | *'"'* | *\\*) die "the token has characters that are not allowed in a header" ;;
esac

# ---- the query: counts only, nested terms aggregation, no document fields ----------------------
payload=$(jq -nc --arg uid "$DS_UID" --arg type "$DS_TYPE" --arg time "$F_TIME" --arg q "$LUCENE" \
    --arg f1 "$F_ID" --arg f2 "$F_DESC" --arg f3 "$F_LEVEL" --arg f4 "$F_AGENT" --arg days "$DAYS" \
    --arg s1 "$TERMS_RULES" --arg s2 "$TERMS_DESC" --arg s3 "$TERMS_LEVEL" --arg s4 "$TERMS_AGENT" \
    --arg ms "$MISSING_STR" --arg mn "$MISSING_NUM" '
  # each aggregation is nested under the previous one (parent) and has a deliberate missing bucket, so an
  # alert without that field is counted under a visible label instead of being dropped
  def terms($id; $parent; $f; $size; $missing): {id: $id, type: "terms", field: $f,
    settings: {size: $size, order: "desc", orderBy: "_count", min_doc_count: "1", missing: $missing}}
    + (if $parent == null then {} else {parent: $parent} end);
  {from: ("now-" + $days + "d"), to: "now", queries: [{refId: "A", datasource: {type: $type, uid: $uid},
    queryType: "lucene", query: $q, timeField: $time, metrics: [{id: "1", type: "count"}],
    bucketAggs: [terms("2"; null; $f1; $s1; $ms), terms("3"; "2"; $f2; $s2; $ms),
      terms("4"; "3"; $f3; $s3; $mn), terms("5"; "4"; $f4; $s4; $ms)]}]}')

rc=0
resp=$(printf 'header = "Authorization: Bearer %s"\n' "$TOK" \
    | curl -q -sS -K - --max-time 60 --connect-timeout 5 --proto '=http,https' \
        --max-filesize 16777216 -H 'Content-Type: application/json' \
        --data-binary "$payload" -w '\n%{http_code}' "$BASE/api/ds/query") || rc=$?
[ "$rc" -eq 0 ] || die "curl failed (exit $rc)"
code="${resp##*$'\n'}"
body="${resp%$'\n'*}"
[ "$code" = "200" ] || die "Grafana answered HTTP $code"

# ---- parse: strict, one pass, sanitize every untrusted string -----------------------------------
parsed=$(printf '%s' "$body" | jq -c --arg f1 "$F_ID" --arg f2 "$F_DESC" --arg f3 "$F_LEVEL" --arg f4 "$F_AGENT" \
    --argjson days "$DAYS" --argjson max "$MAX_ROWS" --argjson maxlevel "$MAX_LEVEL" --argjson maxcount "$MAX_COUNT" \
    --argjson tr "$TERMS_RULES" --argjson td "$TERMS_DESC" --argjson tl "$TERMS_LEVEL" --argjson ta "$TERMS_AGENT" \
    --arg ms "$MISSING_STR" '
  def clean($n): tostring
    | gsub("[\\x{0}-\\x{1f}\\x{7f}-\\x{9f}\\x{61c}\\x{200b}-\\x{200f}\\x{2028}-\\x{202e}\\x{2066}-\\x{2069}\\x{feff}]"; "")
    | .[0:$n] | if . == "" then "(blank)" else . end;
  # Every message we raise is a fixed text carried in an object: nothing from the response is ever in it, so
  # it is safe to print. Any other jq error is reported generically (its text can quote the response).
  def fail($m): error({export: $m});
  def column($names; $n): ($names | index($n)) as $i
    | if $i == null then fail("the answer has no column named like one of the configured fields") else $i end;
  def body:
  if (type) != "object" then fail("the answer is not a JSON object")
  elif has("message") or has("error") then fail("Grafana returned an error")
  elif ((.results | type) != "object") then fail("the answer has no results")
  elif (.results | keys) != ["A"] then fail("the answer results do not match the query sent")
  elif (.results.A | has("error")) then fail("the query returned an error")
  elif ((.results.A.frames | type) != "array") then fail("the answer has no frames")
  elif (.results.A.frames | length) == 0 then {days: $days, rows: []}
  elif (.results.A.frames | length) != 1 then fail("the answer has more than one frame")
  else
    .results.A.frames[0] as $fr
    | if ((($fr.schema.fields) | type) != "array") or ((($fr.data.values) | type) != "array")
         or (($fr.schema.fields | length) != ($fr.data.values | length))
         or ([$fr.data.values[] | type] | all(. == "array") | not)
         or (([$fr.data.values[] | length] | unique | length) > 1)
      then fail("the result frame is malformed")
      else ($fr.schema.fields | map(.name)) as $names
        | if ($names | all(type == "string") | not) then fail("the result frame is malformed")
          elif (($names | index($f1)) == null or ($names | index($f2)) == null or ($names | index($f3)) == null
                or ($names | index($f4)) == null or ($names | index("Count")) == null)
          then fail("the answer columns are not the expected ones; check the WAZUH_FIELD_* settings and WAZUH_EXPORT_DS_TYPE")
          else
            [column($names; $f1), column($names; $f2), column($names; $f3), column($names; $f4), column($names; "Count")] as $c
            | ($fr.data.values[0] | length) as $len
            | if $len >= $max then fail($max | tostring | "\(.) or more rows; the answer may be truncated, refusing it")
              else
                [range(0; $len) as $i | ($c | map($fr.data.values[.][$i]))] as $raw
                | {days: $days, rows: [range(0; $len) as $i
                  | ($c | map($fr.data.values[.][$i])) as $v
                  | if ($v[0] == null or ($v[0] | type) == "object" or ($v[0] | type) == "array") then fail("a rule id is missing")
                    elif ($v[2] | type) != "number" and (($v[2] | type) != "string" or ($v[2] | test("^[0-9]{1,3}$") | not))
                    then fail("a rule level is not a number")
                    elif ($v[4] | type) != "number" or $v[4] < 0 or $v[4] != ($v[4] | floor) or $v[4] > $maxcount
                    then fail("a count is not a whole number in the safe range")
                    elif ($v[2] | tonumber) < 0 or ($v[2] | tonumber) != (($v[2] | tonumber) | floor)
                         or ($v[2] | tonumber) > $maxlevel
                    then fail("a rule level is not a whole number from 0 to " + ($maxlevel | tostring))
                    else ($v[0] == $ms) as $mi | ($v[1] == null or $v[1] == "" or $v[1] == $ms) as $md
                         | ($v[3] == null or $v[3] == "" or $v[3] == $ms) as $ma
                    | {rule_id: (if $mi then "(missing)" else ($v[0] | clean(40)) end), rule_id_missing: $mi,
                          description: (if $md then "(blank)" else ($v[1] | clean(200)) end), description_missing: $md,
                          level: ($v[2] | tonumber),
                          agent: (if $ma then "(none)" else ($v[3] | clean(80)) end), agent_missing: $ma,
                          count: $v[4]} end]}
                  | if ([.rows[].count] | add) > $maxcount then fail("the total count is beyond the safe range") else . end
                  # saturation is judged on the raw bucket values, before any text is cut short
                  | if (($raw | map(.[0] | tostring) | unique | length) >= $tr)
                       or ($raw | group_by(.[0] | tostring) | any(([.[] | .[1] | tostring] | unique | length) >= $td))
                       or ($raw | group_by([(.[0] | tostring), (.[1] | tostring)]) | any(([.[] | .[2] | tostring] | unique | length) >= $tl))
                       or ($raw | group_by([(.[0] | tostring), (.[1] | tostring), (.[2] | tostring)]) | any(([.[] | .[3] | tostring] | unique | length) >= $ta))
                    then fail("the answer reached an aggregation size limit (rules, descriptions, levels or agents); counts would be incomplete, refusing it")
                    else . end
              end
          end
      end
  end;
  try body catch (if type == "object" and (.export | type) == "string" then {export_error: .export}
                  else {export_error: "the answer could not be read as the expected table"} end)' 2> /dev/null) || die "could not read the Grafana answer (it is not valid JSON, or not the expected shape)"
emsg=$(printf '%s' "$parsed" | jq -r '.export_error // empty') || die "could not read the Grafana answer"
[ -z "$emsg" ] || die "could not read the Grafana answer: $emsg"

nrows=$(printf '%s' "$parsed" | jq '.rows | length')
[ "$nrows" -gt 0 ] || die "no Wazuh alerts in the last $DAYS days for this query (check WAZUH_DS_UID, the field names and WAZUH_EXPORT_QUERY)"

# ---- write the private file (only after the whole answer was accepted) --------------------------
umask 077
mkdir -p "$OUT_PARENT" || die "could not create $OUT_PARENT"
check_parent
# Build everything in a private temporary folder next to the final one and rename it into place only
# after every step has worked, so a failure leaves nothing behind.
# A run killed without a chance to clean up (SIGKILL, power loss) leaves its private temporary folder;
# remove such leftovers: exact mktemp-shaped name, a real folder (not a symlink), owned by you, owner-only,
# and older than an hour (so a running export is never touched).
for stale in "$OUT_PARENT"/.wazuh-export-tmp.*; do
    [[ "${stale##*/}" =~ ^\.wazuh-export-tmp\.[A-Za-z0-9]{6}$ ]] || continue
    [ -d "$stale" ] && [ ! -L "$stale" ] && [ -O "$stale" ] || continue
    [[ "$(LC_ALL=C ls -ld -- "$stale")" == drwx------* ]] || continue
    [ -n "$(find "$stale" -maxdepth 0 -mmin +60 2> /dev/null)" ] || continue
    rm -rf -- "$stale" || echo "wazuh-export: could not remove the stale folder $stale" >&2
done
TMP_DIR=$(mktemp -d "$OUT_PARENT/.wazuh-export-tmp.XXXXXX") || die "could not create a temporary folder in $OUT_PARENT"
trap '[ -z "${TMP_DIR-}" ] || rm -rf -- "$TMP_DIR"' EXIT
chmod 700 "$TMP_DIR"
OUT_FILE="$TMP_DIR/alert-counts.json"
printf '%s' "$parsed" | jq --arg at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --argjson tr "$TERMS_RULES" --argjson td "$TERMS_DESC" --argjson tl "$TERMS_LEVEL" --argjson ta "$TERMS_AGENT" '
  {exported_at: $at, window_days: .days, total: ([.rows[].count] | add),
   terms_sizes: {rules: $tr, descriptions: $td, levels: $tl, agents: $ta},
   rows: (.rows | sort_by(-.count, .rule_id, .agent, .rule_id_missing, .description_missing, .agent_missing))}' > "$OUT_FILE" || die "could not write $OUT_FILE"
chmod 600 "$OUT_FILE"

# ---- print counts and names only ----------------------------------------------------------------
summary=$(jq -r --argjson top "$TOP_RULES" '
  def pad($w): . + (" " * ([$w - length, 0] | max));
  def rpad($w): (" " * ([$w - length, 0] | max)) + .;
  (.rows | group_by([.rule_id, .rule_id_missing]) | map({id: .[0].rule_id, level: (max_by(.count).level), n: (map(.count) | add),
     agents: (map([.agent, .agent_missing]) | unique | length), d: (max_by(.count).description)}) | sort_by(-.n, .id)) as $r
  | ([.rows[] | [.agent, .agent_missing]] | unique | length) as $na
  | "window: last \(.window_days) days",
    "alerts: \(.total)",
    "rules: \($r | length)",
    "agents: \($na)",
    "per level: " + ([.rows | group_by(.level)[] | "L\(.[0].level)=\(map(.count) | add)"] | join(" ")),
    "",
    ([{id: "RULE", level: "LEVEL", n: "ALERTS", agents: "AGENTS", d: "DESCRIPTION"}]
      + ($r[:$top] | map(.level |= tostring | .n |= tostring | .agents |= tostring))) as $t
    | ([$t[].id | length] | max) as $wi | ([$t[].level | length] | max) as $wl
    | ([$t[].n | length] | max) as $wn | ([$t[].agents | length] | max) as $wa
    | ($t[] | [(.id | pad($wi)), (.level | pad($wl)), (.n | rpad($wn)), (.agents | rpad($wa)), .d[0:60]] | join("  ")),
    (if ($r | length) > $top then "... \($r | length) rules in total; the file has all of them" else empty end)' "$OUT_FILE") \
    || die "could not format the export"
[ ! -e "$OUT_DIR" ] || die "$OUT_DIR appeared meanwhile; not reusing it"
mv -T -- "$TMP_DIR" "$OUT_DIR" || die "could not move the export into place"
TMP_DIR=""
OUT_FILE="$OUT_DIR/alert-counts.json"
printf '%s\n' "$summary"
echo
echo "exported to: $OUT_FILE"
