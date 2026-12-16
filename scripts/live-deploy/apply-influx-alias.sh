#!/usr/bin/env bash
set -euo pipefail

# Fail closed under shell tracing: xtrace would print the token on the first
# line that expands it. This runs before any line that touches the token.
case $- in
    *x*)
        printf '%s\n' 'Refusing to run with shell tracing on (bash -x, set -x or SHELLOPTS=xtrace) because it would print the Grafana token.' >&2
        exit 2
        ;;
esac

# Keep the Grafana token out of every child process. Before any subprocess,
# move it from the exported operator variable to a private shell variable and
# drop the exported one. The operator interface stays GRAFANA_VERIFY_TOKEN.
# No core dump may hold it either.
# An inherited grafana_token_private keeps its export flag on assignment, so
# drop it first and clear the flag after, before any child process.
unset grafana_token_private
grafana_token_private=${GRAFANA_VERIFY_TOKEN-}
export -n grafana_token_private
unset GRAFANA_VERIFY_TOKEN
ulimit -c 0

# Design: plan is entirely local. Arguments are restricted before any SSH call.
host='' key='' compose_dir='' service='' grafana='' network='' datasources_dir=''
compose_file=docker-compose.yml compose_network=
alias_name=siem-influxdb
mode=plan
invalid() {
    printf 'Invalid %s\n' "$1" >&2
    exit 1
}
while (($#)); do
    case "$1" in
        --apply)
            mode=apply
            shift
            ;;
        --plan)
            mode=plan
            shift
            ;;
        --host | --key | --compose-dir | --service | --grafana-container | --network | --compose-file | --compose-network | --datasources-dir | --alias)
            (($# >= 2)) || invalid argument
            case "$1" in
                --host) host=$2 ;;
                --key) key=$2 ;;
                --compose-dir) compose_dir=$2 ;;
                --service) service=$2 ;;
                --grafana-container) grafana=$2 ;;
                --network) network=$2 ;;
                --datasources-dir) datasources_dir=$2 ;;
                --compose-file) compose_file=$2 ;;
                --compose-network) compose_network=$2 ;;
                --alias) alias_name=$2 ;;
            esac
            shift 2
            ;;
        *) invalid argument ;;
    esac
done
[[ $host =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.-]*@[a-zA-Z0-9][a-zA-Z0-9.-]*$ ]] || invalid host
for path in "$key" "$compose_dir" "$datasources_dir"; do
    [[ $path =~ ^/[a-zA-Z0-9_./-]+$ && /$path/ != *'/../'* && /$path/ != *'/./'* ]] || invalid path
done
[[ $datasources_dir != */ && $datasources_dir != *//* ]] || invalid path
[[ -n $compose_network ]] || compose_network=$network
for name in "$service" "$grafana" "$network" "$alias_name" "$compose_file" "$compose_network"; do
    [[ $name =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]] || invalid name
done
for name in "$service" "$compose_network" "$alias_name"; do
    [[ $name =~ ^[a-z0-9_-]+$ ]] || invalid name
done
[[ ! $alias_name =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || invalid alias
if [[ ${INFLUX_URL-} =~ ^(https?://)?[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(:[0-9]+)?(/.*)?$ ]]; then
    invalid INFLUX_URL
fi
REMOTE_TIMEOUT=${REMOTE_TIMEOUT-60}
poll_sleep=${APPLY_POLL_SLEEP-2}
[[ $REMOTE_TIMEOUT =~ ^[1-9][0-9]{0,2}$ && $REMOTE_TIMEOUT -le 600 ]] || invalid REMOTE_TIMEOUT
[[ $poll_sleep =~ ^[1-9][0-9]?$ && $poll_sleep -le 30 ]] || invalid APPLY_POLL_SLEEP
# Seconds to let Grafana run alert rule evaluation cycles before the final log scan.
observe_wait=${APPLY_OBSERVE_WAIT-15}
[[ $observe_wait =~ ^[0-9]{1,2}$ && $observe_wait -le 60 ]] || invalid APPLY_OBSERVE_WAIT
if [[ $mode == plan ]]; then
    printf '%s\n' 'Plan: validate REMOTE_TIMEOUT (1-600), APPLY_POLL_SLEEP (1-30) and APPLY_OBSERVE_WAIT (0-60), SSH, alias ownership, authentication, InfluxDB storage and Grafana mount against GF_PATHS_PROVISIONING.'
    printf '%s\n' 'Plan: recheck regular compose file (no symlink) at backup (umask 077, verify 0600) and replacement. Check the ticket under lock for replacement and InfluxDB recreation. Verify mount type/source, database names and nondecreasing measurement counts per database.'
    printf '%s\n' 'Plan: after alias resolution, use flock and the ticket to create and verify a noclobber SHA-256 snapshot or record absence, then install alerting-influx.yml.'
    printf '%s\n' 'Plan: restart only Grafana, verify the mounted file SHA-256 and poll /api/health inside the container up to 30 times.'
    printf '%s\n' 'Plan: reject provisioning or alert rule evaluation errors in the logs, then require each alert datasource url to equal the alias url and a datasource query through the Grafana API (GRAFANA_VERIFY_TOKEN, Viewer service account) to return rows, with up to 5 tries, then wait APPLY_OBSERVE_WAIT seconds (0-60) and scan the logs again.'
    printf '%s\n' 'Plan: on failure reacquire the same lock within REMOTE_TIMEOUT to revoke the ticket before restore or report ROLLBACK FAILED. Verify Grafana, restored compose and InfluxDB before locked snapshot cleanup.'
    exit 0
fi
[[ -n $grafana_token_private ]] || {
    printf '%s\n' 'PREFLIGHT FAILED: set GRAFANA_VERIFY_TOKEN to a read-only Grafana Viewer service account token in the environment.' >&2
    printf '%s\n' 'STEP 1 FAILED: no remote change was made.' >&2
    exit 1
}
# Apply mode, step 1: read-only preflight. Nothing here changes the remote host.
# Every value interpolated into a remote command was validated above.
preflight_fail() {
    printf 'PREFLIGHT FAILED: %s\n' "$1" >&2
    printf '%s\n' 'STEP 1 FAILED: no remote change was made.' >&2
    exit 1
}
remote() {
    timeout "${2:-$REMOTE_TIMEOUT}" ssh -i "$key" -o BatchMode=yes -o IdentitiesOnly=yes \
        -o ConnectTimeout=10 -- "$host" "$1"
}

# shellcheck source=lib-grafana-query.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib-grafana-query.sh"
expected_url="http://$alias_name:8086"
datasource_uids=() # filled from the parsed template manifest (expected.json) below
# Format check before the first SSH call, so a malformed token never reaches a remote step.
_grafana_token_ok || preflight_fail 'GRAFANA_VERIFY_TOKEN has an invalid format (expected a Grafana service account token)'

cf="$compose_dir/$compose_file"
remote "[ -f '$cf' ] && [ ! -L '$cf' ]" ||
    preflight_fail 'could not verify a regular, non-symlink compose file over SSH'

printf '%s\n' 'Preflight: locating the InfluxDB container.'
cid=$(remote "cd '$compose_dir' && docker compose -f '$compose_file' ps -q '$service'") ||
    preflight_fail 'could not list the compose service over SSH'
[[ $cid =~ ^[0-9a-f]{12,64}$ ]] ||
    preflight_fail "expected exactly one running container for service '$service'"

influx_mount() {
    remote "docker inspect -f '{{range .Mounts}}{{if eq .Destination \"/var/lib/influxdb\"}}{{println .Type (json .Source)}}{{end}}{{end}}' '$1'"
}
mount_before=$(influx_mount "$cid") ||
    preflight_fail 'could not inspect InfluxDB mounts'
mount_pattern='^(volume|bind) "/.+"$'
[[ $mount_before =~ $mount_pattern && $mount_before != *$'\n'* ]] ||
    preflight_fail '/var/lib/influxdb needs a volume or bind mount'
# JSON quoting keeps each mount on one line, even for unusual filenames.
mounts=$(remote "docker inspect -f '{{range .Mounts}}{{println (json .Source) (json .Destination)}}{{end}}' '$grafana'") ||
    preflight_fail 'could not inspect Grafana mounts'
mount_pair='^"([^"]*)" "(.*)"$'
best_source='' best_dest=''
while IFS= read -r mount; do
    [[ $mount =~ $mount_pair ]] || continue
    [[ ${BASH_REMATCH[1]} == /* ]] || continue
    src=${BASH_REMATCH[1]%/}/
    [[ $datasources_dir/ == "$src"* ]] || continue
    if ((${#src} > ${#best_source})); then
        best_source=$src
        best_dest=${BASH_REMATCH[2]%/}
    elif [[ $src == "$best_source" ]]; then
        # A tie is ambiguous unless a longer match supersedes it.
        best_dest=''
    fi
done <<<"$mounts"
[[ $best_dest =~ ^/[a-zA-Z0-9_./-]+$ && $best_dest != *//* && $best_dest != */ &&
    /$best_dest/ != *'/../'* && /$best_dest/ != *'/./'* ]] ||
    preflight_fail 'expected one most specific Grafana mount for the datasource directory'
ds_dest=$best_dest${datasources_dir#"${best_source%/}"}
provisioning=$(remote "docker exec '$grafana' sh -c 'printf \"%s\" \"\${GF_PATHS_PROVISIONING-/etc/grafana/provisioning}\"'") ||
    preflight_fail 'could not read GF_PATHS_PROVISIONING'
[[ $ds_dest == "${provisioning%/}/datasources" ]] ||
    preflight_fail 'Grafana mount does not match GF_PATHS_PROVISIONING/datasources'
printf 'Preflight: Grafana datasource directory: %s\n' "$ds_dest"

printf '%s\n' 'Preflight: checking InfluxDB HTTP authentication.'
# Return only the auth flag, including duplicates. Never export the environment.
auth_filter='{{range .Config.Env}}{{if eq (index (split . "=") 0) "INFLUXDB_HTTP_AUTH_ENABLED"}}{{if eq . "INFLUXDB_HTTP_AUTH_ENABLED=true"}}{{println "true"}}{{else if eq . "INFLUXDB_HTTP_AUTH_ENABLED=false"}}{{println "false"}}{{else}}{{println "invalid"}}{{end}}{{end}}{{end}}'
auth=$(remote "docker inspect -f '$auth_filter' '$cid'") ||
    preflight_fail 'could not inspect the InfluxDB authentication setting'
case $auth in
    false) ;;
    true)
        remote "docker exec '$cid' sh -c 'test -n \"\$INFLUX_USERNAME\" && test -n \"\$INFLUX_PASSWORD\"'" ||
            preflight_fail 'InfluxDB auth requires nonempty INFLUX_USERNAME and INFLUX_PASSWORD in InfluxDB'
        remote "docker exec '$grafana' sh -c 'test -n \"\$GRAFANA_INFLUX_USER\" && test -n \"\$GRAFANA_INFLUX_PASSWORD\"'" ||
            preflight_fail 'InfluxDB auth requires nonempty GRAFANA_INFLUX_USER and GRAFANA_INFLUX_PASSWORD in Grafana'
        ;;
    invalid) preflight_fail 'INFLUXDB_HTTP_AUTH_ENABLED must be true or false' ;;
    *) preflight_fail 'INFLUXDB_HTTP_AUTH_ENABLED is not set exactly once; refusing to guess' ;;
esac

printf '%s\n' 'Preflight: checking that the alias is not held by another container.'
holders=$(remote "ids=\$(docker ps -aq --filter 'network=$network'); [ -z \"\$ids\" ] || docker inspect -f '{{.Id}} {{.Name}} {{range (index .NetworkSettings.Networks \"$network\").Aliases}}{{.}} {{end}}' \$ids") ||
    preflight_fail "could not read the aliases on network '$network'"
while read -r other_id other_name other_aliases; do
    [[ -n $other_id ]] || continue
    [[ $other_id != "$cid"* && $cid != "$other_id"* ]] || continue
    if [[ ${other_name#/} == "$alias_name" ]]; then
        preflight_fail "a different container is named '$alias_name' on '$network'"
    fi
    for held in $other_aliases; do
        if [[ $held == "$alias_name" ]]; then
            preflight_fail "alias '$alias_name' is already held by another container on '$network'"
        fi
    done
done <<<"$holders"

printf '%s\n' 'Preflight: checking that InfluxDB answers a database query.'
dbs=$(remote "docker exec '$cid' influx -execute 'SHOW DATABASES' -format csv") ||
    preflight_fail 'the database query failed'
# Keep the CSV encoding of each name, including any quoted commas.
database_names() {
    awk '
        NR == 1 { if ($0 != "name,name") exit 1; next }
        !/^databases,.+/ { exit 1 }
        { print substr($0, 11) }
        END { if (NR < 2) exit 1 }
    ' | LC_ALL=C sort -u
}
db_before=$(database_names <<<"$dbs") ||
    preflight_fail 'the database query returned no databases or invalid rows'

# Decode the CSV before quoting each database as one remote shell argument.
db_args=$(python3 -c '
import csv, shlex, sys
for (name,) in csv.reader(sys.stdin, strict=True):
    if not name or "\n" in name or "\r" in name:
        sys.exit(1)
    print(shlex.quote(name))
' <<<"$db_before") || preflight_fail 'invalid database name'
measurement_count() {
    remote "docker exec '$1' influx -database $2 -execute 'SHOW MEASUREMENTS' -format csv" |
        awk '
            NR == 1 && $0 == "name,name" { next }
            !/^measurements,.+/ { exit 1 }
            { n++ }
            END { print n+0 }
        '
}
counts=()
while IFS= read -r db; do
    count=$(measurement_count "$cid" "$db") || preflight_fail 'SHOW MEASUREMENTS failed'
    counts+=("$count")
done <<<"$db_args"

verify_storage() {
    local current db count i=0
    current=$(influx_mount "$1") && [[ $current == "$mount_before" ]] || return 1
    while IFS= read -r db; do
        count=$(measurement_count "$1" "$db") && ((count >= counts[i])) || return 1
        ((i += 1))
    done <<<"$db_args"
}

# Steps 2 to 5: backup, alias edit, recreate, verify, rollback.
script_dir=$(dirname "${BASH_SOURCE[0]}")
# shellcheck source=lib-compose-alias.sh
source "$script_dir/lib-compose-alias.sh"
poll_max=30
verify_tries=5
ts=$(date -u +%Y%m%dT%H%M%SZ)
bak="$cf.bak-$ts"
work=$(mktemp -d "${TMPDIR:-/tmp}/apply-influx-alias.XXXXXX") ||
    {
        printf '%s\n' 'STEP 2 FAILED: could not create a local work directory; no remote change was made.' >&2
        exit 1
    }
trap 'rm -rf -- "$work"' EXIT
template=$work/alerting-influx.yml
cat "$script_dir/../../docker/grafana/provisioning/datasources/alerting-influx.yml" >"$template" ||
    preflight_fail 'could not read repository datasource template'
python3 -c '
import json
import sys
import yaml

sources = yaml.safe_load(sys.stdin)["datasources"]
expected = {source["name"]: source["uid"] for source in sources}
missing = set(expected.values())
if not missing or len(missing) != len(sources) or any(not k or not v for k, v in expected.items()):
    sys.exit(1)
json.dump(expected, sys.stdout)
' <"$template" >"$work/expected.json" || preflight_fail 'could not parse datasource names and UIDs with PyYAML'
# One list for every check (preflight and post-restart): the template's UIDs.
mapfile -t datasource_uids < <(python3 -I -c '
import json
import sys

for uid in json.load(sys.stdin).values():
    print(uid)
' <"$work/expected.json") || preflight_fail 'could not read datasource UIDs from the template manifest'
((${#datasource_uids[@]} > 0)) || preflight_fail 'the template manifest lists no datasource UID'
for ds_uid in "${datasource_uids[@]}"; do
    _grafana_uid_ok "$ds_uid" || preflight_fail 'a datasource UID in the template is outside the allowed charset'
done
# Prove the verification method works before anything changes. The query may
# fail at a datasource level now (the live address can be wrong), but the
# endpoint must answer, and the token must be valid and able to read both.
printf '%s\n' 'Preflight: checking the Grafana verification token and query path.'
grafana_token_check >/dev/null ||
    preflight_fail 'GRAFANA_VERIFY_TOKEN was refused by GET /api/user (need a valid Viewer token)'
for ds_uid in "${datasource_uids[@]}"; do
    grafana_datasource_url "$ds_uid" >/dev/null 2>&1 ||
        preflight_fail "the token cannot read datasource '$ds_uid' through the Grafana API"
    probe=$(grafana_datasource_query_check "$ds_uid") || true
    [[ $probe =~ ^status=(200|400)\ class=(ok|empty|query_error)\ rows= ]] ||
        preflight_fail "the Grafana query endpoint did not answer usefully for '$ds_uid' ($probe)"
done
printf '%s\n' 'Preflight passed.'
touched=0   # 1 once the live compose file may differ from the backup
recreated=0 # 1 once the recreate was started

remote_sum() {
    local out
    out=$(remote "[ -f '$1' ] && [ ! -L '$1' ] && sha256sum -- '$1'") || return 1
    out=${out%% *}
    [[ $out =~ ^[0-9a-f]{64}$ ]] || return 1
    printf '%s\n' "$out"
}

# Store the run ticket in the existing lock inode. Only the initial SSH
# request can issue it. No work is dispatched until that request succeeds.
lock=/run/siem-influx-alias.lock
lock_guard=$(
    cat /dev/stdin <<'REMOTE'
action=$1 lock=$2 ticket=$3 wait=$4
shift 4
[[ ! -L $lock ]] || exit 1
if [[ ! -e $lock ]]; then
    (umask 077 && set -C && : >"$lock") || exit 1
fi
[[ -f $lock && ! -L $lock && -O $lock && $(stat -c %a -- "$lock") == 600 ]] || exit 1
exec 9<>"$lock" || exit 1
flock -w "$wait" 9 || exit 1
case $action in
    issue)
        # Accept one terminal ticket with an optional final newline. Count
        # bytes too, since Bash read skips NULs and stops at the first line.
        size=$(stat -c %s -- "$lock") || exit 1
        if ((size)); then
            newline=0
            IFS= read -r -n 41 current <&9 && newline=1
            if [[ ! $current =~ ^(done|revoked)-[[:xdigit:]]{32}$ ]] ||
                ((size != ${#current} + newline)); then
                echo "$lock: another run is active or was abandoned." >&2
                echo "Recover only after confirming no run is active: truncate -s 0 $lock" >&2
                exit 1
            fi
        fi
        echo "$ticket" >"$lock" || exit 1 ;;
    restore | rollback | recover) [[ $(<"$lock") == "revoked-$ticket" ]] || exit 1 ;;
    *) [[ $(<"$lock") == "$ticket" ]] || exit 1 ;;
esac
REMOTE
)

# The fixed Bash snippets contain no single quotes. Pass validated paths
# and identifiers as arguments, keeping stdin available for Compose YAML.
locked_remote() {
    remote "bash -c '$lock_guard
$2' bash '$1' '$lock' '$ticket' '$REMOTE_TIMEOUT' ${3-}" "${4:-$REMOTE_TIMEOUT}"
}

# Stage and verify on the remote filesystem before publishing either version.
replace_compose() {
    locked_remote "$1" "
        dir=\$1 file=\$2 bak=\$3 expected=\$4
        cf=\$dir/\$file
        tmp=\$(mktemp -- \"\$dir/.\$file.XXXXXXXX\") || exit 1
        cleanup() { rm -f -- \"\$tmp\"; }
        trap cleanup EXIT
        trap \"exit 1\" HUP INT TERM
        if [[ \$action == restore ]]; then
            cp -- \"\$bak\" \"\$tmp\" || exit 1
        else
            cat >\"\$tmp\" || exit 1
        fi
        sum=\$(sha256sum <\"\$tmp\") &&
        [[ \${sum%% *} == \"\$expected\" ]] &&
        chown --reference=\"\$cf\" -- \"\$tmp\" &&
        chmod --reference=\"\$cf\" -- \"\$tmp\" &&
        [[ -f \$cf && ! -L \$cf ]] &&
        mv -fT -- \"\$tmp\" \"\$cf\"
    " "'$compose_dir' '$compose_file' '$bak' '$2'"
}

recreate_influx() {
    locked_remote "$1" "cd \"\$1\" && docker compose -f \"\$3\" up -d --no-deps --force-recreate \"\$2\"" "'$compose_dir' '$service' '$compose_file'" 180
}

# Bounded wait until the service container answers a database query.
# Prints the container id on success.
wait_for_influx() {
    local i id names
    for ((i = 0; i < poll_max; i++)); do
        if id=$(remote "cd '$compose_dir' && docker compose -f '$compose_file' ps -q '$service'") &&
            [[ $id =~ ^[0-9a-f]{12,64}$ ]] &&
            remote "docker exec '$id' influx -execute 'SHOW DATABASES' -format csv" >"$work/dbs" 2>/dev/null &&
            names=$(database_names <"$work/dbs") && [[ $names == "$db_before" ]]; then
            verify_storage "$id" || {
                printf '%s\n' 'InfluxDB mount or measurement count verification failed.' >&2
                return 1
            }
            printf '%s\n' "$id"
            return 0
        fi
        sleep "$poll_sleep"
    done
    return 1
}

# Verify that the alias resolves, from the Grafana container, to exactly one
# address and that it is the service container's address on the network.
verify_alias() {
    local i id addrs want
    id=$(wait_for_influx) || {
        printf '%s\n' 'Could not verify InfluxDB database names, mount and measurement counts after the recreate.' >&2
        return 1
    }
    want=$(remote "docker inspect -f '{{(index .NetworkSettings.Networks \"$network\").IPAddress}}' '$id'") || return 1
    [[ $want =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || {
        printf '%s\n' 'could not read the container address on the network.' >&2
        return 1
    }
    for ((i = 0; i < poll_max; i++)); do
        if addrs=$(remote "docker exec '$grafana' getent hosts '$alias_name'"); then
            addrs=$(awk '{print $1}' <<<"$addrs" | sort -u)
            if [[ $addrs == "$want" ]]; then
                printf 'Alias %s resolves to %s, the InfluxDB container address.\n' "$alias_name" "$want"
                return 0
            fi
            if [[ -n $addrs && $addrs != "$want" && $i -ge 2 ]]; then
                printf 'Alias %s resolved to [%s], expected only %s.\n' "$alias_name" "$(tr '\n' ' ' <<<"$addrs")" "$want" >&2
                return 1
            fi
        fi
        sleep "$poll_sleep"
    done
    printf 'Alias %s did not resolve to the InfluxDB container address in time.\n' "$alias_name" >&2
    return 1
}

# Snapshot the original contents so even a lost install response cannot
# silently leave an unverified datasource after compose recovery.
ds_lib="$script_dir/lib-datasource-install.sh"
ds_target="$datasources_dir/alerting-influx.yml"
ds_snapshot=NONE
ds_metadata=NONE
ds_before=
grafana_started=0

datasource_state() {
    local sum
    sum=$(remote "
        if [ -L '$ds_target' ]; then exit 1
        elif [ -f '$ds_target' ]; then sha256sum -- '$ds_target'
        elif [ ! -e '$ds_target' ] && [ -x '$datasources_dir' ]; then echo NONE
        else exit 1
        fi
    ") || return 1
    sum=${sum%% *}
    [[ $sum == NONE || $sum =~ ^[0-9a-f]{64}$ ]] || return 1
    printf '%s\n' "$sum"
}

snapshot_datasource() {
    local suffix status
    suffix=$(od -An -N16 -tx1 /dev/urandom | tr -d '[:space:]') || return 1
    [[ $suffix =~ ^[0-9a-f]{32}$ ]] || return 1
    ds_snapshot=$ds_target.bak-snapshot-$suffix
    printf 'Reserved datasource snapshot path: %s\n' "$ds_snapshot"
    ds_metadata=$(locked_datasource snapshot) || {
        status=$?
        # A confirmed collision belongs to someone else.
        if ((status == 73)); then ds_snapshot=NONE; fi
        return 1
    }
    if [[ $ds_before == NONE ]]; then
        [[ $ds_metadata == NONE ]] || return 1
    else
        [[ $ds_metadata =~ ^[0-9]+:[0-9]+:[0-7]{1,4}$ ]] || return 1
    fi
    printf 'Datasource snapshot: %s (sha256 %s, uid:gid:mode %s)\n' "$ds_snapshot" "$ds_before" "$ds_metadata"
}

cleanup_snapshot() {
    locked_remote "$1" "
        if [[ \$1 != NONE ]]; then rm -f -- \"\$1\" || exit 1; fi
        if [[ \$action == finish ]]; then
            echo \"done-\$ticket\" >\"\$lock\"
        else
            : >\"\$lock\"
        fi
    " "'$ds_snapshot'"
}

locked_datasource() {
    local action=$1 encoded=${2-}
    cat "$ds_lib" >"$work/action" || return 1
    printf '\n%s\n' "$lock_guard" >>"$work/action" || return 1
    cat >>"$work/action" <<'REMOTE' || return 1
dir=$1 snapshot=$2 before=$3 metadata=$6
target=$dir/alerting-influx.yml
if [[ $action == snapshot ]]; then
    _datasource_check_dir "$dir" || exit 73
    (umask 077 && set -C && : >"$snapshot") || exit 73
    if [[ $before != NONE ]]; then
        [[ -f $target && ! -L $target ]] || exit 1
        stat -c '%u:%g:%a' -- "$target" || exit 1
        cp -T -- "$target" "$snapshot" || exit 1
        sum=$(sha256sum -- "$snapshot") && [[ ${sum%% *} == "$before" ]] || exit 1
    else
        echo NONE
    fi
    exit 0
fi
[[ -f $snapshot && ! -L $snapshot ]] || exit 1
if [[ $action == install ]]; then
    [[ $(stat -c %a -- "$snapshot") == 600 ]] || exit 1
    src=$(mktemp) || exit 1
    trap 'rm -f -- "$src"' EXIT
    base64 -d >"$src" <<<"$5" || exit 1
    datasource_install "$src" "$dir" "$4"
    exit $?
fi

# Keep the snapshot readable until all recovery checks have passed.
chmod 0400 -- "$snapshot" || exit 1
matches_original() {
    local sum
    if [[ $before == NONE ]]; then
        [[ ! -e $target && ! -L $target && -x $dir ]]
    else
        [[ -f $target && ! -L $target ]] || return 1
        [[ $(stat -c '%u:%g:%a' -- "$target") == "$metadata" ]] || return 1
        sum=$(sha256sum -- "$target") && [[ ${sum%% *} == "$before" ]]
    fi
}
_datasource_check_dir "$dir" || exit 1
if ! matches_original; then
    backup=NONE
    if [[ $before != NONE ]]; then
        sum=$(sha256sum -- "$snapshot") && [[ ${sum%% *} == "$before" ]] || exit 1
        backup=$snapshot
    fi
    datasource_rollback "$dir" "$backup" "$metadata" || exit 1
fi
matches_original
REMOTE
    remote "bash -s -- '$action' '$lock' '$ticket' '$REMOTE_TIMEOUT' '$datasources_dir' '$ds_snapshot' '$ds_before' '$alias_name' '$encoded' '$ds_metadata'" <"$work/action"
}

install_datasource() {
    local result encoded ds_backup=NOCHANGE
    # Keep YAML (including Grafana environment references) out of shell syntax.
    encoded=$(base64 <"$template") || return 1
    result=$(locked_datasource install "$encoded") || return 1
    case "$result" in
        NOCHANGE) [[ $ds_before != NONE ]] || return 1 ;;
        '')
            [[ $ds_before == NONE ]] || return 1
            ds_backup=NONE
            ;;
        *)
            [[ $result == "$ds_target.bak-"* && ${result#"$ds_target.bak-"} =~ ^[0-9]{8}T[0-9]{6}Z$ ]] || return 1
            ds_backup=$result
            ;;
    esac
    printf 'Datasource backup: %s\n' "$ds_backup"
}

# Require both a failure and relevant context on the same line. Keep raw
# Grafana logs off the terminal, including messages on container stderr.
check_grafana_logs() {
    local since=$1
    local failure='(^|[^[:alnum:]_])(error|failed|failure|fatal)([^[:alnum:]_]|$)'
    local context='provision.*data[ _-]?source|data[ _-]?source.*provision|(alert|rule).*evaluat|evaluat.*(alert|rule)'
    remote "docker logs --since '$since' '$grafana' 2>&1" >"$work/grafana.log" || return 1
    awk -v failure="$failure" -v context="$context" '
        { line = tolower($0) }
        line ~ failure && line ~ context { exit 1 }
    ' "$work/grafana.log"
}

restart_grafana() {
    local i inside
    locked_remote "$1" 'timeout -k 5 150 docker restart "$1"' "'$grafana'" 180 >/dev/null || return 1
    grafana_since=$(remote "docker inspect -f '{{.State.StartedAt}}' '$grafana'") || return 1
    [[ $grafana_since =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?Z$ ]] || return 1
    if [[ $1 == apply ]]; then
        inside=$(remote "docker exec '$grafana' sha256sum '$ds_dest/alerting-influx.yml'") || return 1
        [[ ${inside%% *} == "$ds_installed" ]] || return 1
    fi
    for ((i = 0; i < poll_max; i++)); do
        if remote "docker exec '$grafana' wget -q -T 3 -O - http://localhost:3000/api/health" >"$work/health" 2>/dev/null &&
            grep -Eq '"database"[[:space:]]*:[[:space:]]*"ok"' "$work/health"; then
            check_grafana_logs "$grafana_since" || {
                printf '%s\n' 'Grafana log check failed after restart.' >&2
                return 1
            }
            return 0
        fi
        sleep "$poll_sleep"
    done
    printf '%s\n' 'Grafana health timed out.' >&2
    return 1
}

# After the restart: every alert datasource must carry the alias url and answer
# a real query. Bounded retry; prints only status, class and row counts.
verify_datasources() {
    local attempt ds_uid url summary failed
    for ((attempt = 1; attempt <= verify_tries; attempt++)); do
        failed=0
        for ds_uid in "${datasource_uids[@]}"; do
            url=$(grafana_datasource_url "$ds_uid" 2>/dev/null) || url=''
            if [[ $url != "$expected_url" ]]; then
                printf 'Datasource %s url check failed (attempt %d of %d).\n' "$ds_uid" "$attempt" "$verify_tries" >&2
                failed=1
                continue
            fi
            if summary=$(grafana_datasource_query_check "$ds_uid"); then
                printf 'Datasource %s query ok (%s).\n' "$ds_uid" "$summary"
            else
                printf 'Datasource %s query failed (%s) (attempt %d of %d).\n' "$ds_uid" "$summary" "$attempt" "$verify_tries" >&2
                failed=1
            fi
        done
        ((failed == 0)) && return 0
        ((attempt == verify_tries)) || sleep "$poll_sleep"
    done
    printf '%s\n' 'Datasource url or query verification failed.' >&2
    return 1
}

# Final scan after the queries succeeded: wait a bounded time for alert rule
# evaluation cycles, then reject any provisioning or evaluation error logged
# since the restart.
rescan_grafana_logs() {
    sleep "$observe_wait"
    check_grafana_logs "$grafana_since" || {
        printf '%s\n' 'Grafana log check failed after the datasource queries.' >&2
        return 1
    }
}

rollback_failed() {
    printf 'ROLLBACK FAILED: %s\n' "$1" >&2
    printf '%s\n' "ROLLBACK FAILED: the live host may be inconsistent. Backup: $bak (host side). Inspect by hand." >&2
    exit 3
}

# Restore the backup, verify by checksum, recreate if the service was
# recreated, and verify the service answers again.
rollback() {
    printf 'Rolling back: %s\n' "$1" >&2
    local grafana_failed=0
    locked_remote revoke "echo \"revoked-\$ticket\" >\"\$lock\"" ||
        rollback_failed 'could not lock and revoke the apply ticket'
    if ((grafana_started)); then
        if ! locked_datasource rollback || ! restart_grafana rollback; then
            grafana_failed=1
        fi
    fi
    if ((touched)); then
        replace_compose restore "$orig_sum" ||
            rollback_failed 'could not copy the backup over the compose file'
        local now
        now=$(remote_sum "$cf") && [[ $now == "$orig_sum" ]] ||
            rollback_failed 'the restored compose file does not match the backup checksum'
    fi
    if ((recreated)); then
        remote "cd '$compose_dir' && docker compose -f '$compose_file' config -q" ||
            rollback_failed 'the restored compose file does not validate'
        recreate_influx restore ||
            rollback_failed 'could not recreate the service from the restored compose file'
        wait_for_influx >/dev/null ||
            rollback_failed 'Could not verify InfluxDB database names, mount and measurement counts after rollback'
    fi
    ((grafana_failed == 0)) || rollback_failed "could not verify the datasource or Grafana after rollback (snapshot: $ds_snapshot)"
    cleanup_snapshot recover || rollback_failed "could not remove snapshot $ds_snapshot"
    printf '%s\n' 'ROLLED BACK: the compose file is restored and verified by checksum, and InfluxDB answers.' >&2
    exit 1
}

printf '%s\n' 'Step 2: backing up the live compose file.'
orig_sum=$(remote_sum "$cf") ||
    preflight_fail 'could not checksum the live compose file'
remote "umask 077 && set -C && [ -f '$cf' ] && [ ! -L '$cf' ] && : > '$bak' && cp -p -- '$cf' '$bak' &&
    chmod 0600 -- '$bak' && [ \"\$(stat -c %a -- '$bak')\" = 600 ]" ||
    preflight_fail 'could not write the backup'
bak_sum=$(remote_sum "$bak") || preflight_fail 'could not checksum the backup'
[[ $bak_sum == "$orig_sum" ]] ||
    preflight_fail 'the backup does not match the live compose file; nothing was changed'
printf 'Backup verified: %s (sha256 %s)\n' "$bak" "$orig_sum"

step_fail() {
    printf 'STEP 2 FAILED: %s\n' "$1" >&2
    printf '%s\n' 'No change was made to the live compose file.' >&2
    exit 1
}
printf '%s\n' 'Step 2: editing the compose alias.'
remote "[ -f '$cf' ] && [ ! -L '$cf' ] && cat -- '$cf'" >"$work/compose.yml" || step_fail 'could not read the live compose file'
[[ $(sha256sum <"$work/compose.yml") == "$orig_sum  -" ]] ||
    step_fail 'the fetched compose file does not match its checksum'
compose_add_alias "$work/compose.yml" "$service" "$compose_network" "$alias_name" ||
    step_fail 'alias edit failed (unsupported or unexpected compose layout)'
new_sum=$(sha256sum <"$work/compose.yml")
new_sum=${new_sum%% *}
ticket=$(od -An -N16 -tx1 /dev/urandom | tr -d '[:space:]') || step_fail 'could not generate ticket'
[[ $ticket =~ ^[0-9a-f]{32}$ ]] || step_fail 'invalid ticket'
locked_remote issue ':' || rollback_failed 'could not acquire the deployment lock and issue ticket'
touched=1
replace_compose install "$new_sum" <"$work/compose.yml" ||
    rollback 'could not write the new compose file'
now=$(remote_sum "$cf") && [[ $now == "$new_sum" ]] ||
    rollback 'the written compose file does not match what was sent'
remote "cd '$compose_dir' && docker compose -f '$compose_file' config -q" ||
    rollback 'docker compose config rejected the new file'

printf '%s\n' 'Step 3: recreating only the InfluxDB service.'
recreated=1
recreate_influx apply ||
    rollback 'the recreate failed'
verify_alias || rollback 'the alias check failed'

printf '%s\n' 'Step 4: installing the Grafana alerting datasource.'
ds_before=$(datasource_state) || rollback 'could not inspect the datasource'
snapshot_datasource || rollback 'could not verify datasource snapshot'
grafana_started=1
install_datasource || rollback 'datasource install failed'
ds_installed=$(datasource_state) && [[ $ds_installed != NONE ]] ||
    rollback 'could not checksum installed datasource'

printf '%s\n' 'Step 5: restarting Grafana and checking health and logs.'
restart_grafana apply || rollback 'Grafana verification failed'
verify_datasources || rollback 'Grafana datasource query verification failed'
rescan_grafana_logs || rollback 'Grafana reported errors after the datasource queries'
cleanup_snapshot finish || {
    printf 'Apply verified but could not remove snapshot %s\n' "$ds_snapshot" >&2
    exit 1
}
printf '%s\n' 'Compose alias and Grafana datasource applied and verified.'
