#!/usr/bin/env bash
set -euo pipefail

# Design: plan is entirely local. Arguments are restricted before any SSH call.
# Apply stays disabled until the remote transaction and its rollback are tested.
host= key= compose_dir= service= grafana= network= datasources_dir=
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
[[ -n $compose_network ]] || compose_network=$network
for name in "$service" "$grafana" "$network" "$alias_name" "$compose_file" "$compose_network"; do
    [[ $name =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]] || invalid name
done
[[ ! $alias_name =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || invalid alias
if [[ ${INFLUX_URL-} =~ ^(https?://)?[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(:[0-9]+)?(/.*)?$ ]]; then
    invalid INFLUX_URL
fi
if [[ $mode == plan ]]; then
    printf '%s\n' 'Plan: check SSH, compose, alias ownership, authentication, datasource file and database availability.'
    printf '%s\n' 'Plan: back up and update the compose alias, recreate InfluxDB, and verify connectivity.'
    printf '%s\n' 'Plan: back up and install the datasource file, restart Grafana, and verify health and logs.'
    printf '%s\n' 'Plan: restore and verify backups if a change or verification fails.'
    exit 0
fi
# Apply mode, step 1: read-only preflight. Nothing here changes the remote host.
# Every value interpolated into a remote command was validated above.
preflight_fail() {
    printf 'PREFLIGHT FAILED: %s\n' "$1" >&2
    printf '%s\n' 'STEP 1 FAILED: no remote change was made.' >&2
    exit 1
}
remote() {
    timeout "${REMOTE_TIMEOUT:-60}" ssh -i "$key" -o BatchMode=yes -o IdentitiesOnly=yes \
        -o ConnectTimeout=10 -- "$host" "$1"
}

printf '%s\n' 'Preflight: locating the InfluxDB container.'
cid=$(remote "cd '$compose_dir' && docker compose ps -q '$service'") ||
    preflight_fail 'could not list the compose service over SSH'
[[ $cid =~ ^[0-9a-f]{12,64}$ ]] ||
    preflight_fail "expected exactly one running container for service '$service'"

printf '%s\n' 'Preflight: checking that InfluxDB HTTP authentication is off.'
env_out=$(remote "docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' '$cid'") ||
    preflight_fail 'could not inspect the InfluxDB container environment'
auth_lines=$(grep -c '^INFLUXDB_HTTP_AUTH_ENABLED=' <<<"$env_out" || true)
if [[ $auth_lines != 1 ]]; then
    preflight_fail 'INFLUXDB_HTTP_AUTH_ENABLED is not set exactly once; refusing to guess'
fi
auth_value=$(grep '^INFLUXDB_HTTP_AUTH_ENABLED=' <<<"$env_out")
[[ $auth_value == 'INFLUXDB_HTTP_AUTH_ENABLED=false' ]] ||
    preflight_fail 'InfluxDB HTTP authentication is not explicitly off; the alias design needs it off'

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
db_header=$(head -n 1 <<<"$dbs")
db_rows=$(tail -n +2 <<<"$dbs" | grep -c . || true)
[[ $db_header == 'name,name' && $db_rows -ge 1 ]] ||
    preflight_fail 'the database query returned no databases'

printf '%s\n' 'Preflight passed.'

# Steps 2 to 5: backup, alias edit, recreate, verify, rollback.
# shellcheck source=lib-compose-alias.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib-compose-alias.sh"
poll_sleep=${APPLY_POLL_SLEEP:-2}
[[ $poll_sleep =~ ^[0-9]+$ ]] || invalid APPLY_POLL_SLEEP
poll_max=30
cf="$compose_dir/$compose_file"
ts=$(date -u +%Y%m%dT%H%M%SZ)
bak="$cf.bak-$ts"
work=$(mktemp -d "${TMPDIR:-/tmp}/apply-influx-alias.XXXXXX") ||
    {
        printf '%s\n' 'STEP 2 FAILED: could not create a local work directory; no remote change was made.' >&2
        exit 1
    }
trap 'rm -rf -- "$work"' EXIT
touched=0   # 1 once the live compose file may differ from the backup
recreated=0 # 1 once the recreate was started

remote_sum() {
    local out
    out=$(remote "sha256sum -- '$1'") || return 1
    out=${out%% *}
    [[ $out =~ ^[0-9a-f]{64}$ ]] || return 1
    printf '%s\n' "$out"
}

# Stage and verify on the remote filesystem before publishing either version.
replace_compose() {
    local writer='cat >'
    if [[ $1 == restore ]]; then
        writer="cp -- '$bak'"
    fi
    remote "
        tmp=\$(mktemp -- '$compose_dir/.$compose_file.XXXXXXXX') || exit 1
        trap 'rm -f -- \"\$tmp\"' EXIT
        trap 'exit 1' HUP INT TERM
        $writer \"\$tmp\" &&
        sum=\$(sha256sum < \"\$tmp\") &&
        [ \"\${sum%% *}\" = '$2' ] &&
        chown --reference='$cf' -- \"\$tmp\" &&
        chmod --reference='$cf' -- \"\$tmp\" &&
        mv -fT -- \"\$tmp\" '$cf'
    "
}

# Bounded wait until the service container answers a database query.
# Prints the container id on success.
wait_for_influx() {
    local i id
    for ((i = 0; i < poll_max; i++)); do
        if id=$(remote "cd '$compose_dir' && docker compose ps -q '$service'") &&
            [[ $id =~ ^[0-9a-f]{12,64}$ ]] &&
            remote "docker exec '$id' influx -execute 'SHOW DATABASES' -format csv" >"$work/dbs" 2>/dev/null &&
            [[ $(head -n 1 "$work/dbs") == 'name,name' ]]; then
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
        printf '%s\n' 'InfluxDB did not answer after the recreate.' >&2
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

rollback_failed() {
    printf 'ROLLBACK FAILED: %s\n' "$1" >&2
    printf '%s\n' "ROLLBACK FAILED: the live host may be inconsistent. Backup: $bak (host side). Inspect by hand." >&2
    exit 3
}

# Restore the backup, verify by checksum, recreate if the service was
# recreated, and verify the service answers again.
rollback() {
    printf 'Rolling back: %s\n' "$1" >&2
    if ((touched)); then
        replace_compose restore "$orig_sum" ||
            rollback_failed 'could not copy the backup over the compose file'
        local now
        now=$(remote_sum "$cf") && [[ $now == "$orig_sum" ]] ||
            rollback_failed 'the restored compose file does not match the backup checksum'
    fi
    if ((recreated)); then
        remote "cd '$compose_dir' && docker compose config -q" ||
            rollback_failed 'the restored compose file does not validate'
        REMOTE_TIMEOUT=180 remote "cd '$compose_dir' && docker compose up -d --no-deps --force-recreate '$service'" ||
            rollback_failed 'could not recreate the service from the restored compose file'
        wait_for_influx >/dev/null ||
            rollback_failed 'InfluxDB does not answer after the rollback recreate'
    fi
    printf '%s\n' 'ROLLED BACK: the compose file is restored and verified by checksum, and InfluxDB answers.' >&2
    exit 1
}

printf '%s\n' 'Step 2: backing up the live compose file.'
orig_sum=$(remote_sum "$cf") ||
    preflight_fail 'could not checksum the live compose file'
remote "set -o noclobber; : > '$bak' && cp -p -- '$cf' '$bak'" ||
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
remote "cat -- '$cf'" >"$work/compose.yml" || step_fail 'could not read the live compose file'
[[ $(sha256sum <"$work/compose.yml") == "$orig_sum  -" ]] ||
    step_fail 'the fetched compose file does not match its checksum'
compose_add_alias "$work/compose.yml" "$service" "$compose_network" "$alias_name" ||
    step_fail 'alias edit failed (unsupported or unexpected compose layout)'
new_sum=$(sha256sum <"$work/compose.yml")
new_sum=${new_sum%% *}
touched=1
replace_compose install "$new_sum" <"$work/compose.yml" ||
    rollback 'could not write the new compose file'
now=$(remote_sum "$cf") && [[ $now == "$new_sum" ]] ||
    rollback 'the written compose file does not match what was sent'
remote "cd '$compose_dir' && docker compose config -q" ||
    rollback 'docker compose config rejected the new file'

printf '%s\n' 'Step 3: recreating only the InfluxDB service.'
recreated=1
REMOTE_TIMEOUT=180 remote "cd '$compose_dir' && docker compose up -d --no-deps --force-recreate '$service'" ||
    rollback 'the recreate failed'
verify_alias || rollback 'the alias check failed'

printf '%s\n' 'Compose alias applied and verified.'
printf '%s\n' 'Datasource install is not wired yet (next slice). The compose alias change stays applied; backup: '"$bak" >&2
exit 1
