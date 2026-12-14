#!/usr/bin/env bash
set -euo pipefail

# Design: plan is entirely local. Arguments are restricted before any SSH call.
# Apply stays disabled until the remote transaction and its rollback are tested.
host= key= compose_dir= service= grafana= network= datasources_dir=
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
        --host | --key | --compose-dir | --service | --grafana-container | --network | --datasources-dir | --alias)
            (($# >= 2)) || invalid argument
            case "$1" in
                --host) host=$2 ;;
                --key) key=$2 ;;
                --compose-dir) compose_dir=$2 ;;
                --service) service=$2 ;;
                --grafana-container) grafana=$2 ;;
                --network) network=$2 ;;
                --datasources-dir) datasources_dir=$2 ;;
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
for name in "$service" "$grafana" "$network" "$alias_name"; do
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
    timeout 60 ssh -i "$key" -o BatchMode=yes -o IdentitiesOnly=yes \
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
printf '%s\n' 'Apply is unavailable: backup, alias edit, recreate, verify and rollback are not implemented yet.' >&2
exit 1
