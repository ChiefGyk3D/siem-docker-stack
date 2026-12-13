#!/usr/bin/env bash
set -euo pipefail

# Design: plan is entirely local. Arguments are restricted before any SSH call.
# Apply stays disabled until the remote transaction and its rollback are tested.
host= key= compose_dir= service= grafana= network= datasources_dir=
alias_name=siem-influxdb
mode=plan
invalid() { printf 'Invalid %s\n' "$1" >&2; exit 1; }
while (($#)); do
    case "$1" in
        --apply) mode=apply; shift ;;
        --plan) mode=plan; shift ;;
        --host|--key|--compose-dir|--service|--grafana-container|--network|--datasources-dir|--alias)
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
            shift 2 ;;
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
printf '%s\n' 'Apply is unavailable: remote transaction and rollback are not implemented.' >&2
exit 1
