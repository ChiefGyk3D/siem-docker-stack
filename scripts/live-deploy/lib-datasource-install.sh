#!/usr/bin/env bash

# These operations run in subshells so cleanup traps and shell options stay local.
_datasource_check_dir() {
    local mode
    [[ -d $1 && ! -L $1 ]] || return 1
    mode=$(stat -c '%a' -- "$1") || return 1
    (( (8#$mode & 0022) == 0 ))
}

_datasource_replace() {
    local staged=$1 live=$2
    if [[ -f $live ]]; then
        chown --reference="$live" -- "$staged" || return 1
        chmod --reference="$live" -- "$staged" || return 1
    else
        chmod 0644 -- "$staged" || return 1
    fi
    mv -fT -- "$staged" "$live"
}

datasource_install() (
    [[ $# == 3 ]] || exit 1
    local src=$1 dir=$2 alias=$3 target tmp='' backup='' created=0
    [[ $alias =~ ^[a-z0-9][a-z0-9_-]{0,62}$ ]] || exit 1
    _datasource_check_dir "$dir" || exit 1
    [[ -f $src && ! -L $src ]] || exit 1
    target=$dir/alerting-influx.yml
    [[ ! -L $target ]] || exit 1
    if [[ -e $target ]]; then
        [[ -f $target ]] || exit 1
        # Refuse ambiguous YAML rather than risk replacing an unrelated datasource.
        if grep -i 'uid' -- "$target" | grep -Eiv '^[[:space:]]*(-[[:space:]]*)?uid:[[:space:]]*(influxdb-pfsense|influxdb-unifi)[[:space:]]*(#.*)?$' >/dev/null; then
            exit 1
        fi
    fi
    grep -Fq '$INFLUXDB_ALERTING_URL' -- "$src" || exit 1
    trap '[[ -z $tmp ]] || rm -f -- "$tmp"; if (( created )); then rm -f -- "$backup"; fi' EXIT
    tmp=$(mktemp "$dir/.alerting-influx.yml.XXXXXXXX") || exit 1
    sed "s|\\\$INFLUXDB_ALERTING_URL|http://$alias:8086|g" "$src" > "$tmp" || exit 1
    if grep -Fq '$INFLUXDB_ALERTING_URL' -- "$tmp"; then exit 1; fi
    if [[ -f $target ]] && cmp -s -- "$target" "$tmp"; then
        echo NOCHANGE
        exit 0
    fi
    if [[ -f $target ]]; then
        backup=$dir/alerting-influx.yml.bak-$(date -u +%Y%m%dT%H%M%SZ) || exit 1
        (umask 077; set -o noclobber; : > "$backup") || exit 1
        created=1
        cat -- "$target" > "$backup" || exit 1
    fi
    _datasource_replace "$tmp" "$target" || exit 1
    tmp=''
    created=0
    if [[ -n $backup ]]; then printf '%s\n' "$backup"; fi
)

datasource_rollback() (
    [[ $# == 2 ]] || exit 1
    local dir=$1 backup=$2 target tmp=''
    _datasource_check_dir "$dir" || exit 1
    target=$dir/alerting-influx.yml
    [[ ! -L $target && ( ! -e $target || -f $target ) ]] || exit 1
    if [[ $backup == NONE ]]; then
        rm -f -- "$target" && [[ ! -e $target && ! -L $target ]]
        exit $?
    fi
    [[ ${backup%/*} == "$dir" && ${backup##*/} == alerting-influx.yml.bak-?* ]] || exit 1
    [[ -f $backup && ! -L $backup ]] || exit 1
    trap '[[ -z $tmp ]] || rm -f -- "$tmp"' EXIT
    tmp=$(mktemp "$dir/.alerting-influx.yml.XXXXXXXX") || exit 1
    cat -- "$backup" >"$tmp" || exit 1
    cmp -s -- "$backup" "$tmp" || exit 1
    _datasource_replace "$tmp" "$target" || exit 1
    tmp=''
    cmp -s -- "$backup" "$target"
)
