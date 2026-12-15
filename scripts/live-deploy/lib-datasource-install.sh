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

# Recognize the block layout we provision. Reject ambiguous YAML instead of
# treating a nested uid or the next entry's uid as proof of ownership.
_datasource_known_entries() {
    [[ ! -s $1 ]] && return 0
    awk '
        /^[[:space:]]*(#|$)/ {
            if (tolower($0) ~ /uid/) exit 1
            next
        }
        /^apiVersion: +1 *$/ && !header && !version { version = 1; next }
        /^datasources: *(\[\])? *$/ && !header {
            header = 1
            empty = /\[\]/
            next
        }
        !header || empty || /\t/ { exit 1 }
        /^ *- / {
            if (entry && !known) exit 1
            if (entry && index($0, "-") != indent) exit 1
            indent = index($0, "-")
            entry = 1
            known = 0
            sub(/- /, "  ")
        }
        {
            if (!entry || !match($0, /^ *[a-zA-Z0-9_]+:( |$)/)) exit 1
            # Only plain values. Multiline quoted strings can hide apparent keys.
            value = $0
            sub(/^[^:]+: */, "", value)
            if (value !~ /^($|[a-zA-Z0-9_$#./-])/) exit 1
            field = match($0, /[^ ]/)
            if (field < indent + 2) exit 1
            if (tolower($0) ~ /uid/) {
                if (known || field != indent + 2 ||
                    $0 !~ /^ *uid: +(influxdb-pfsense|influxdb-unifi) *( +#.*)?$/) exit 1
                known = 1
            }
        }
        END { if (!empty && !known) exit 1 }
    ' < "$1"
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
        _datasource_known_entries "$target" || exit 1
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
    [[ $# == 2 || $# == 3 ]] || exit 1
    local dir=$1 backup=$2 target tmp='' metadata=${3-}
    _datasource_check_dir "$dir" || exit 1
    target=$dir/alerting-influx.yml
    [[ ! -L $target && ( ! -e $target || -f $target ) ]] || exit 1
    if [[ $backup == NONE ]]; then
        rm -f -- "$target" && [[ ! -e $target && ! -L $target ]]
        exit $?
    fi
    [[ ${backup%/*} == "$dir" && ${backup##*/} == alerting-influx.yml.bak-?* ]] || exit 1
    [[ -f $backup && ! -L $backup ]] || exit 1
    # A standalone restore without snapshot metadata needs an intact reference.
    if [[ $# == 2 && -f $target ]]; then
        metadata=$(stat -c '%u:%g:%a' -- "$target") || exit 1
    fi
    if [[ ! $metadata =~ ^[0-9]+:[0-9]+:[0-7]{1,4}$ ]]; then
        echo 'ROLLBACK FAILED: original datasource owner and mode unavailable' >&2
        exit 1
    fi
    trap '[[ -z $tmp ]] || rm -f -- "$tmp"' EXIT
    tmp=$(mktemp "$dir/.alerting-influx.yml.XXXXXXXX") || exit 1
    cat -- "$backup" >"$tmp" || exit 1
    cmp -s -- "$backup" "$tmp" || exit 1
    chown -- "${metadata%:*}" "$tmp" || exit 1
    chmod -- "${metadata##*:}" "$tmp" || exit 1
    [[ $(stat -c '%u:%g:%a' -- "$tmp") == "$metadata" ]] || exit 1
    mv -fT -- "$tmp" "$target" || exit 1
    tmp=''
    cmp -s -- "$backup" "$target"
)
