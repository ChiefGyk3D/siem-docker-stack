#!/usr/bin/env bash
# Offline, deliberately limited Compose network alias transformation.

compose_add_alias() {
    if [[ $# -ne 4 ]]; then
        printf '%s\n' 'expected file, service, network and alias' >&2
        return 1
    fi
    local file=$1 service=$2 network=$3 alias=$4 tmp line status
    if [[ ! $service =~ ^[a-z0-9][a-z0-9_-]{0,62}$ || ! $network =~ ^[a-z0-9][a-z0-9_-]{0,62}$ || ! $alias =~ ^[a-z0-9][a-z0-9_-]{0,62}$ ]]; then
        printf '%s\n' 'invalid service, network or alias' >&2
        return 1
    fi
    if [[ ! -f $file || ! -r $file ]]; then
        printf '%s\n' 'cannot read compose file' >&2
        return 1
    fi
    line=
    while IFS= read -r line; do :; done < "$file"
    # read returns success for a newline-terminated last line and failure at EOF.
    # Check the final byte using bash read with a newline delimiter instead.
    if [[ -n $line ]]; then
        printf '%s\n' 'compose file lacks trailing newline' >&2
        return 1
    fi
    tmp=${file}.alias.$$
    if ! (set -o noclobber; : > "$tmp") 2>/dev/null; then
        printf '%s\n' 'cannot create temporary file' >&2
        return 1
    fi
    status=0
    awk -v service="$service" -v network="$network" -v alias="$alias" '
        function indent(s, t) { t=s; sub(/[^ ].*$/, "", t); return length(t) }
        function blank(s) { return s ~ /^[ ]*(#.*)?$/ }
        function key(s, name, t) { t=s; sub(/^[ ]*/, "", t); return t ~ ("^" name ":[ ]*(#.*)?$") }
        function fail(s) { error=s }
        { lines[NR]=$0; if ($0 ~ /[\t\r]/) fail("tabs or CRLF are not supported") }
        END {
            n=NR
            for (i=1; i<=n; i++) if (key(lines[i], "services") && indent(lines[i])==0) { roots++; root=i }
            if (roots!=1) fail("expected one services block")
            if (!error) {
                end=n+1
                for (i=root+1; i<=n; i++) if (!blank(lines[i]) && indent(lines[i])==0) { end=i; break }
                for (i=root+1; i<end; i++) if (!blank(lines[i])) { si=indent(lines[i]); break }
                for (i=root+1; i<end; i++) if (indent(lines[i])==si && key(lines[i], service)) { count++; start=i }
                if (count!=1) fail("service missing or duplicated")
            }
            if (!error) {
                stop=end
                for (i=start+1; i<end; i++) if (!blank(lines[i]) && indent(lines[i])<=si) { stop=i; break }
                for (i=start+1; i<stop; i++) if (!blank(lines[i])) { prop=indent(lines[i]); break }
                for (i=start+1; i<stop; i++) if (indent(lines[i])==prop && key(lines[i], "networks")) { nets++; ns=i }
                if (nets!=1) fail("networks key missing or unsupported")
            }
            if (!error) {
                ne=stop
                for (i=ns+1; i<stop; i++) if (!blank(lines[i]) && indent(lines[i])<=prop) { ne=i; break }
                for (i=ns+1; i<ne; i++) if (!blank(lines[i])) { ni=indent(lines[i]); break }
                for (i=ns+1; i<ne; i++) if (!blank(lines[i]) && indent(lines[i])==ni) {
                    t=lines[i]; sub(/^[ ]*/, "", t)
                    if (t ~ /^- [a-z0-9][a-z0-9_-]*[ ]*(#.*)?$/) { kind="list"; sub(/^- /, "", t); sub(/[ ]*(#.*)?$/, "", t) }
                    else if (t ~ /^[a-z0-9][a-z0-9_-]*:[ ]*(#.*)?$/) { kind="map"; sub(/:.*/, "", t) }
                    else { fail("unsupported networks shape"); break }
                    if (style && style!=kind) fail("unsupported networks shape")
                    style=kind
                    if (t==network) { matches++; target=i }
                }
                if (matches!=1) fail("network missing or duplicated")
            }
            if (!error) {
                te=ne
                for (i=target+1; i<ne; i++) if (!blank(lines[i]) && indent(lines[i])<=ni) { te=i; break }
                unit=ni-prop
                if (unit<1) fail("unsupported indentation")
                if (style=="list") {
                    for (i=ns+1; i<ne; i++) if (!blank(lines[i]) && indent(lines[i])!=ni) fail("unsupported networks shape")
                } else {
                    for (i=target+1; i<te; i++) if (!blank(lines[i])) {
                        if (!ai) { ai=indent(lines[i]); if (ai<=ni || !key(lines[i], "aliases")) { fail("unsupported network body"); break }; al=i; continue }
                        if (indent(lines[i])<=ai) { fail("unsupported network body"); break }
                        t=lines[i]; sub(/^[ ]*/, "", t)
                        if (t !~ /^- [a-z0-9][a-z0-9_-]*[ ]*(#.*)?$/) { fail("unsupported aliases list"); break }
                        if (!li) li=indent(lines[i]); if (indent(lines[i])!=li) fail("unsupported aliases list")
                        sub(/^- /, "", t); sub(/[ ]*(#.*)?$/, "", t); if (t==alias) present=1
                        last=i
                    }
                    if (al && !last) fail("unsupported aliases list")
                }
            }
            if (error) { print error > "/dev/stderr"; exit 1 }
            if (present) { exit 2 }
            for (i=1; i<=n; i++) {
                if (i>ns && i<ne && style=="list" && !blank(lines[i])) { t=lines[i]; sub(/- /, "", t); sub(/[ ]*(#.*)?$/, ":&", t); print t }
                else print lines[i]
                if (i==target && !al) {
                    for (j=0; j<ni+unit; j++) printf " "; print "aliases:"
                    for (j=0; j<ni+2*unit; j++) printf " "; print "- " alias
                }
                if (i==last) { for (j=0; j<li; j++) printf " "; print "- " alias }
            }
        }
    ' "$file" > "$tmp" || status=$?
    if [[ $status -ne 0 ]]; then
        rm -f -- "$tmp"
        if [[ $status -eq 2 ]]; then
            return 0
        fi
        return 1
    fi
    if ! mv -- "$tmp" "$file"; then
        rm -f -- "$tmp"
        printf '%s\n' 'cannot replace compose file' >&2
        return 1
    fi
}
