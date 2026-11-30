#!/bin/bash
# host-update-textfile.sh - publish the host update metrics for node_exporter's textfile collector
# (issue #219, owner decision 2026-11-30: no ssh, no new push channel; the Prometheus that already
# scrapes node_exporter on port 9100 carries the metrics to the SIEM).
#
# Usage: host-update-textfile.sh TEXTFILE_DIR LABEL TIER
#   TEXTFILE_DIR  node_exporter's --collector.textfile.directory on this host (absolute path; it
#                 differs per host, so it is a required argument)
#   LABEL         the host label (the same rules as scripts/host-update-metric.sh)
#   TIER          critical | standard
#
# It runs scripts/host-update-metric.sh (unchanged, reviewed) with a timeout and reads at most
# 4 MiB of its stdout. The InfluxDB line protocol is converted to the Prometheus text format by a
# STRICT parser: a line is kept only when
#   - the measurement starts with host_update_, host_reboot_ or host_unattended_ (then [a-z_] only),
#   - every tag key is host, tier, kind or security, once each, with a value that is exactly this
#     host's label, this run's tier, "package", or true/false,
#   - the one field is `value=<digits>i` and nothing follows it,
#   - the series is not a duplicate.
# Everything else is DROPPED and only counted (host_update_textfile_dropped_lines); a dropped line is
# never printed or logged, so a hostile metric script cannot inject text into a log or a metric.
#
# It ALWAYS publishes. When the metric script fails, times out, prints too much or does not report
# host_update_check_success 1, the published file holds `host_update_check_success 0` (and none of
# the other lines), so the alert fires instead of a stale file looking healthy. Exit 0: a healthy
# file was published. Exit 1: the failure line was published. Exit 2: refused (nothing written).
#
# Signals: HUP, INT and TERM during the collector run stop and reap the whole collector process
# group (TERM, then KILL after 5 s) and the failure line is published (exit 1). A signal during the
# write phase is deferred to the rename: a signal that arrived before the final check publishes the
# failure line instead (exit 1). The final check and the rename are one critical section with
# HUP/INT/TERM ignored: a signal that arrives INSIDE it is dropped (the file is whole and healthy,
# the run exits normally); one that arrives after the rename leaves the file alone and only makes the
# exit 1. SIGKILL cannot be handled: it leaves at most a .host_update.*.tmp file (never a partial host_update.prom) and publishes nothing,
# so the absence rule fires.
#
# The file is written to a temp file in the same directory (.host_update.XXXXXXXX.tmp, mode 0644)
# and renamed onto host_update.prom, so node_exporter never reads a partial file. A kill leaves at
# most a *.tmp file, which node_exporter ignores and the next run removes.
#
# TRUSTED PRODUCER: the collector account can write ANY file in the textfile directory, and
# node_exporter exports every *.prom there. So it is a trusted producer for the whole directory: it
# can forge non-native metrics and can cause a gather error by colliding with a native node_exporter
# family. Accepted because it is a one purpose, no-shell account, the directory is sticky 1755 with an
# ACL for that one user, the rules query only host_update_ series and node_exporter protects its native
# families. The mitigation to prefer later is a privileged publisher (a root-run validate-and-install
# step), so the unprivileged account never writes into the watched directory.
#
# Refuses: uid 0; a TEXTFILE_DIR that is not absolute, has a ".." part, is a symlink, is owned by
# someone other than root or the running user, or is group- or world-writable without the sticky bit; an
# existing host_update.prom that is a symlink, not a regular file, or owned by someone else.
# Install it with a root-owned sticky directory and an ACL for the collector user, so that user can
# replace only its own file (docs/host-update-collector.md, section "Delivery").
#
# There are no test hooks: the paths and limits below are fixed lines; the tests rewrite them in a
# scratch copy of this file.

PATH=/usr/bin:/bin
export PATH
LC_ALL=C
export LC_ALL
umask 077
set -u

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P) || exit 2
metric_script="$script_dir/host-update-metric.sh"
id_bin=/usr/bin/id
stat_bin=/usr/bin/stat
timeout_bin=/usr/bin/timeout
run_timeout=300
max_bytes=4194304
max_lines=400
target_name=host_update.prom

tmp=""
cap=""
trap 'if [ -n "$tmp" ]; then rm -f -- "$tmp"; fi; if [ -n "$cap" ]; then rm -f -- "$cap"; fi' EXIT
trap 'exit 1' HUP INT TERM

die() {
    echo "host-update-textfile: $1" >&2
    exit 2
}

is_uint() {
    case "$1" in
        0) return 0 ;;
        "" | 0* | *[!0-9]*) return 1 ;;
    esac
    [ "${#1}" -le 11 ]
}

# ---------------------------------------------------------------- arguments
[ "$#" -eq 3 ] || die "usage: host-update-textfile.sh TEXTFILE_DIR LABEL TIER"
dir=$1
label=$2
tier=$3
case "$tier" in
    critical | standard) ;;
    *) die "tier must be critical or standard" ;;
esac
[ -n "$label" ] && [ "${#label}" -le 32 ] || die "label missing or too long"
case "$label" in
    [!A-Za-z0-9]* | *[!A-Za-z0-9_-]*) die "label has unexpected characters" ;;
esac
dir_re='^/[A-Za-z0-9._/-]+$'
[[ $dir =~ $dir_re ]] || die "TEXTFILE_DIR must be an absolute path of plain characters"
case "$dir/" in
    */../*) die "TEXTFILE_DIR must not contain .." ;;
esac

# ---------------------------------------------------------------- who and where
me=$("$id_bin" -u 2>/dev/null) || die "cannot determine the user id"
is_uint "$me" || die "unexpected user id"
[ "$me" -ne 0 ] || die "refusing to run as root (uid 0); use the unprivileged collector user"
[ ! -L "$dir" ] || die "TEXTFILE_DIR is a symlink"
[ -d "$dir" ] || die "TEXTFILE_DIR is not a directory"
dir_owner=$("$stat_bin" -c '%u' -- "$dir" 2>/dev/null) || die "cannot stat TEXTFILE_DIR"
is_uint "$dir_owner" || die "unexpected owner of TEXTFILE_DIR"
case "$dir_owner" in
    0 | "$me") ;;
    *) die "TEXTFILE_DIR is owned by another user" ;;
esac
dir_mode=$("$stat_bin" -c '%a' -- "$dir" 2>/dev/null) || die "cannot stat TEXTFILE_DIR"
mode_re='^[0-7]{3,4}$'
[[ $dir_mode =~ $mode_re ]] || die "unexpected mode of TEXTFILE_DIR"
if [ $((8#$dir_mode & 8#0022)) -ne 0 ] && [ $((8#$dir_mode & 8#1000)) -eq 0 ]; then
    die "TEXTFILE_DIR is group- or world-writable without the sticky bit"
fi

target="$dir/$target_name"
if [ -e "$target" ] || [ -L "$target" ]; then
    [ ! -L "$target" ] || die "$target_name is a symlink"
    [ -f "$target" ] || die "$target_name is not a regular file"
    file_owner=$("$stat_bin" -c '%u' -- "$target" 2>/dev/null) || die "cannot stat $target_name"
    [ "$file_owner" = "$me" ] || die "$target_name is owned by another user"
fi

# Temp files left by an earlier killed run (only our own regular files).
for stale in "$dir"/.host_update.*.tmp; do
    [ -f "$stale" ] && [ ! -L "$stale" ] || continue
    stale_owner=$("$stat_bin" -c '%u' -- "$stale" 2>/dev/null) || continue
    [ "$stale_owner" = "$me" ] && rm -f -- "$stale"
done

# ---------------------------------------------------------------- run the metric script
envargs=(PATH=/usr/bin:/bin LC_ALL=C "HOME=${HOME-}")
if [ -n "${STATE_DIRECTORY-}" ]; then envargs+=("STATE_DIRECTORY=$STATE_DIRECTORY"); fi
if [ -n "${XDG_STATE_HOME-}" ]; then envargs+=("XDG_STATE_HOME=$XDG_STATE_HOME"); fi
cap=$(mktemp --suffix=.tmp -- "$dir/.host_update.XXXXXXXX") || die "cannot create a temp file in TEXTFILE_DIR"
exec 9<"$cap" || die "cannot open the capture"
got_sig=0
trap 'got_sig=1' HUP INT TERM # MUTATE:sigtrap
# The collector pipeline runs as a background job in its own process group (set -m), so that a
# HUP, INT or TERM can stop all of it and the script still publishes the failure line. The trap only
# records the signal; `wait` returns at once when it arrives. Each NUL byte of the output becomes the
# byte 0x01 (never deleted): the strict parser then rejects the line it sits in, and the byte cap
# counts the original length.
set -m
(
    set -o pipefail
    env -i "${envargs[@]}" "$timeout_bin" --kill-after=10s "${run_timeout}s" "$metric_script" "$tier" "$label" \
        2>/dev/null </dev/null | head -c "$((max_bytes + 1))" | tr '\0' '\001'
) >"$cap" 9<&- &
child=$!
set +m
rc=0
tpid=""
wait "$child" || rc=$?
# timeout(1) moves itself into its own process group, so stopping the job takes two groups: the
# job's (head, tr) and timeout's (timeout and the collector below it).
sig_job() {
    kill -"$1" -- "-$child" 2>/dev/null
    if [ -n "$tpid" ]; then kill -"$1" -- "-$tpid" 2>/dev/null; fi
}
job_alive() {
    kill -0 -- "-$child" 2>/dev/null && return 0
    [ -n "$tpid" ] && kill -0 -- "-$tpid" 2>/dev/null
}
if [ "$got_sig" -ne 0 ]; then
    tpid=$(/usr/bin/pgrep -P "$child" -x timeout 2>/dev/null | head -n 1)
    sig_job TERM
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        job_alive || break
        sleep 0.5
    done
    sig_job KILL
    wait "$child" 2>/dev/null
    rc=143
fi
# The capture is consumed through descriptor 9, opened ONCE before the collector started, on the
# file this script created itself (mktemp, exclusive). The pathname is never opened again, so a
# replacement or a symlink swap of the path by a same-account helper cannot change what is read. The
# descriptor is checked to be a regular file owned by us, and at most max_bytes+1 bytes are read
# from it: one byte more than the cap fails closed. `read -N` keeps trailing newlines (command
# substitution would strip them and let LF padding past the cap). A file that is grown in place is
# read bounded the same way. LIMIT: a same-account helper can still write into the OPEN inode
# while it is read (that is its own output file by design); the bound and the strict parser contain it.
cap_fd_info=$("$stat_bin" -L -c '%F %u' -- /proc/self/fd/9 2>/dev/null) || die "cannot stat the capture descriptor"
case "$cap_fd_info" in
    "regular file $me" | "regular empty file $me") ;;
    *) die "the capture is not a regular file of ours" ;;
esac
# Read the capture from the already-open descriptor, never by pathname.
out=""
IFS= read -r -d '' -N "$((max_bytes + 1))" -u 9 out || : # MUTATE:cap-read (EOF before N bytes is the normal case)
oversize=0
if [ "${#out}" -gt "$max_bytes" ]; then oversize=1; out=""; fi
exec 9<&-
rm -f -- "$cap"
cap=""

# ---------------------------------------------------------------- strict conversion
declare -A seen=()
kept=()
dropped=0
ok1=0
bad_success=0
overflow=0
name_re='^(host_update|host_reboot|host_unattended)_[a-z_]{1,64}$'
field_re='^value=([0-9]{1,15})i$'

# Sets $conv and $conv_name/$conv_val, or returns 1 (the line is dropped).
convert_line() {
    local line=$1 head rest t k v h="" ti="" kind="" sec="" labels key i
    local -a parts
    case "$line" in
        *" "*) ;;
        *) return 1 ;;
    esac
    head=${line%% *}
    rest=${line#* }
    [[ $rest =~ $field_re ]] || return 1
    conv_val=${BASH_REMATCH[1]}
    case "$head" in
        *, | *,,*) return 1 ;;
    esac
    IFS=, read -r -a parts <<<"$head"
    conv_name=${parts[0]}
    [[ $conv_name =~ $name_re ]] || return 1
    for ((i = 1; i < ${#parts[@]}; i++)); do
        t=${parts[i]}
        case "$t" in
            *=*) ;;
            *) return 1 ;;
        esac
        k=${t%%=*}
        v=${t#*=}
        case "$k" in
            host)
                [ -z "$h" ] && [ "$v" = "$label" ] || return 1
                h=$v
                ;;
            tier)
                [ -z "$ti" ] && [ "$v" = "$tier" ] || return 1
                ti=$v
                ;;
            kind)
                [ -z "$kind" ] && [ "$v" = package ] || return 1
                kind=$v
                ;;
            security)
                [ -z "$sec" ] && { [ "$v" = true ] || [ "$v" = false ]; } || return 1
                sec=$v
                ;;
            *) return 1 ;; # MUTATE:tagkey
        esac
    done
    [ -n "$h" ] && [ -n "$ti" ] || return 1
    # The success series is canonical: exactly host and tier. A copy with kind or security is invalid
    # input (dropped and counted), so it can never satisfy the fail-closed check below.
    if [ "$conv_name" = host_update_check_success ] && { [ -n "$kind" ] || [ -n "$sec" ]; }; then return 1; fi # MUTATE:canonical-success
    labels="host=\"$h\",tier=\"$ti\""
    if [ -n "$kind" ]; then labels="$labels,kind=\"$kind\""; fi
    if [ -n "$sec" ]; then labels="$labels,security=\"$sec\""; fi
    key="$conv_name{$labels}"
    # A second success series, or a canonical value other than exactly 1, fails the whole run (not an
    # ordinary dropped line): an earlier success must never hide a later failure, in any order.
    if [ "$conv_name" = host_update_check_success ] && { [ -n "${seen[$key]+x}" ] || [ "$conv_val" != 1 ]; }; then bad_success=1; return 1; fi
    [ -z "${seen[$key]+x}" ] || return 1
    seen[$key]=1
    conv="$key $conv_val"
}

n=0
while IFS= read -r line; do
    [ -n "$line" ] || continue
    n=$((n + 1))
    if [ "$n" -gt "$max_lines" ]; then
        overflow=1
        break
    fi
    if convert_line "$line"; then
        kept+=("$conv")
        if [ "$conv_name" = host_update_check_success ] && [ "$conv_val" = 1 ]; then ok1=1; fi
    else
        dropped=$((dropped + 1))
    fi
done <<<"$out"

failed=0
if [ "$rc" -ne 0 ] || [ "$oversize" -ne 0 ] || [ "$overflow" -ne 0 ] || [ "$bad_success" -ne 0 ] || [ "$ok1" -ne 1 ]; then
    failed=1
    kept=("host_update_check_success{host=\"$label\",tier=\"$tier\"} 0") # MUTATE:failure-line
    echo "host-update-textfile: the metric script failed or its output was not usable; publishing the failure line" >&2
fi

now=$(date +%s 2>/dev/null) || die "date failed"
is_uint "$now" || die "unexpected date output"
# Builds $body from $kept plus the two bookkeeping series.
make_body() {
    kept+=("host_update_textfile_dropped_lines $dropped")
    kept+=("host_update_textfile_written_timestamp_seconds $now")
    body=$(printf '%s\n' "${kept[@]}" | sort)
}
make_body

# ---------------------------------------------------------------- atomic publish
tmp=$(mktemp --suffix=.tmp -- "$dir/.host_update.XXXXXXXX") || die "cannot create a temp file in TEXTFILE_DIR"
chmod 0644 -- "$tmp" || die "chmod failed" # MUTATE:chmod
printf '%s\n' "$body" >"$tmp" || die "write failed"
# A HUP, INT or TERM that arrived since the collector run (parsing, sorting, writing) is honored
# here, immediately before the rename: the failure line is published instead and the run exits 1.
# From here to the rename is ONE critical section: HUP, INT and TERM are ignored, so no signal can
# fall between the check and the rename. A signal that arrives inside it is dropped (the file is
# whole and healthy, and the run exits normally); the flag set earlier was already honored by the check.
trap '' HUP INT TERM # MUTATE:crit-begin
if [ "$got_sig" -ne 0 ] && [ "$failed" -eq 0 ]; then # MUTATE:pre-rename
    failed=1
    kept=("host_update_check_success{host=\"$label\",tier=\"$tier\"} 0")
    make_body
    printf '%s\n' "$body" >"$tmp" || die "rewrite failed"
fi
mv -T -f -- "$tmp" "$target" || die "cannot publish $target_name"
tmp=""
trap 'got_sig=1' HUP INT TERM
# After the rename the file is whole and is not touched again; a signal that arrived before the
# critical section (and so was honored) or after it only makes the exit code 1 (the run was terminated).
if [ "$got_sig" -ne 0 ]; then failed=1; fi # MUTATE:post-rename
exit "$failed"
