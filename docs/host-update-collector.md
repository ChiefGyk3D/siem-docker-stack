# Host update collector (Debian-family hosts)

`scripts/host-update-metric.sh` reports the pending OS updates of one Debian or Ubuntu host as
InfluxDB line protocol, in the same style as `scripts/pfsense-update-metric.sh`. It is read-only and
runs unprivileged. Tracked in issue #219.

Checked against hosts of the kind this is written for: Debian 13 (arm64) and Ubuntu 24.04 (aarch64),
both with unattended-upgrades active. The apt output shape was checked against a live Debian-family
apt simulation; the security archive labels are listed under "What was verified".

## What it runs

Only these, with `PATH=/usr/bin:/bin` and `LC_ALL=C`:

- `env -i PATH=/usr/bin:/bin LC_ALL=C APT_CONFIG=/dev/null /usr/bin/apt-get -s -o Debug::NoLocking=1
  dist-upgrade` (a simulation: no lock, no download, no change). `env -i` means no `APT_*` or
  `DPKG_*` variable from the caller can steer apt. It runs under `timeout -k 10 120`, and its output
  is cut at 4 MiB as it is read; more than that is a failure
- a test for `/var/run/reboot-required`
- a bounded read (last 1 MiB) of `/var/log/unattended-upgrades/unattended-upgrades.log`, and the
  `.1` file when the current log has no success line yet
- `stat` of `/var/lib/apt/periodic/update-success-stamp` and of the non-empty `*_Release` and
  `*_InRelease` files in `/var/lib/apt/lists`
- `date`, `stat`, `id`, `head`, `tail`, `grep`, `timeout`, `env`, `mkdir`, `chmod`, `mv` on its own
  state directory

It never runs `apt update`, never opens the network and never calls `sudo`. It refuses to run as
uid 0 (a failure line, exit 1): use an unprivileged user.

Because it cannot refresh the package lists, it reports what the host's own lists say, so it checks
that they are fresh (see "Apt list freshness"). Every path above is fixed in the script; there are no
test hooks in the shipped file (the tests rewrite the fixed default lines in a scratch copy).

## Usage

```sh
HOST_LABEL=web-1 /opt/siem/scripts/host-update-metric.sh critical
/opt/siem/scripts/host-update-metric.sh standard web-2     # label as the second argument
/opt/siem/scripts/host-update-metric.sh --max-lists-age-days=2 standard web-2
```

`--max-lists-age-days=N` (first argument only) sets the oldest apt lists the check accepts. N is a
whole number from 1 to 30 without a leading zero; the default is 3. Anything else is a failure.

`HOST_LABEL` (or the second argument) is required: 1 to 32 characters of `A-Z a-z 0-9 _ -`, starting
with a letter or digit. The real hostname is never used. The tier is `critical` or `standard`. The
only tags are `host` and `tier` (plus `kind` and `security` on the pending metric).

## What it prints

```
host_update_pending,host=web-1,tier=critical,kind=package,security=false value=3i
host_update_pending,host=web-1,tier=critical,kind=package,security=true value=1i
host_update_held_back,host=web-1,tier=critical value=0i
host_reboot_required,host=web-1,tier=critical value=0i
host_update_lists_age_seconds,host=web-1,tier=critical value=21600i
host_unattended_last_run_age_seconds,host=web-1,tier=critical value=41230i
host_update_oldest_pending_age_seconds,host=web-1,tier=critical value=190020i
host_update_state_ok,host=web-1,tier=critical value=1i
host_update_check_success,host=web-1,tier=critical value=1i
```

- `security=true` counts packages with a security archive among their origins; `security=false`
  counts the rest. A package available from both `-updates` and `-security` counts as security.
  An origin label with characters outside letters, digits and `._:/+, -` is counted as
  non-security (it does not fail the check); package names, versions and architectures stay strict.
  A repository can label itself `security` (a third-party archive named like a security archive
  under one of the known labels would be counted); this is accepted, the label is not authenticated.
- `host_update_held_back` is the `N not upgraded` count of the apt summary: updates apt holds back
  (kept-back packages, phased updates, pins). **Held-back updates are also counted in
  `host_update_pending` as non-security (`security=false`)**, so they cannot hide. Each package named
  in apt's "kept back" list gets its own first-seen clock (state entries named `held-back:<package>`,
  a separate kind from candidate versions, so they age and feed `oldest_pending_age`); held packages
  apt does not name share one `held-back:unlisted` clock. More names than the summary count, a bad
  name, or more than 1000 pending plus held packages is a failure.
- `host_update_lists_age_seconds` is the age that governs the freshness check: the older of the apt
  update stamp and the oldest security list, see below.
- `host_unattended_last_run_age_seconds` is the age of the newest log line `All upgrades installed`
  or `No packages found that can be upgraded unattended ...`. If no such line exists, the age is
  unknown, and unknown is a **failure**, never `0`.
- `host_update_oldest_pending_age_seconds` is the age of the oldest first-seen time among the
  packages pending now. It feeds a 7-day clock. A new candidate version of the same package restarts
  its clock.

### Apt list freshness

The script never refreshes the lists, so stale, emptied or wiped lists would report nothing pending.
Both of these are required, and the check **fails** (`host_update_check_success value=0i` only) when
either is missing or too old:

1. `/var/lib/apt/periodic/update-success-stamp` (regular file, not a symlink);
2. at least one non-empty, non-symlink `*_InRelease` or `*_Release` file in `/var/lib/apt/lists`.
   Package files (`*_Packages*`, including `*_Packages.FAILED` junk) never count.

The list age is the **oldest** of the security-archive list files (a suite ending in `-security`,
read from the file name, for example `..._noble-security_InRelease`); when there is none, the oldest
of all `InRelease`/`Release` files. One fresh third-party list therefore cannot hide a stale
security list. `host_update_lists_age_seconds` is the older of that and the stamp age; over the
maximum (default 3 days, `--max-lists-age-days`, 1 to 30) the check fails. A stamp or list mtime
more than 1 day in the future fails the check; up to 1 day ahead gives age `0`. The security files
are chosen by file name because apt's configured sources cannot be read without parsing apt
configuration; a list left behind by a removed security source keeps failing until `apt-get update`
(or `apt-get clean` of the lists) removes it. Keep the host's `apt-daily` refresh enabled.
This covers issue #233.

**Alert.** `docker/grafana/provisioning/alerting/update-alert-rules-host.yml` ships three rules on the
Prometheus data source (uid `prometheus`), all paused until the textfile delivery below has run on a
host and been checked against the live Prometheus: "Host
apt package lists stale" fires when `host_update_lists_age_seconds` is over 172800 (2 days, the
warning before the 3-day hard failure), and "Host update check failing or stale" fires on
`host_update_check_success` of 0, which is what a list older than the maximum or a missing stamp
look like (the failing run prints no age). The third rule, "Host update textfile stale or missing"
(issue #277), fires per node_exporter instance when `host_update.prom` is older than 3 hours
(`time() - node_textfile_mtime_seconds`) or, for an enrolled instance (see Enrollment below), when node_exporter is up and has no such file at all, or is down (`up == 0`).
All three are P2, phone off.

**Limit.** The first two rules group by host, so they see only hosts that still publish: a host that
stops publishing drops out of their query and is not detected by them. The absence rule closes that
gap per instance, with three branches: (1) `host_update.prom` older than 3 hours, for any instance that
has published; (2) an enrolled instance that is up (`up == 1`) but has no `host_update.prom` series;
(3) an enrolled instance that is down (`up == 0`). Branches 2 and 3 use the enrolled list. The existing
infrastructure host-down rules skip some jobs (`node`, `Computers`), so this rule does not rely on
them for an enrolled host. The one thing nothing covers: a target removed from the Prometheus config
entirely (no `up` series at all). The absence
rule has `noDataState: OK` (the other two keep `Alerting`): with nothing enrolled, or nothing stale, its
expression is empty, and an alert for that normal state would contradict the enrollment text. The other two rules keep `Alerting` on no
data on purpose: no host publishing at all is the failure they exist to catch (they are paused, so the
unenrolled state does not page).

To deploy the rules, stage `update-alert-rules-host.yml` with the other alerting files;
`grafana-deploy.py` has it in `OPTIONAL_FILES` (deployed when staged, skipped when absent).

**Hosts without the stamp.** The age check needs the stamp, so a healthy host that has periodic
updates disabled (`APT::Periodic::Update-Package-Lists "0"`) and never wrote the stamp **fails
closed**. Enable the stamp with a file such as `/etc/apt/apt.conf.d/20auto-upgrades` containing
`APT::Periodic::Update-Package-Lists "1";` (the `apt-daily.timer` then refreshes the lists and writes
the stamp after each successful `apt-get update`); a manual `apt-get update` also writes it.
Otherwise run this collector only on hosts that keep the stamp.

### Failure

If apt output is not understood, a package name or origin has unexpected characters, the apt summary
line is missing or disagrees with the `Inst` lines, apt exits non-zero or times out or prints more than
4 MiB, the apt stamp or lists are missing, too old or dated in the future, the unattended-upgrades age is unknown, a number in the
state or the apt summary is not canonical (`0` or `[1-9][0-9]*`), the script runs as uid 0, the label
or tier is invalid, or any required command is missing, the script prints only

```
host_update_check_success,host=web-1,tier=critical value=0i
```

(untagged when the label or tier is itself invalid), writes a reason to stderr and exits 1. An EXIT
trap prints the same line on any unexpected internal error (for example a shell arithmetic error), so
a crash never goes silent. It never prints zero-valued update metrics after a failure. An exec runner may drop the output of a command
that exits non-zero, so alert on missing data as well as on `host_update_check_success == 0` (the shipped rules cover missing data only when every host is silent; see the limit above).

## First-seen state

The state lives in a private directory: the first entry of `$STATE_DIRECTORY` (set by systemd when
the unit has `StateDirectory=`), otherwise `${XDG_STATE_HOME:-$HOME/.local/state}/host-update-metric/`.
It must be an absolute path. Rules:

- the directory is owned by the running user, mode `700`, and not a symlink; the file `first-seen`
  is a regular file, owned by the same user, mode `600`, at most 256 KiB and 1000 entries
- the format is a header `host-update-state v1` and lines `<package> <candidate-version> <epoch>`;
  any other line, a duplicate, a bad name or a non-canonical number (a leading
  zero) makes the whole file unreadable. A package is matched to its first-seen line by the exact
  `<package> <candidate-version>` pair at the start of a line (`foo` never matches `libfoo`)
- it is written to a temporary file in the same directory and renamed into place
- if the directory does not exist the script creates it (first run): `state_ok` is `1`
- if the directory exists but the file is **missing**, the clock is lost: the script prints
  `host_update_state_ok value=0i` and **no** oldest-age metric, then re-seeds the file, so the next
  run is `state_ok=1` with a clock that restarts at that moment (the age is understated after a
  loss; the `state_ok=0` run is the signal). A pre-created directory therefore shows `state_ok=0`
  once on the very first run
- if any first-seen time (a package or a held-back entry) is more than 60 seconds **in the future**
  (a clock set back, or a planted file), the whole file is distrusted: the script prints
  `state_ok=0` and no age, discards every stored time and re-seeds the file from the current
  time, so the next run is `state_ok=1`. A future time is never turned into an age of `0`. Up to
  60 seconds ahead is accepted as clock jitter and gives age `0`
- if the file is **unreadable or corrupt**, or the directory or file has the wrong owner or mode, the
  script prints `state_ok=0`, no age, and does **not** overwrite anything: an operator must look at
  it and delete the file to re-seed
- a state problem never turns the check itself into a failure

The metrics are built in full and written in one step, only after every value is known; if building them fails, nothing is printed and the script exits non-zero. If that write fails (a
full disk, a closed pipe), the script exits non-zero and does not exit 0 with a partial set; gate
every health conclusion on a fresh `host_update_check_success == 1`, because a killed process or a
closed output can still leave no data at all. Termination signals (HUP, INT, TERM) are ignored
once the write begins, so a signal can never append a failure line after a complete payload.

What is guaranteed, and what is not. A single terminal status line is printed in these cases only:
normal completion (the metrics, with `host_update_check_success value=1i`), a signal before the
write (HUP, INT or TERM; the failure line), and a failure of the write itself when the output can still
take the failure line. These cases may leave no status line at all: a forced kill (KILL cannot be
trapped), a stopped process, a signal the script does not trap (PIPE, ALRM, USR1, QUIT), a closed
output, and a sink that fails after accepting part of the payload. Alert on missing data.

**Blocked-write interval.** If the reader of the output never drains it (a stuck writer or a full
pipe), the write blocks, and because TERM is ignored there, a normal stop does not end the process.
That interval is bounded only by the runtime limit you configure, so the Install section sets one:
a systemd `TimeoutStartSec=` (with `TimeoutStopSec=` and the default `KillMode=control-group`, so
the stuck process and the delivery command are really killed with KILL) and, for cron, `timeout
--kill-after`. While a blocked run lasts no fresh metric is produced; the alert for that is the
absence of a fresh `host_update_check_success` (see the alert rules below). Without a limit, a
stuck systemd oneshot would block every later timer run and stuck cron runs would pile up.

Alert rule suggestions: page on `host_update_check_success == 0` or missing data; on
`host_update_state_ok == 0`; on `host_update_oldest_pending_age_seconds > 604800` (7 days); on
`host_unattended_last_run_age_seconds > 172800` for the unattended-upgrades hosts;
`host_update_held_back > 0` for longer than a day (held-back packages are also in `pending`, so
`host_update_oldest_pending_age_seconds` covers their age); and `host_update_lists_age_seconds >
172800`, to warn before the 3-day hard failure. These are rule shapes only; no rules are shipped
with the collector.

## Running it unprivileged

No root, no sudo, no special group on a stock Debian or Ubuntu install: `apt-get -s` reads the
world-readable apt lists and dpkg status, and `Debug::NoLocking=1` avoids the apt lock. The
unattended-upgrades log directory and file are normally world-readable (root:root, 755/644); if a
hardened host tightened them, give the collector user read access with a group (for example add the
user to `adm` and set the log to `root:adm 640`) rather than running it as root. Create a dedicated
user, for example `siem-collector`, with a home directory or a state directory it owns.

## Install

systemd timer (`/etc/systemd/system/host-update-metric.service` and `.timer`; the delivery command
is a placeholder; the SIEM uses the textfile delivery below instead):

```ini
[Unit]
Description=Host update metric collector

[Service]
Type=oneshot
User=siem-collector
Environment=HOST_LABEL=web-1
StateDirectory=host-update-metric
StateDirectoryMode=0700
ExecStart=/bin/sh -c '/opt/siem/scripts/host-update-metric.sh critical | /opt/siem/deliver-metrics'
TimeoutStartSec=10min
TimeoutStopSec=30s
KillMode=control-group
SendSIGKILL=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes

[Timer]
OnCalendar=hourly
RandomizedDelaySec=300
Persistent=true

[Install]
WantedBy=timers.target
```

systemd exports `STATE_DIRECTORY=/var/lib/host-update-metric` to the service; the script uses it
as is, so no extra variable is needed. (Put `[Timer]` and `[Install]` in the `.timer` unit and the rest in the `.service` unit.) Pipe
failures: a shell pipeline hides the collector's exit code; deliver the failure line too, as the
collector prints it, or use `set -o pipefail` in a bash wrapper.

**Runtime limit (systemd).** `RuntimeMaxSec=` has no effect on `Type=oneshot` services (the man page says
to use `TimeoutStartSec=` to limit them), so the unit above uses
`TimeoutStartSec=`, which for a oneshot unit limits the whole run (its default there is no
limit). At the limit systemd sends TERM (`TimeoutStartFailureMode=` defaults to `terminate`); the
collector may ignore TERM in the blocked-write interval, so after `TimeoutStopSec=` systemd sends
KILL to every process in the unit's control group (`KillMode=control-group`, `SendSIGKILL=yes`, both
the defaults, written out so a drop-in cannot silently weaken them). The worst case is about
`TimeoutStartSec` plus `TimeoutStopSec`; the unit then fails and the next timer run starts. Needs
systemd 246 or newer for `TimeoutStartFailureMode=`; the settings written in the unit have existed
since systemd 188. Read from `systemd.service(5)` and `systemd.kill(5)` (systemd 257 man pages,
2026-11-26).

Cron alternative (one user crontab line, hourly) with an equivalent bound: `timeout` sends TERM
at 10 minutes, and `--kill-after` sends KILL 30 seconds later to the whole group, so a blocked
write cannot pile up runs:

```
7 * * * * HOST_LABEL=web-1 timeout --kill-after=30s 10m sh -c '/opt/siem/scripts/host-update-metric.sh standard | /opt/siem/deliver-metrics'
```

## Delivery: the node_exporter textfile collector

Owner decision 2026-11-30: no ssh and no new push channel. The metrics reach the SIEM through the
Prometheus that already scrapes node_exporter (port 9100) on every box, using node_exporter's textfile
collector, which each host must enable first (see "node_exporter step" below). `scripts/host-update-textfile.sh TEXTFILE_DIR LABEL TIER` runs the collector above (this
script is not changed) with a 300 s timeout, reads at most 4 MiB of its output, converts it with a strict
parser to Prometheus text format and publishes `TEXTFILE_DIR/host_update.prom` atomically (temp file in
the same directory, mode 0644, rename).

- **Strict conversion.** Only measurements starting `host_update_`, `host_reboot_` or `host_unattended_`;
  only the tags `host` (this label), `tier` (this tier), `kind` (`package`) and `security`
  (`true`/`false`); only `value=<digits>i`. Anything else, duplicates included, is dropped and counted in
  `host_update_textfile_dropped_lines`; a dropped line is never printed or logged. A NUL byte is never
  deleted: it becomes an invalid byte, so the line is dropped and the 4 MiB cap counts the original
  length. `host_update_check_success` must be the canonical series (tags `host` and `tier` only, value 1);
  a copy with `kind` or `security` is dropped and cannot satisfy the success check.
- **Always publishes.** When the collector fails, times out, prints too much or does not report
  `host_update_check_success 1`, the file holds only `host_update_check_success{host,tier} 0`, so the
  alert fires instead of an old file looking healthy. The unit then exits 1 (visible in
  `systemctl status`). `host_update_textfile_written_timestamp_seconds` is in every file.
- **Refuses** (exit 2, nothing written): uid 0; a textfile directory that is not an absolute plain path,
  is a symlink, is owned by anyone but root or the running user, or has any group or world write bit
  (world-writable, group-writable) without the sticky bit (a sticky directory is accepted, because the
  sticky bit stops others replacing a file they do not own, and the file owner is checked too); an existing `host_update.prom` that is a symlink, not a regular file or owned by someone else.
  A leftover `.host_update.*.tmp` from a killed run is ignored by node_exporter and removed by the next run.
- **Signals.** SIGHUP, SIGINT or SIGTERM (for example `systemctl stop`) during the collector run stops
  and reaps the whole collector (TERM, KILL after 5 s) and publishes the failure line (exit 1). A signal
  that arrives later (parsing, writing) is honored at a final check: the failure line is published
  instead and the run exits 1. That check and the rename are one critical section with HUP, INT and
  TERM ignored: a signal that arrives inside it is dropped (the file is whole and healthy and the run
  exits normally, 0 or 1 as the collector result says); a signal after the rename leaves the file alone
  and only makes the exit code 1. SIGKILL cannot be
  handled: nothing is published (at most a `.tmp` file is left, never a partial `host_update.prom`), and
  the absence rule fires once the old file is 3 hours old.

The textfile directory differs per host and is a required argument: for example
`/var/lib/prometheus/node-exporter` for the Debian-family package, `/var/lib/node_exporter/textfile_collector`
for a source install. Read it from the running node_exporter (`--collector.textfile.directory`).

### Install (idempotent; privileged steps run as root, edit the three values first)

Order: user and directory, the units and one manual run, the node_exporter step (with its checks),
and only then the timer. `TEXTDIR` must be a plain absolute path: no spaces and none of `& | \` or
quote characters (the script refuses anything else, and the node_exporter step below pastes it into a
config line).

```sh
TEXTDIR=/var/lib/prometheus/node-exporter     # node_exporter's --collector.textfile.directory
LABEL=web-1                                   # the host label
TIER=critical                                 # critical | standard

# 0. validate the directory value before anything uses it
case "$TEXTDIR" in "" | *[!A-Za-z0-9._/-]* | [!/]*) echo "TEXTDIR: plain absolute path only"; false ;; esac

# 1. dedicated user (no shell, no home)
id -u siem-hostupdate >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin siem-hostupdate

# 2. directory: root-owned, sticky, with an ACL for that one user. The sticky bit lets the user
#    replace only files it owns, so it can touch host_update.prom and nothing else in the directory.
install -d -o root -g root -m 1755 "$TEXTDIR"
setfacl -m u:siem-hostupdate:rwx "$TEXTDIR"

# 3. units (the unit has the Debian directory, web-1 and critical; sed the three values) and one manual run
sed -e "s#/var/lib/prometheus/node-exporter#$TEXTDIR#g" -e "s#web-1 critical#$LABEL $TIER#" \
  /opt/siem/docs/systemd/host-update-textfile.service > /etc/systemd/system/host-update-textfile.service
install -m 0644 /opt/siem/docs/systemd/host-update-textfile.timer /etc/systemd/system/host-update-textfile.timer
systemctl daemon-reload
systemctl start host-update-textfile.service
systemctl status host-update-textfile.service --no-pager
```

**node_exporter step (before the timer).** The textfile collector is NOT on by default:
node_exporter reports `node_textfile_scrape_error` even when no directory is set, so that series
proves nothing. Measured 2026-11-30: the SIEM host runs a hand-installed node_exporter service with no
`--collector.textfile.directory` flag and neither directory exists; only the Pi (Debian package layout,
`/var/lib/prometheus/node-exporter`) and the Monero box (`/var/lib/node_exporter/textfile_collector`)
publish textfile metrics. So every host needs this step, with the same `$TEXTDIR` as above. Pick ONE
layout. Both end in the same two requirements: the unit is `active` and the metrics show the file.
If either fails, stop and roll back (see "Rollback of the node_exporter step").

Debian package. Back the file up first, then edit it by hand with `sudoedit`; do not script the edit.
The backup name carries the time to the second plus a random suffix (`mktemp` never reuses a name), so
a second install or repair on the same day cannot overwrite the original. Write down the path it
prints: the rollback needs exactly that path. (The drop-in of the hand-installed layout is a file only
this guide creates, so it needs no backup; the rollback removes it.)

```sh
BAK=$(mktemp /etc/default/prometheus-node-exporter.bak-"$(date +%Y%m%dT%H%M%S)".XXXXXX)
cp -p /etc/default/prometheus-node-exporter "$BAK"
echo "backup saved as: $BAK"
sudoedit /etc/default/prometheus-node-exporter
```

In the editor there must end up exactly ONE active `ARGS=` line, with the flag inside the quotes next
to any flags already there, for example (single or double quotes both work):

```
ARGS="--collector.textfile.directory=/var/lib/prometheus/node-exporter"
```

Then validate, restart, and require the unit to be active:

```sh
grep -c '^ARGS=' /etc/default/prometheus-node-exporter
grep '^ARGS=' /etc/default/prometheus-node-exporter
systemctl restart prometheus-node-exporter
systemctl is-active prometheus-node-exporter
```

The first `grep` must print `1`, the second must show the flag with your directory, and `is-active`
must print `active`.

Hand-installed binary. Read the unit with `systemctl cat node_exporter` (use the unit's real name) and
copy its `ExecStart` line WITHOUT any leading `-`, `@`, `+` or `!` prefix; expand any `$VAR` that comes
from an `EnvironmentFile=` yourself, because the drop-in will not. `systemctl edit` writes the drop-in
`/etc/systemd/system/node_exporter.service.d/textfile.conf` (a file only this guide owns):

```sh
systemctl cat node_exporter
systemctl edit --drop-in=textfile node_exporter
```

In the editor put an empty `ExecStart=` line first (it clears the original), then the full original
command plus the flag:

```ini
[Service]
ExecStart=
ExecStart=/usr/local/bin/node_exporter <the flags copied from systemctl cat> --collector.textfile.directory=/var/lib/node_exporter/textfile_collector
```

Then restart and require the unit to be active at once (a bad `ExecStart` leaves node_exporter, and so
Prometheus, blind):

```sh
systemctl restart node_exporter
systemctl is-active node_exporter
```

The compose service `node-exporter` in `docker/docker-compose.yml` (profile `node-exporter`; this repo
ships it) already carries the flag, pointing at `/host/var/lib/node_exporter/textfile_collector` through
its read-only root mount, so its host needs that directory and no extra mount. A node_exporter in any
other container needs the flag and a bind mount of `$TEXTDIR`.

Check, for either layout, that node_exporter now reads the directory (the manual run above wrote the
file); the output must show `host_update.prom`:

```sh
curl -s http://127.0.0.1:9100/metrics | grep node_textfile_mtime_seconds
```

Only when both the `is-active` check and this one passed, start the timer:

```sh
systemctl enable --now host-update-textfile.timer
```

**Enrollment (before unpausing the rules).** The enrolled-instance branches of the absence rule only
watch instances listed in its regex. In `update-alert-rules-host.yml` the expression of
`update-host-textfile-absent` ships with the placeholder `NOT_ENROLLED_EDIT_ME`, which matches no
instance, so nothing fires for hosts that have no timer yet. When you install a host, add its instance
as Prometheus labels it to that regex (in BOTH `up` selectors of the expression, the same text twice) in the same
change. Write each dot of a name or IP as `\\.`
(a backslash pair and a dot) in the YAML file, which is single-quoted: YAML keeps both backslashes,
the PromQL string turns the pair into one backslash, and the regex then has `\.`, a literal dot. A bare
dot is a wildcard (`host.example` would also match `hostXexample`) and the repository test refuses it. The
exact text, one host and then two:

```
up{instance=~"192\\.0\\.2\\.10:9100"}
up{instance=~"(web-1:9100|192\\.0\\.2\\.10:9100)"}
```

The test accepts the rule either unenrolled (`NOT_ENROLLED_EDIT_ME`) or with such a list, and refuses
wildcards, anchors, empty alternatives and entries without a port. Then redeploy the rule file. Unpause only after every installed host is in the list.

Also check `node_textfile_scrape_error` is 0. `install -d -m 1755` on an existing directory
changes its mode: on a shared directory check first that no other writer relies on deleting other users'
files (root is not affected by the sticky bit). If another non-root user owns the directory, the script
refuses it (foreign owner): move that writer to root or give it its own directory.
`systemd-analyze security host-update-textfile.service` is worth a look; the unit has no network
(`PrivateNetwork=yes`), and was written from the man pages, not run on a real systemd yet.

Rollback (removes everything the install made except the node_exporter flag, which has its own rollback):

```sh
systemctl disable --now host-update-textfile.timer
rm -f /etc/systemd/system/host-update-textfile.timer /etc/systemd/system/host-update-textfile.service
systemctl daemon-reload
rm -f "$TEXTDIR/host_update.prom"
setfacl -x u:siem-hostupdate "$TEXTDIR"
userdel siem-hostupdate
rm -rf /var/lib/host-update-metric        # the first-seen state (systemd StateDirectory)
```

**Rollback of the node_exporter step.** Hand-installed binary: remove ONLY the drop-in file this guide
created, by its exact name, then reload and restart and check:

```sh
rm -f /etc/systemd/system/node_exporter.service.d/textfile.conf
systemctl daemon-reload
systemctl restart node_exporter
systemctl is-active node_exporter
```

Debian package: restore the backup made above. In a new shell set `BAK` to the path that was printed as
"backup saved as" during the install (the edit below is the line to change), then restart and check:

```sh
BAK=/etc/default/prometheus-node-exporter.bak-SET-THIS-TO-THE-PRINTED-PATH
cp -p "$BAK" /etc/default/prometheus-node-exporter
systemctl restart prometheus-node-exporter
systemctl is-active prometheus-node-exporter
```

Both must print `active`, and the Prometheus `up` series for the instance must be 1 again. Leave the flag in place if another textfile
writer on the host (the Pi's `apt.prom`, the Monero box's `monerod.prom`) still needs it.

The sections "Install" above (the older pipe-to-a-delivery-command example) and this one are
alternatives: use this one for the SIEM; the older example stays for ad hoc runs.

#### The collector account is a trusted producer

`siem-hostupdate` can write any file in the textfile directory, and node_exporter exports every
`*.prom` file there. So this account is a TRUSTED PRODUCER for the whole directory: it can forge
non-native metrics and can cause a gather error by colliding with a native node_exporter family. This is
accepted because the account has one purpose and no shell, the directory is sticky `1755` with an ACL
for that one user (it cannot touch other users' files), the rules query only `host_update_` series (a
forged series elsewhere moves no alert), and node_exporter protects its own native families. The
mitigation to prefer later is a privileged publisher: a root-run step that validates and installs the
file, so the unprivileged account never writes into the watched directory.

## What was verified, and what was not

Verified: the `Inst` line shapes (including the trailing `[]` and `[pkg:arch ]` bracket forms and
origin lists with spaces) against a live Debian-family `apt-get -s dist-upgrade`; all parsing and every
fail-closed path and every size bound in `tests/python/test_host_update_metric.py` with a fake apt
and a clean-mutant revert proof per guard.

Not verified on the owner's hosts yet: that Debian 13 prints the security archive as
`Debian-Security:13/stable-security` and Ubuntu 24.04 as `Ubuntu:24.04/noble-security`. The script
treats an origin as security when its label is `Debian-Security`, `Ubuntu`, `UbuntuESM` or
`UbuntuESMApps` and its suite (after the last `/`) ends in `-security`. Run it once per host and
compare `security=true` with `apt-get -s dist-upgrade | grep -c -- '-security'` before trusting the
alert. A third-party archive whose suite is named `*-security` under another label is not counted as
security.
