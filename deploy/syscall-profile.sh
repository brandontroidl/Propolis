#!/usr/bin/env bash
#
# Turns strace output into a systemd drop-in that narrows one unit's SystemCallFilter to the
# syscalls the service was seen to make. It reads trace files and prints text; it installs nothing,
# restarts nothing and needs no privilege, so the only step that changes a host is the one you take
# with the output.
#
# The shipped units carry a broad allowlist (@system-service minus @privileged and @resources).
# That is a floor, not a fit: it admits far more than any one daemon calls. A tight list turns a
# memory-corruption bug in a parser of hostile input into a killed or failing syscall instead of
# a working exploit primitive.
#
# Usage: syscall-profile.sh [--kill] [--list] UNIT TRACE...
#   UNIT    the unit the drop-in is for, e.g. sensor-ssh.service
#   TRACE   an strace output file: a `strace -c -f -o FILE` summary or a raw `strace -f -o FILE`
#           log. Pass several (start-up, steady load, a restart, a shutdown) and the sets are
#           united, which is how the calls that only happen once are not lost.
#   --list  print the sorted syscall names alone, one per line
#   --kill  a call outside the list ends the process (systemd's default action). Without it the
#           drop-in sets SystemCallErrorNumber=EPERM, so a missed call fails with an error the
#           daemon logs, which is what you want for the first run on one canary host.
# Exit status: 0 printed, 64 bad usage, 65 no syscall names found in a trace (the file is not an
# strace output, or the traced run did nothing).
#
# Capturing a trace (run as root, on one host, under real load for long enough to cover a
# connection, a login or batch, a rotation and a reconnect):
#   sudo strace -c -f -o /root/UNIT.start.txt -p "$(systemctl show -p MainPID --value UNIT)"
# An attach misses the calls made before it, so also capture a start: stop the unit, then run its
# ExecStart line under `strace -c -f -o FILE` as the unit's user and with the unit's environment.
# Both files go on this command line.
#
# Roll out one host at a time:
#   1. Write the output to /etc/systemd/system/UNIT.d/50-syscall-allowlist.conf, then
#      `sudo systemctl daemon-reload && sudo systemctl restart UNIT`.
#   2. Watch `journalctl -u UNIT` for "Operation not permitted" for a day, under normal load and
#      a restart. Any hit means a call is missing: add its trace and regenerate.
#   3. Only then regenerate with --kill, if you want a hard stop on a violation.
#   4. Repeat after every upgrade that changes the binary: a new dependency or code path can
#      make a call the trace never saw, and the filter fails it.
#
# What it cannot know: a path the load never exercised. A syscall missing from the list fails
# that path, so the first-run EPERM mode and a trace that includes the unusual cases (an upload, a
# rotation, a TLS reload) are what make the list right.

set -euo pipefail

usage() {
    sed -n '/^# Usage:/,/^# Exit status/p' "$0" | sed 's/^# \{0,1\}//' >&2
    exit 64
}

KILL=0
LIST=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        --kill) KILL=1 ;;
        --list) LIST=1 ;;
        -h | --help) usage ;;
        --) shift; break ;;
        -*) echo "syscall-profile.sh: unknown option $1" >&2; usage ;;
        *) break ;;
    esac
    shift
done
[ "$#" -ge 2 ] || usage
UNIT="$1"
shift
if ! [[ "$UNIT" =~ ^[A-Za-z0-9@._:-]+\.service$ ]]; then
    echo "syscall-profile.sh: '$UNIT' is not a .service unit name" >&2
    exit 64
fi

# Calls the process needs whatever was traced: the filter is installed before the service's own
# execve, an attach trace never sees that, and a process must be able to exit and return from a
# signal handler.
FLOOR="execve exit exit_group restart_syscall rt_sigreturn"

names_of() {
    # A summary row is `% time seconds usecs/call calls [errors] syscall` with the name last; a raw
    # line is `[pid N] name(args) = r` or `N name(args) = r`. Only a lower-case identifier is
    # kept, so nothing in a trace file reaches the output as anything but a name.
    awk '
        $1 ~ /^[0-9]+(\.[0-9]+)?$/ && NF >= 5 && $NF != "total" && $NF ~ /^[a-z0-9_]+$/ && $2 ~ /^[0-9.]+$/ { print $NF; next }
        match($0, /^(\[pid +[0-9]+\] +|[0-9]+ +)?[a-z0-9_]+\(/) {
            s = substr($0, RSTART, RLENGTH)
            sub(/^(\[pid +[0-9]+\] +|[0-9]+ +)/, "", s)
            sub(/\($/, "", s)
            print s
        }
    ' "$1"
}

all=""
for trace in "$@"; do
    if [ ! -r "$trace" ]; then
        echo "syscall-profile.sh: cannot read $trace" >&2
        exit 64
    fi
    found="$(names_of "$trace")"
    if [ -z "$found" ]; then
        echo "syscall-profile.sh: no syscall names in $trace: is it strace output?" >&2
        exit 65
    fi
    all="$all"$'\n'"$found"
done

# Set arithmetic in sort -u: the floor, then every traced call, each name once.
set_list="$(printf '%s\n' "$FLOOR" "$all" | tr -s '[:space:]' '\n' | sed '/^$/d' | LC_ALL=C sort -u)"

if [ "$LIST" -eq 1 ]; then
    printf '%s\n' "$set_list"
    exit 0
fi

count="$(printf '%s\n' "$set_list" | wc -l | tr -d ' ')"
printf '# Generated by deploy/syscall-profile.sh from %s trace file(s): %s syscalls.\n' "$#" "$count"
printf '# Review it before installing; regenerate after any upgrade that changes the binary.\n'
printf '# Unit: %s. Floor always included: %s.\n' "$UNIT" "$FLOOR"
printf '[Service]\n'
# An empty assignment drops the allowlist and denylist the unit file carries; without it the two
# lists would be combined with this one instead of replaced.
printf 'SystemCallFilter=\n'
printf 'SystemCallFilter=%s\n' "$(printf '%s\n' "$set_list" | tr '\n' ' ' | sed 's/ $//')"
printf 'SystemCallArchitectures=native\n'
if [ "$KILL" -eq 0 ]; then
    printf 'SystemCallErrorNumber=EPERM\n'
fi
