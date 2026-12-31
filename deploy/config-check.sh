#!/usr/bin/env bash
#
# Read-only deployment configuration check: compares what is CONFIGURED with what is RUNNING, one
# row per sensor listener, plus the host-wide pieces a listener depends on, and prints the next step
# for everything that is wrong: a `fix:` line is a command to paste as-is (non-root, with sudo
# where root is needed; explanation is in the finding text above it), a `do:` line is a manual
# step (edit a file, install a firewall) that is not a command and must not be pasted.
#
# WHY THIS EXISTS. Five faults on the production box (2026-10-07) were each found by accident: a
# typo in PROPOLIS_SENSOR_LOGS, MQTT's log absent from that list, sensor-cred's PostgreSQL listener
# never producing a log (the host's own PostgreSQL held port 5432 while the firewall exposed it),
# logrotate.timer silently dead, and an upgrade whose first run installed no new binary. Every one
# was a disagreement between two things that were each individually plausible. This compares them.
#
# WHAT IT CHECKS, per listener (derived by listeners-lib.sh, the same derivation the fleet
# inventory uses): the sensor unit is installed, enabled and active; the configured port is bound
# and by whom ("held by another process" is reported apart from "nothing listening"); whether the
# active host firewall (ufw, firewalld, nftables) allows the port, with the DANGEROUS case flagged
# where a firewall-open port is held by something that is not the sensor; the sensor's log file
# (age, size against the logrotate size); the log's entry in PROPOLIS_SENSOR_LOGS, parsed by the
# daemon's own rules (crates/log-tailer/src/sensor_logs.rs); and, when a database URL is readable,
# the newest event the ledger holds for the sensor. Host-wide: the log rotation timer and its state
# file, the binaries upgrade.sh installs against the deploy stamp, the watcher's env file, enabled
# sensor units with no bind configured, unreadable env files, and an env file whose mode lets
# another account read it; whether the daemon's database role can do more to the event
# ledger than append to it; whether a running unit still has the broad syscall filter it shipped
# with; which outbound paths propolis.env turns on; and, on a control plane with a gateway spool, each collector's spool
# against PROPOLIS_SENSOR_LOGS (one the gateway acknowledges and the daemon never reads).
#
# NEVER MUTATES. It writes nothing outside a private temp directory it removes, restarts nothing,
# and changes no firewall rule. Every external tool is optional: a missing one makes its check
# "unknown" and is named under LIMITED CHECKS, never a crash. It does not execute any installed
# binary (an old binary that predates --version would START its service).
#
# WITHOUT ROOT it still runs, with these checks limited: sensor env files are 0600 and owned by
# root, so the listener inventory itself may be unreadable; `ss` cannot name a
# socket's owner; ufw and nft cannot list rules; /var/log/propolis/* is not traversable; the
# database URL is unreadable. A check that cannot be answered is reported as unknown ("?"), counts
# as a warning in the exit status, and is listed under LIMITED CHECKS: it is never a pass.
#
# Usage: config-check.sh [--json] [--report-only] [--no-events] [--env-dir DIR] [--newest-event SENSOR]
#   --json         one JSON document on stdout instead of the table
#   --report-only  print the report but always exit 0 (upgrade.sh uses this)
#   --no-events    skip the ledger query
#   --newest-event SENSOR  print when the ledger last saw SENSOR (any age) and exit; the events
#                  findings' fix line, so the database URL never reaches a command line
#   --env-dir DIR  directory holding the env files   (default /etc/propolis)
# Exit status: 0 all ok, 1 warnings or unknown checks, 2 at least one failure, 64 bad usage.
#
# Test seams (all default to the production path; set only by tests): PROPOLIS_CC_NOW (epoch),
# PROPOLIS_CC_EUID, PROPOLIS_CC_BIN_DIR, PROPOLIS_CC_REPO_DIR, PROPOLIS_CC_BUILD_DIR,
# PROPOLIS_CC_STAMP, PROPOLIS_CC_LOGROTATE_STATE, PROPOLIS_CC_LOGROTATE_POLICY,
# PROPOLIS_CC_LOGROTATE_GUARD, PROPOLIS_CC_WATCH_HOME, PROPOLIS_CC_WATCH_ACCOUNT,
# PROPOLIS_CC_BACKUP_DIR, PROPOLIS_CC_GATEWAY_SPOOL_DIR (the spool directory when gateway.env sets
# none), PROPOLIS_CC_SPOOL_DIRS (space-separated spool directories to check for mount flags).
# PROPOLIS_CC_LOG_STALE_HOURS (default 24)
# is the age past which a log on a running sensor is reported as quiet.
#
# The output is plain ASCII: every value read from an env file is passed through `clean` first, so
# a hostile or corrupt file cannot inject terminal escapes or break the JSON.

set -euo pipefail
shopt -s nullglob

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="${PROPOLIS_CC_REPO_DIR:-$(cd "$SCRIPT_DIR/.." && pwd)}"
ENV_DIR=/etc/propolis
JSON=0
REPORT_ONLY=0
NO_EVENTS=0
NEWEST_EVENT=""

usage() {
    echo "usage: $0 [--json] [--report-only] [--no-events] [--env-dir DIR] [--newest-event SENSOR]" >&2
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --json) JSON=1 ;;
        --report-only) REPORT_ONLY=1 ;;
        --no-events) NO_EVENTS=1 ;;
        --newest-event)
            if [ "$#" -lt 2 ]; then
                usage
                exit 64
            fi
            case "$2" in
                '' | *[!a-z0-9_-]*)
                    echo "error: --newest-event takes a sensor name (a-z, 0-9, _ and -)" >&2
                    exit 64
                    ;;
            esac
            NEWEST_EVENT="$2"
            shift
            ;;
        --env-dir)
            if [ "$#" -lt 2 ]; then
                usage
                exit 64
            fi
            ENV_DIR="$2"
            shift
            ;;
        -h | --help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown argument: $1" >&2
            usage
            exit 64
            ;;
    esac
    shift
done

# shellcheck source=deploy/listeners-lib.sh
. "$SCRIPT_DIR/listeners-lib.sh"

BIN_DIR="${PROPOLIS_CC_BIN_DIR:-/usr/local/bin}"
BUILD_DIR="${PROPOLIS_CC_BUILD_DIR:-$REPO_DIR/target/release}"
STAMP_FILE="${PROPOLIS_CC_STAMP:-/var/lib/propolis/deploy-stamp.json}"
ROTATE_STATE="${PROPOLIS_CC_LOGROTATE_STATE:-/var/lib/propolis/logrotate.state}"
ROTATE_POLICY="${PROPOLIS_CC_LOGROTATE_POLICY:-/etc/logrotate.d/propolis-sensors}"
ROTATE_GUARD="${PROPOLIS_CC_LOGROTATE_GUARD:-/usr/local/sbin/propolis-logrotate-guard}"
WATCH_HOME="${PROPOLIS_CC_WATCH_HOME:-/var/lib/propolis-watch}"
WATCH_ACCOUNT="${PROPOLIS_CC_WATCH_ACCOUNT:-propolis-watch}"
BACKUP_STATUS="${PROPOLIS_CC_BACKUP_STATUS:-/var/lib/propolis/backup-status}"
ALERT_HOOK="${PROPOLIS_CC_ALERT_HOOK:-/usr/local/sbin/propolis-alert}"
STALE_HOURS="${PROPOLIS_CC_LOG_STALE_HOURS:-24}"
case "$STALE_HOURS" in '' | *[!0-9]*) STALE_HOURS=24 ;; esac
NOW="${PROPOLIS_CC_NOW:-$(date +%s)}"
EFFECTIVE_UID="${PROPOLIS_CC_EUID:-$(id -u)}"
IS_ROOT=0
if [ "$EFFECTIVE_UID" -eq 0 ]; then
    IS_ROOT=1
fi

# State-file staleness the daemon's rotation-stale alert uses
# (crates/propolis/src/ops_alert/conditions/sensor_log.rs STATE_STALE_AFTER).
ROTATE_STALE_SECS=$((3 * 3600))
# The daemon's backup-stale default (PROPOLIS_OPS_BACKUP_MAX_AGE_SECS, crates/propolis/src/
# ops_alert/config.rs).
BACKUP_STALE_SECS=$((36 * 3600))
DEFAULT_ROTATE_SIZE=$((100 * 1024 * 1024))
# What deploy/backup.sh keeps free on the backup volume: the daemon's low-disk default (crates/
# propolis/src/ops_alert/config.rs) and logrotate-guard.sh's reserve. backup_script_test.rs fails
# when backup.sh's copies of these drift, and config_check_test.rs holds this script's to backup.sh's.
DEFAULT_LOW_DISK_PCT=15
LOGROTATE_RESERVE_BYTES=536870912

# low_disk_pct FILE: the monitor's low-disk threshold as the daemon will read it from FILE. systemd
# strips whitespace around the key, the '=' and the value and the last assignment wins; the daemon
# then runs trim().parse::<u64>() (crates/propolis/src/ops_alert/config.rs, get_u64), which accepts
# a leading '+' and leading zeros, and refuses to start outside 1..=100. A value that is not a whole
# number in that range is one the daemon refuses to start on, so no alert runs on it; this returns
# the default 15 for it, the figure to size against while the operator fixes the file. Only the
# forms in fixtures/low_disk_table.in are held to systemd's reading. Forms this does not model and
# systemd reads differently: backslash escapes and line continuations inside a value, a ';' or '#'
# comment after a quoted value, and a line that is itself continued from the one above. The same
# function is in backup.sh (backup_script_test.rs and config_check_test.rs hold the two to one table).
low_disk_pct() {
    local v re='^\+?[0-9]+$'
    v="$(sed -n 's/^[[:space:]]*PROPOLIS_OPS_CAPACITY_FREE_PCT[[:space:]]*=//p' "$1" 2>/dev/null | tail -n 1 || true)"
    v="${v#"${v%%[![:space:]]*}"}"; v="${v%"${v##*[![:space:]]}"}"
    v="${v%\"}"; v="${v#\"}"; v="${v%\'}"; v="${v#\'}"
    v="${v#"${v%%[![:space:]]*}"}"; v="${v%"${v##*[![:space:]]}"}"
    if [[ "$v" =~ $re ]]; then
        v="${v#+}"
        # With the zeros gone a match starts at a non-zero digit (zero itself is left empty and
        # fails the pattern), so only the upper bound needs testing.
        v="${v#"${v%%[!0]*}"}"
        if [[ "$v" =~ ^[0-9]{1,3}$ ]] && [ "$v" -le 100 ]; then
            printf '%s' "$v"
            return 0
        fi
    fi
    printf '%s' "$DEFAULT_LOW_DISK_PCT"
}

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# ---- small helpers -------------------------------------------------------------------------

have() { command -v "$1" >/dev/null 2>&1; }

# ASCII-only copy of a value: anything outside space..~ becomes '?'.
clean() {
    local LC_ALL=C
    printf '%s' "${1//[^ -~]/?}"
}

trim() {
    local s="$1"
    s="${s#"${s%%[![:space:]]*}"}"
    s="${s%"${s##*[![:space:]]}"}"
    printf '%s' "$s"
}

human_bytes() {
    local b="$1" t
    if [ "$b" -ge 1073741824 ]; then
        t=$(((b * 10 + 536870912) / 1073741824))
        printf '%s%sG' $((t / 10)) "$([ $((t % 10)) -eq 0 ] || printf '.%s' $((t % 10)))"
    elif [ "$b" -ge 1048576 ]; then
        t=$(((b * 10 + 524288) / 1048576))
        if [ "$t" -ge 10240 ]; then
            # Just under 1 GiB rounds to 1024.0M; the next unit up reads better and is the same size.
            printf '1G'
        else
            printf '%s%sM' $((t / 10)) "$([ $((t % 10)) -eq 0 ] || printf '.%s' $((t % 10)))"
        fi
    elif [ "$b" -ge 1024 ]; then
        printf '%sK' $((b / 1024))
    else
        printf '%sB' "$b"
    fi
}

human_age() {
    local s="$1"
    if [ "$s" -lt 0 ]; then
        s=0
    fi
    if [ "$s" -ge 172800 ]; then
        printf '%sd' $((s / 86400))
    elif [ "$s" -ge 7200 ]; then
        printf '%sh' $((s / 3600))
    elif [ "$s" -ge 120 ]; then
        printf '%sm' $((s / 60))
    else
        printf '%ss' "$s"
    fi
}

# logrotate's `size` argument: an integer with an optional k, M or G suffix (powers of 1024),
# matching crates/propolis/src/ops_alert/conditions/sensor_log.rs parse_size. Prints nothing for
# anything else, including zero.
parse_size() {
    local arg="$1" digits mult=1
    case "$arg" in
        *[kK]) digits="${arg%?}"; mult=1024 ;;
        *[mM]) digits="${arg%?}"; mult=1048576 ;;
        *[gG]) digits="${arg%?}"; mult=1073741824 ;;
        *) digits="$arg" ;;
    esac
    case "$digits" in '' | *[!0-9]*) return 0 ;; esac
    if [ "$((10#$digits))" -gt 0 ]; then
        printf '%s' $((10#$digits * mult))
    fi
}

# ---- findings, limits, cells ---------------------------------------------------------------

F_LEVEL=()
F_SCOPE=()
F_MSG=()
F_FIX=()
F_KIND=()
F_ID=()
declare -A F_SEEN=()
LIMITED=()
declare -A L_SEEN=()
UNKNOWN_COUNT=0

# finding LEVEL SCOPE KEY MESSAGE [FIX [KIND]]: KEY de-duplicates (five sensor-cred rows share one
# unit, and one unit finding is enough). The part of KEY before its first ':' is the finding's id,
# unique per call site (the test suite enumerates the ids from this file and requires each to be
# exercised).
#
# FIX is printed as `fix:` when KIND is run (the default): it must be one or more complete shell
# commands, joined with && or ;, that work exactly as pasted by a non-root operator in bash, with
# sudo wherever root is needed and no prose or placeholders. Anything that is an instruction rather
# than a command (edit a file, install a firewall) is passed with KIND manual and printed as `do:`.
# Explanation always belongs in MESSAGE, never in a run line.
finding() {
    local level="$1" scope="$2" key="$3" msg="$4" fix="${5:-}" kind="${6:-run}"
    if [ -n "${F_SEEN["$key"]+x}" ]; then
        return 0
    fi
    F_SEEN["$key"]=1
    if [ -z "$fix" ]; then
        kind=""
    fi
    if [[ "$key" == danger:* ]]; then
        # An exposed non-sensor service is what the operator must read first.
        F_LEVEL=("$level" "${F_LEVEL[@]}")
        F_SCOPE=("$(clean "$scope")" "${F_SCOPE[@]}")
        F_MSG=("$(clean "$msg")" "${F_MSG[@]}")
        F_FIX=("$(clean "$fix")" "${F_FIX[@]}")
        F_KIND=("$kind" "${F_KIND[@]}")
        F_ID=("${key%%:*}" "${F_ID[@]}")
        return 0
    fi
    F_LEVEL+=("$level")
    F_SCOPE+=("$(clean "$scope")")
    F_MSG+=("$(clean "$msg")")
    F_FIX+=("$(clean "$fix")")
    F_KIND+=("$kind")
    F_ID+=("${key%%:*}")
}

# q VALUE: VALUE shell-quoted for a run line (a path with a space, or a quote, still pastes whole).
q() { printf '%q' "$1"; }

# The upgrade run, by absolute path so it works from any directory.
upgrade_fix() { printf 'sudo %s' "$(q "$SCRIPT_DIR/upgrade.sh")"; }

limit() {
    if [ -z "${L_SEEN["$1"]+x}" ]; then
        L_SEEN["$1"]=1
        LIMITED+=("$1")
    fi
}

ROW_COUNT=0
R_SENSOR=()
R_PROTO=()
R_ADDR=()
R_PORT=()
R_UNIT=()
declare -A CELL=()
COLUMNS=(unit listen firewall log intake events)

# setcell ROW COLUMN LEVEL TEXT
setcell() {
    CELL["$1:$2"]="$3|$(clean "$4")"
    if [ "$3" = unknown ]; then
        UNKNOWN_COUNT=$((UNKNOWN_COUNT + 1))
    fi
}
cell_level() { local v="${CELL["$1:$2"]:-skip|-}"; printf '%s' "${v%%|*}"; }
cell_text() { local v="${CELL["$1:$2"]:-skip|-}"; printf '%s' "${v#*|}"; }

G_ID=()
G_LEVEL=()
G_TEXT=()
# global ID LEVEL TEXT
global() {
    G_ID+=("$1")
    G_LEVEL+=("$2")
    G_TEXT+=("$(clean "$3")")
    if [ "$2" = unknown ]; then
        UNKNOWN_COUNT=$((UNKNOWN_COUNT + 1))
    fi
}

# ---- mapping from a sensor's reported name to its unit, binary, log and label --------------

unit_of() {
    case "$1" in
        vnc | mysql | mssql | postgresql | mongodb) printf 'sensor-cred' ;;
        *) printf 'sensor-%s' "$1" ;;
    esac
}

# The PROPOLIS_SENSOR_LOGS label deploy/propolis.env.example uses for each sensor.
label_of() {
    case "$1" in
        vnc) printf 'cred-vnc' ;;
        mysql) printf 'cred-mysql' ;;
        mssql) printf 'cred-mssql' ;;
        postgresql) printf 'cred-pg' ;;
        mongodb) printf 'cred-mongo' ;;
        *) printf '%s' "$1" ;;
    esac
}

# The path the sensor writes its log to: its *_LOG_PATH, else the compiled default. Prints nothing
# for sensor-catchall's compiled default, which is a relative path that the unit's sandbox makes
# unwritable (deploy/sensor.env.example), so there is no path to check.
log_path_of() {
    local sensor="$1" dir var value upper
    case "$sensor" in
        vnc | mysql | mssql | postgresql | mongodb)
            dir="$(read_env_var PROPOLIS_CRED_LOG_DIR)"
            printf '%s/%s.jsonl' "${dir:-/var/log/propolis/cred}" "$sensor"
            return 0
            ;;
    esac
    upper="${sensor^^}"
    var="PROPOLIS_${upper}_LOG_PATH"
    value="$(read_env_var "$var")"
    if [ -z "$value" ] && [ "$sensor" = catchall ]; then
        value="$(read_env_var CATCHALL_LOG_PATH)"
    fi
    if [ -n "$value" ]; then
        printf '%s' "$value"
    elif [ "$sensor" != catchall ]; then
        printf '/var/log/propolis/%s/events.jsonl' "$sensor"
    fi
}

# ---- environment: which env files exist and which can be read ------------------------------

ENV_FILES=("$ENV_DIR"/*.env)
UNREADABLE_ENV=()
for f in "${ENV_FILES[@]}"; do
    if [ ! -r "$f" ]; then
        UNREADABLE_ENV+=("$f")
    fi
done

if [ "${#UNREADABLE_ENV[@]}" -gt 0 ]; then
    limit "env files not readable as this user (${#UNREADABLE_ENV[@]} of ${#ENV_FILES[@]}): the listener inventory and every value in them is incomplete; run as root"
fi
if [ "$IS_ROOT" -eq 0 ]; then
    limit "not root: socket owners, ufw/nft rules, /var/log/propolis files and the database URL may be unreadable"
fi

# ---- systemd -------------------------------------------------------------------------------

declare -A U_ENABLED=()
declare -A U_ACTIVE=()
SYSTEMCTL=1
if ! have systemctl; then
    SYSTEMCTL=0
    limit "systemctl not found: unit and timer state unknown"
fi

# The first line systemctl prints for a query. is-enabled and is-active exit non-zero for the very
# states being asked about (disabled, inactive), so the exit status carries nothing here.
sysq() {
    local out
    out="$(systemctl "$@" 2>/dev/null || true)"
    printf '%s' "${out%%$'\n'*}"
}

probe_unit() {
    local u="$1" e a
    if [ -n "${U_ACTIVE["$u"]+x}" ]; then
        return 0
    fi
    if [ "$SYSTEMCTL" -eq 0 ]; then
        U_ENABLED["$u"]=unavailable
        U_ACTIVE["$u"]=unavailable
        return 0
    fi
    e="$(sysq is-enabled "$u.service")"
    a="$(sysq is-active "$u.service")"
    # systemd 25x prints "not-found" for a unit with no file; older releases print nothing.
    if [ "$e" = not-found ]; then
        e=""
    fi
    U_ENABLED["$u"]="$e"
    U_ACTIVE["$u"]="${a:-inactive}"
}

unit_is_enabled() {
    case "${U_ENABLED["$1"]}" in
        enabled | enabled-runtime | alias | static | indirect | generated | linked | linked-runtime) return 0 ;;
        *) return 1 ;;
    esac
}

# ---- sockets -------------------------------------------------------------------------------

declare -A SS_OUT=()
SS_OK=1
if have ss; then
    SS_OUT[tcp]="$(ss -H -ltnp 2>/dev/null)" || SS_OK=0
    SS_OUT[udp]="$(ss -H -lunp 2>/dev/null)" || SS_OK=0
else
    SS_OK=0
fi
if [ "$SS_OK" -eq 0 ]; then
    limit "ss unavailable or failed: whether each port is bound, and by whom, is unknown"
fi

host_of() {
    local a="$1"
    a="${a%:*}"
    a="${a#[}"
    a="${a%]}"
    a="${a%%\%*}"
    printf '%s' "$a"
}

is_wildcard() {
    case "$1" in '' | '*' | 0.0.0.0 | '::') return 0 ;; *) return 1 ;; esac
}

is_loopback() {
    case "$1" in 127.* | '::1') return 0 ;; *) return 1 ;; esac
}

# The kernel truncates a process name (comm) to 15 characters; the longest sensor binary name,
# sensor-catchall, is exactly 15, so ss shows every sensor's name whole and equality is exact.
name_matches() {
    [ "$1" = "$2" ]
}

# listen_probe PROTO PORT BIND EXPECTED-BINARY: sets LISTEN_STATE (ours | foreign | ownerless |
# none | unavailable), LISTEN_NAMES (the foreign process names, comma separated) and
# LISTEN_EXPOSED (1 when a socket not owned by the sensor is bound to a non-loopback address).
# Exposure is judged from where the other socket is actually bound, not from the sensor's
# configured address: a database on 127.0.0.1:5432 blocks a sensor on 0.0.0.0:5432 but is not
# reachable from the network.
listen_probe() {
    local proto="$1" port="$2" bind="$3" expected="$4"
    local line state rq sq laddr peer rest lhost chost re name ours=0 foreign="" ownerless=0
    local line_foreign
    LISTEN_STATE=none
    LISTEN_NAMES=""
    LISTEN_EXPOSED=0
    if [ "$SS_OK" -eq 0 ]; then
        LISTEN_STATE=unavailable
        return 0
    fi
    chost="$(host_of "$bind")"
    re='\("([^"]*)",pid='
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        state="" rq="" sq="" laddr="" peer="" rest=""
        # shellcheck disable=SC2034 # rq, sq and peer only keep the ss columns aligned so laddr lands in the right field
        read -r state rq sq laddr peer rest <<<"$line" || true
        case "$laddr" in *:*) ;; *) continue ;; esac
        if [ "${laddr##*:}" != "$port" ]; then
            continue
        fi
        lhost="$(host_of "$laddr")"
        if ! is_wildcard "$lhost" && ! is_wildcard "$chost" && [ "$lhost" != "$chost" ]; then
            continue
        fi
        if [[ "$rest" != *'users:'* ]]; then
            ownerless=1
            is_loopback "$lhost" || LISTEN_EXPOSED=1
            continue
        fi
        line_foreign=0
        while [[ "$rest" =~ $re ]]; do
            name="${BASH_REMATCH[1]}"
            rest="${rest#*"${BASH_REMATCH[0]}"}"
            if name_matches "$name" "$expected"; then
                ours=1
            else
                line_foreign=1
                if [[ ",$foreign," != *",$name,"* ]]; then
                    foreign="${foreign:+$foreign,}$name"
                fi
            fi
        done
        if [ "$line_foreign" -eq 1 ] && ! is_loopback "$lhost"; then
            LISTEN_EXPOSED=1
        fi
    done <<<"${SS_OUT[$proto]}"
    if [ "$ours" -eq 1 ]; then
        LISTEN_STATE=ours
    elif [ -n "$foreign" ]; then
        LISTEN_STATE=foreign
        LISTEN_NAMES="$foreign"
    elif [ "$ownerless" -eq 1 ]; then
        LISTEN_STATE=ownerless
    fi
}

# ---- firewall ------------------------------------------------------------------------------

FW_KIND=none
FW_NOTE=""
FW_ALLOW_ALL=0
FW_SPECS=()

# add_portspec SPEC SOURCE: SPEC is `N`, `N/proto`, `A:B/proto`, `A-B/proto` or `A,B/proto`.
# SOURCE is `any` or `limited`. Each range is stored as proto:lo:hi:source.
add_portspec() {
    local spec="$1" src="${2:-any}" proto=any body list item lo hi
    case "$spec" in
        */*) proto="${spec##*/}"; body="${spec%/*}" ;;
        *) body="$spec" ;;
    esac
    case "$proto" in tcp | udp | any) ;; *) return 0 ;; esac
    IFS=',' read -r -a list <<<"$body" || true
    for item in "${list[@]}"; do
        case "$item" in
            *[:-]*) lo="${item%%[:-]*}"; hi="${item##*[:-]}" ;;
            *) lo="$item"; hi="$item" ;;
        esac
        case "$lo$hi" in '' | *[!0-9]*) continue ;; esac
        FW_SPECS+=("$proto:$lo:$hi:$src")
    done
}

detect_ufw() {
    local out line re default
    have ufw || return 1
    out="$(ufw status verbose 2>&1)" || true
    case "$out" in
        *'Status: active'*) ;;
        *'Status: inactive'*) return 1 ;;
        *)
            FW_NOTE="${FW_NOTE:+$FW_NOTE; }ufw is installed but its status is unreadable (run as root)"
            return 1
            ;;
    esac
    re='^Default:[[:space:]]+([a-z]+)[[:space:]]+\(incoming\)'
    while IFS= read -r line; do
        if [[ "$line" =~ $re ]]; then
            default="${BASH_REMATCH[1]}"
            if [ "$default" = allow ]; then
                FW_ALLOW_ALL=1
            fi
        fi
    done <<<"$out"
    re='^([0-9][0-9,:/a-z-]*)([[:space:]]+\(v6\))?[[:space:]]+(ALLOW|LIMIT)([[:space:]]+IN)?[[:space:]]+(.*)$'
    while IFS= read -r line; do
        if [[ "$line" == *' OUT '* ]]; then
            continue
        fi
        if [[ "$line" =~ $re ]]; then
            if [[ "${BASH_REMATCH[5]}" == Anywhere* ]]; then
                add_portspec "${BASH_REMATCH[1]}" any
            else
                add_portspec "${BASH_REMATCH[1]}" limited
            fi
        fi
    done <<<"$out"
    FW_KIND=ufw
    return 0
}

detect_firewalld() {
    local state zones zone info line key val tok svc ports
    have firewall-cmd || return 1
    state="$(firewall-cmd --state 2>/dev/null)" || state=""
    if [ "$state" != running ]; then
        return 1
    fi
    zones="$(firewall-cmd --get-active-zones 2>/dev/null | grep -E '^[^[:space:]]' || true)"
    while IFS= read -r zone; do
        [ -n "$zone" ] || continue
        info="$(firewall-cmd --zone="$zone" --list-all 2>/dev/null)" || info=""
        while IFS= read -r line; do
            line="$(trim "$line")"
            key="${line%%:*}"
            val="$(trim "${line#*:}")"
            case "$key" in
                ports)
                    for tok in $val; do
                        add_portspec "$tok" any
                    done
                    ;;
                services)
                    for svc in $val; do
                        ports="$(firewall-cmd --permanent --service="$svc" --get-ports 2>/dev/null)" || ports=""
                        for tok in $ports; do
                            add_portspec "$tok" any
                        done
                    done
                    ;;
                target)
                    if [ "$val" = ACCEPT ]; then
                        FW_ALLOW_ALL=1
                    fi
                    ;;
            esac
        done <<<"$info"
    done <<<"$zones"
    FW_KIND=firewalld
    return 0
}

detect_nft() {
    local out line in_input=0 found=0 policy_accept=0 policy_drop=0 has_drop=0 re items proto src
    have nft || return 1
    out="$(nft list ruleset 2>&1)" || {
        FW_NOTE="${FW_NOTE:+$FW_NOTE; }nft is installed but its ruleset is unreadable (run as root)"
        return 1
    }
    re='dport[[:space:]]+(\{[^}]*\}|[0-9]+(-[0-9]+)?)'
    while IFS= read -r line; do
        case "$line" in *'chain '*'{'*) in_input=0 ;; esac
        if [[ "$line" == *'hook input'* ]]; then
            in_input=1
            found=1
            if [[ "$line" == *'policy accept'* ]]; then
                policy_accept=1
            elif [[ "$line" == *'policy drop'* ]]; then
                policy_drop=1
            fi
            continue
        fi
        if [ "$in_input" -eq 0 ]; then
            continue
        fi
        if [[ "$line" == *drop* || "$line" == *reject* ]]; then
            has_drop=1
        fi
        if [[ "$line" == *accept* && "$line" =~ $re ]]; then
            items="${BASH_REMATCH[1]}"
            items="${items//[\{\} ]/}"
            proto=any
            if [[ "$line" =~ (tcp|udp)[[:space:]]+dport ]]; then
                proto="${BASH_REMATCH[1]}"
            fi
            src=any
            if [[ "$line" == *saddr* ]]; then
                src=limited
            fi
            add_portspec "$items/$proto" "$src"
        fi
    done <<<"$out"
    if [ "$found" -eq 0 ]; then
        return 1
    fi
    if [ "$policy_accept" -eq 1 ] && [ "$policy_drop" -eq 0 ] && [ "$has_drop" -eq 0 ]; then
        FW_ALLOW_ALL=1
    fi
    FW_KIND=nftables
    return 0
}

detect_firewall() {
    if detect_ufw; then return 0; fi
    if detect_firewalld; then return 0; fi
    if detect_nft; then return 0; fi
    if [ -n "$FW_NOTE" ]; then
        FW_KIND=unknown
        limit "firewall rules unreadable: $FW_NOTE"
    elif ! have ufw && ! have firewall-cmd && ! have nft; then
        FW_NOTE="no firewall tool found (ufw, firewall-cmd, nft)"
    else
        FW_NOTE="no active ufw, firewalld or nftables input rules"
    fi
}

# fw_state PROTO PORT: sets FW_STATE (open | limited | closed | none | unknown).
fw_state() {
    local proto="$1" port="$2" spec p lo hi src seen_limited=0
    case "$FW_KIND" in
        none) FW_STATE=none; return 0 ;;
        unknown) FW_STATE=unknown; return 0 ;;
    esac
    if [ "$FW_ALLOW_ALL" -eq 1 ]; then
        FW_STATE=open
        return 0
    fi
    for spec in "${FW_SPECS[@]}"; do
        IFS=':' read -r p lo hi src <<<"$spec"
        if [ "$p" != any ] && [ "$p" != "$proto" ]; then
            continue
        fi
        if [ "$port" -ge "$lo" ] && [ "$port" -le "$hi" ]; then
            if [ "$src" = any ]; then
                FW_STATE=open
                return 0
            fi
            seen_limited=1
        fi
    done
    if [ "$seen_limited" -eq 1 ]; then
        FW_STATE=limited
    else
        FW_STATE=closed
    fi
}

# The firewall fix is a command only for the two firewalls with a one-line rule command; for raw
# nftables (rules live in the operator's own ruleset file) it is an instruction.
fw_fix_kind() {
    case "$FW_KIND" in
        ufw | firewalld) printf 'run' ;;
        *) printf 'manual' ;;
    esac
}

fw_open_fix() {
    local proto="$1" port="$2"
    case "$FW_KIND" in
        ufw) printf 'sudo ufw allow %s/%s' "$port" "$proto" ;;
        firewalld) printf 'sudo firewall-cmd --permanent --add-port=%s/%s && sudo firewall-cmd --reload' "$port" "$proto" ;;
        *) printf 'add a rule accepting %s dport %s to your nftables input chain' "$proto" "$port" ;;
    esac
}

fw_close_fix() {
    local proto="$1" port="$2"
    case "$FW_KIND" in
        ufw) printf 'sudo ufw delete allow %s/%s' "$port" "$proto" ;;
        firewalld) printf 'sudo firewall-cmd --permanent --remove-port=%s/%s && sudo firewall-cmd --reload' "$port" "$proto" ;;
        *) printf 'remove the rule accepting %s dport %s from your nftables input chain' "$proto" "$port" ;;
    esac
}

# ledger_query_fix SENSOR: the newest event for one sensor, by running this script's own
# --newest-event mode as root. The operator's shell has no DATABASE_URL (it is in a root-only env
# file), and passing it to psql would put the password on psql's argv; the mode reads it itself and
# hands it to psql through PG* variables, like the report's own ledger query.
ledger_query_fix() {
    local sensor="$1" envarg=""
    if [ "$ENV_DIR" != /etc/propolis ]; then
        envarg=" --env-dir $(q "$ENV_DIR")"
    fi
    printf 'sudo %s%s --newest-event %s' "$(q "$SCRIPT_DIR/config-check.sh")" "$envarg" "$(q "$sensor")"
}

# ---- PROPOLIS_SENSOR_LOGS ------------------------------------------------------------------

INTAKE_VAR=""
INTAKE_FILE=""
INTAKE_RAW=""
INTAKE_STATE=missing # missing | unreadable | present
IN_LABEL=()
IN_PATH=()
IN_BAD=()
IN_BAD_WHY=()

load_intake() {
    local f v
    for f in "$ENV_DIR/propolis.env:PROPOLIS_SENSOR_LOGS" "$ENV_DIR/shipper.env:PROPOLIS_SHIPPER_SENSOR_LOGS"; do
        local file="${f%%:*}" var="${f##*:}"
        if [ -e "$file" ] && [ ! -r "$file" ]; then
            INTAKE_STATE=unreadable
            continue
        fi
        [ -r "$file" ] || continue
        v="$(read_env_var_in "$var" "$file")"
        if [ -n "$v" ]; then
            INTAKE_VAR="$var"
            INTAKE_FILE="$file"
            INTAKE_RAW="$v"
            INTAKE_STATE=present
            return 0
        fi
    done
}

# The daemon's grammar (crates/log-tailer/src/sensor_logs.rs parse_sensor_logs): comma separated,
# each entry trimmed, blank entries skipped, split on the FIRST colon, both halves non-empty. One
# bad entry makes the daemon refuse to start.
parse_intake() {
    local parts entry name path why
    IFS=',' read -r -a parts <<<"$INTAKE_RAW" || true
    for entry in "${parts[@]}"; do
        entry="$(trim "$entry")"
        [ -n "$entry" ] || continue
        why=""
        case "$entry" in
            *:*)
                name="${entry%%:*}"
                path="${entry#*:}"
                if [ -z "$name" ]; then
                    why="empty label"
                elif [ -z "$path" ]; then
                    why="label with no path"
                fi
                ;;
            *)
                name=""
                path=""
                why="no ':' separator"
                ;;
        esac
        if [ -n "$why" ]; then
            IN_BAD+=("$entry")
            IN_BAD_WHY+=("$why")
        else
            IN_LABEL+=("$name")
            IN_PATH+=("$path")
        fi
    done
}

# The most likely intended `label:path` for a malformed entry, or nothing.
suggest_entry() {
    local entry="$1" why="$2" i sep rest
    case "$why" in
        "no ':' separator")
            for sep in ';' '=' '|' ' ' ','; do
                case "$entry" in
                    *"$sep"/*)
                        printf '%s:%s' "${entry%%"$sep"*}" "/${entry#*"$sep"/}"
                        return 0
                        ;;
                esac
            done
            ;;
        "label with no path")
            for ((i = 0; i < ROW_COUNT; i++)); do
                if [ "$(label_of "${R_SENSOR[$i]}")" = "${entry%%:*}" ] && [ -n "${R_LOGPATH[$i]}" ]; then
                    printf '%s:%s' "${entry%%:*}" "${R_LOGPATH[$i]}"
                    return 0
                fi
            done
            ;;
        "empty label")
            rest="${entry#:}"
            for ((i = 0; i < ROW_COUNT; i++)); do
                if [ "${R_LOGPATH[$i]}" = "$rest" ]; then
                    printf '%s:%s' "$(label_of "${R_SENSOR[$i]}")" "$rest"
                    return 0
                fi
            done
            ;;
    esac
}

# ---- derive the listener inventory ---------------------------------------------------------

R_LOGPATH=()
R_BADBIND=()
R_VAR=()

while IFS=$'\t' read -r s_name s_proto s_port s_addr s_var; do
    [ -n "$s_name" ] || continue
    R_SENSOR+=("$(clean "$s_name")")
    R_PROTO+=("$s_proto")
    R_ADDR+=("$(clean "$s_addr")")
    R_PORT+=("$s_port")
    R_VAR+=("$s_var")
    R_UNIT+=("$(unit_of "$s_name")")
    R_LOGPATH+=("$(clean "$(log_path_of "$s_name")")")
    bad=0
    case "$s_port" in '' | *[!0-9]*) bad=1 ;; esac
    if [ "$bad" -eq 0 ] && { [ "$s_port" -lt 1 ] || [ "$s_port" -gt 65535 ]; }; then
        bad=1
    fi
    R_BADBIND+=("$bad")
    ROW_COUNT=$((ROW_COUNT + 1))
done < <(derive_listeners)

load_intake
if [ "$INTAKE_STATE" = present ]; then
    parse_intake
fi

# ---- events (optional) ---------------------------------------------------------------------

declare -A EV_AGE=()
EV_STATE=skip # skip | ok
EV_REASON=""

# Splits a postgres:// URL into libpq environment variables, so the password never appears on a
# command line (argv is world-readable in /proc). Prints nothing and returns 1 on a URL it does
# not understand.
pg_urldecode() {
    local s="$1"
    s="${s//\\/\\\\}"
    printf '%b' "${s//%/\\x}"
}

# ledger_psql SQL: runs one read-only statement against the ledger with psql's unaligned,
# tuples-only output on stdout. The connection comes from DATABASE_URL in propolis.env and reaches
# psql only through PG* variables. Returns 10 (env file unreadable), 11 (no DATABASE_URL), 12 (no
# psql) or 13 (not a postgres:// URL) without running anything; otherwise psql's own status.
ledger_psql() {
    local sql="$1" url rest query db auth hostport user pass host port q kv key val
    if [ -e "$ENV_DIR/propolis.env" ] && [ ! -r "$ENV_DIR/propolis.env" ]; then
        return 10
    fi
    url="$(read_env_var_in DATABASE_URL "$ENV_DIR/propolis.env")"
    if [ -z "$url" ]; then
        return 11
    fi
    if ! have psql; then
        return 12
    fi
    case "$url" in
        postgres://* | postgresql://*) rest="${url#*://}" ;;
        *) return 13 ;;
    esac
    query=""
    case "$rest" in *\?*) query="${rest#*\?}"; rest="${rest%%\?*}" ;; esac
    db=""
    case "$rest" in */*) db="${rest#*/}"; rest="${rest%%/*}" ;; esac
    auth=""
    hostport="$rest"
    case "$rest" in *@*) auth="${rest%@*}"; hostport="${rest##*@}" ;; esac
    user="${auth%%:*}"
    pass=""
    case "$auth" in *:*) pass="${auth#*:}" ;; esac
    host="$hostport"
    port=""
    case "$hostport" in
        \[*\]*) host="${hostport%%]*}"; host="${host#[}"; q="${hostport#*]}"; port="${q#:}" ;;
        *:*) host="${hostport%%:*}"; port="${hostport##*:}" ;;
    esac
    # A Unix socket directory in the host position is percent-encoded (postgres://u@%2Frun%2F
    # postgresql/db), which is how the daemon's parser reads it; undecoded, psql looked the
    # literal text up as a host name.
    host="$(pg_urldecode "$host")"
    local sslmode=""
    IFS='&' read -r -a kvs <<<"$query" || true
    for kv in "${kvs[@]}"; do
        key="${kv%%=*}"
        val="${kv#*=}"
        case "$key" in
            host) host="$(pg_urldecode "$val")" ;;
            port) port="$val" ;;
            sslmode) sslmode="$val" ;;
        esac
    done
    (
        PGUSER="$(pg_urldecode "$user")"
        PGPASSWORD="$(pg_urldecode "$pass")"
        PGDATABASE="$(pg_urldecode "$db")"
        export PGUSER PGPASSWORD PGDATABASE
        export PGHOST="$host" PGCONNECT_TIMEOUT=5 PGAPPNAME=propolis-config-check
        export PGOPTIONS='-c statement_timeout=3000 -c default_transaction_read_only=on'
        if [ -n "$port" ]; then export PGPORT="$port"; fi
        if [ -n "$sslmode" ]; then export PGSSLMODE="$sslmode"; fi
        if have timeout; then
            exec timeout 10 psql -X -A -t -F '|' -c "$sql"
        else
            exec psql -X -A -t -F '|' -c "$sql"
        fi
    )
}

run_events() {
    local out rc=0 key val
    if [ "$NO_EVENTS" -eq 1 ]; then
        EV_REASON="disabled by --no-events"
        return 0
    fi
    out="$TMP_DIR/events.out"
    ledger_psql "SELECT sensor, (extract(epoch FROM now() - max(observed_at)))::bigint FROM event WHERE observed_at > now() - interval '7 days' GROUP BY sensor" >"$out" 2>/dev/null || rc=$?
    case "$rc" in
        0)
            EV_STATE=ok
            while IFS='|' read -r key val; do
                case "$val" in '' | *[!0-9]*) continue ;; esac
                [ -n "$key" ] || continue
                EV_AGE["$key"]="$val"
            done <"$out"
            ;;
        10)
            EV_REASON="$ENV_DIR/propolis.env not readable"
            limit "ledger query skipped: $EV_REASON (run as root)"
            ;;
        11) EV_REASON="no DATABASE_URL in $ENV_DIR/propolis.env" ;;
        12)
            EV_REASON="psql not installed"
            limit "ledger query skipped: psql not installed"
            ;;
        13) EV_REASON="DATABASE_URL is not a postgres:// URL" ;;
        *)
            EV_REASON="ledger query failed or timed out"
            limit "ledger query skipped: the database could not be queried read-only within its timeout"
            ;;
    esac
}

# Whether the role the daemon connects as can do more to the ledger than append to it. The
# append-only control is a revoke, which does not bind the table's owner: a daemon connected as
# the role that ran the migrations can grant itself UPDATE and DELETE back or disable the chain
# trigger (docs/operations/database-roles.md). A role that owns the database the table is in, or
# may create objects in its schema, is confined by nothing on the table either: that is what a
# database restored for the wrong owner leaves. One row comes back,
# role|controls|privileges|owns_database|can_create: controls is t when the role owns `event` or
# is a superuser, privileges lists what it holds beyond SELECT and INSERT, owns_database is t when
# it owns the database and can_create when it may create in the schema `event` is in. Asked as the
# daemon's own role, read-only, through the same connection path as the events query; skipped
# wherever that query could not run, which is already reported.
check_ledger_role() {
    local out role="" controls="" privs="" owns_db="" can_create="" extra="" flag what=""
    if [ "$EV_STATE" != ok ]; then
        return 0
    fi
    out="$TMP_DIR/ledger-role.out"
    ledger_psql "SELECT current_user, (SELECT rolsuper FROM pg_roles WHERE rolname = current_user) OR pg_has_role(current_user, c.relowner, 'USAGE'), concat_ws(' ', CASE WHEN has_table_privilege(c.oid, 'UPDATE') THEN 'UPDATE' END, CASE WHEN has_table_privilege(c.oid, 'DELETE') THEN 'DELETE' END, CASE WHEN has_table_privilege(c.oid, 'TRUNCATE') THEN 'TRUNCATE' END, CASE WHEN has_table_privilege(c.oid, 'TRIGGER') THEN 'TRIGGER' END), (SELECT pg_has_role(current_user, d.datdba, 'USAGE') FROM pg_database d WHERE d.datname = current_database()), has_schema_privilege(c.relnamespace, 'CREATE') FROM pg_class c WHERE c.oid = to_regclass('event')" >"$out" 2>/dev/null || return 0
    # The last name takes whatever is left of the line, so one more name than the query has
    # columns keeps a column this function does not know out of the ones it reads.
    IFS='|' read -r role controls privs owns_db can_create extra <"$out" || true
    # Each column has a closed vocabulary: three booleans as psql prints them, and a list that can
    # only be capitals and spaces. A row that is anything else (no row, fewer columns, more, other
    # text) is not this query's answer, and nothing is claimed from it either way.
    for flag in "$controls" "$owns_db" "$can_create"; do
        case "$flag" in t | f) ;; *) return 0 ;; esac
    done
    case "$privs" in *[!A-Z\ ]*) return 0 ;; esac
    if [ -n "$extra" ]; then
        return 0
    fi
    if [ "$controls" = t ]; then
        finding warn "ledger" "ledger-owner" "the daemon connects to the database as role $role, which owns the event table (or is a superuser): the ledger's append-only revoke does not bind an owner, so this role can grant itself UPDATE and DELETE or disable the chain trigger" \
            "split the database roles so an owner role migrates and the daemon's role only appends: docs/operations/database-roles.md" manual
        return 0
    fi
    if [ "$owns_db" = t ]; then
        what="owns the database: it can put a schema of its own ahead of the ledger's in every session's search path, the owner role's migrations included"
    elif [ "$can_create" = t ]; then
        what="may create objects in the ledger's schema: it can plant functions and tables there for the owner role's migrations to call or adopt"
    fi
    if [ -n "$what" ]; then
        finding warn "ledger" "ledger-database" "the daemon's database role $role does not own the event table but $what" \
            "stop propolis, give the database and its schema back to the owner role (propolis migrate --init-roles) and run propolis-migrate: docs/operations/database-roles.md" manual
    fi
    if [ -n "$privs" ]; then
        finding warn "ledger" "ledger-grants" "the daemon's database role $role holds $privs on the event table; it needs only SELECT and INSERT" \
            "sudo propolis-migrate"
    fi
}

# --newest-event SENSOR: prints when the ledger last received an event from SENSOR (any age) and
# exits. Read-only, through the same connection path as the report; the target of the events
# findings' fix line.
newest_event() {
    local sensor="$1" rc=0 out
    out="$(ledger_psql "SELECT max(observed_at) FROM event WHERE sensor = '$sensor'")" || rc=$?
    case "$rc" in
        0) printf 'sensor %s: newest event %s\n' "$sensor" "${out:-none in the ledger}" ;;
        10) echo "error: $ENV_DIR/propolis.env is not readable (run as root)" >&2 ;;
        11) echo "error: no DATABASE_URL in $ENV_DIR/propolis.env" >&2 ;;
        12) echo "error: psql is not installed" >&2 ;;
        13) echo "error: DATABASE_URL is not a postgres:// URL" >&2 ;;
        *) echo "error: the ledger query failed or timed out" >&2 ;;
    esac
    return "$rc"
}

if [ -n "$NEWEST_EVENT" ]; then
    newest_event "$NEWEST_EVENT" || exit 1
    exit 0
fi

# ---- per-listener checks -------------------------------------------------------------------

ROTATE_SIZE="$DEFAULT_ROTATE_SIZE"
ROTATE_SIZE_NOTE="assumed ${DEFAULT_ROTATE_SIZE} (policy not readable)"
load_rotate_size() {
    local line first rest size
    if [ -r "$ROTATE_POLICY" ]; then
        while IFS= read -r line; do
            read -r first rest _ <<<"$line" || true
            if [ "$first" = size ]; then
                size="$(parse_size "$rest")"
                if [ -n "$size" ]; then
                    ROTATE_SIZE="$size"
                    ROTATE_SIZE_NOTE="size $rest from $ROTATE_POLICY"
                    return 0
                fi
            fi
        done <"$ROTATE_POLICY"
    fi
}

check_listener() {
    local i="$1" sensor proto addr port unit expected scope
    sensor="${R_SENSOR[$i]}" proto="${R_PROTO[$i]}" addr="${R_ADDR[$i]}" port="${R_PORT[$i]}"
    unit="${R_UNIT[$i]}" expected="${R_UNIT[$i]}"
    scope="$sensor/$proto"

    if [ "${R_BADBIND[$i]}" -eq 1 ]; then
        for c in "${COLUMNS[@]}"; do setcell "$i" "$c" skip "-"; done
        setcell "$i" listen fail "bad bind"
        finding fail "$scope" "badbind:${R_VAR[$i]}:$addr" \
            "${R_VAR[$i]}=$addr has no usable port, so $unit refuses to start" \
            "edit ${R_VAR[$i]} in $ENV_DIR/*.env to ip:port (1-65535), then run: sudo systemctl restart $unit.service" manual
        return 0
    fi

    # 1. unit
    probe_unit "$unit"
    local e="${U_ENABLED["$unit"]}" a="${U_ACTIVE["$unit"]}" unit_down=0 unit_known=1
    local ufile="$REPO_DIR/deploy/$unit.service"
    if [ "$a" = unavailable ]; then
        unit_known=0
        setcell "$i" unit unknown "?"
    elif [ -z "$e" ]; then
        unit_down=1
        setcell "$i" unit fail "not installed"
        finding fail "$unit" "unit-missing:$unit" "$unit.service is not installed but $scope is configured (${R_VAR[$i]})" \
            "sudo install -m 0644 $(q "$ufile") /etc/systemd/system/$unit.service && sudo systemctl daemon-reload && sudo systemctl enable --now $unit.service"
    elif [ "$e" = masked ]; then
        unit_down=1
        setcell "$i" unit fail "masked"
        finding fail "$unit" "unit-masked:$unit" "$unit.service is masked" \
            "sudo systemctl unmask $unit.service && sudo systemctl enable --now $unit.service"
    elif [ "$a" = active ]; then
        if unit_is_enabled "$unit"; then
            setcell "$i" unit ok "active"
        else
            setcell "$i" unit warn "active, not enabled"
            finding warn "$unit" "unit-notenabled:$unit" "$unit.service is running but not enabled, so it will not start after a reboot" \
                "sudo systemctl enable $unit.service"
        fi
    else
        unit_down=1
        if unit_is_enabled "$unit"; then
            setcell "$i" unit fail "$a"
            finding fail "$unit" "unit-down:$unit" "$unit.service is enabled but $a: read its log, fix what it reports, then run: sudo systemctl restart $unit.service" \
                "sudo journalctl -u $unit.service -n 50 --no-pager"
        else
            setcell "$i" unit fail "not enabled ($a)"
            finding fail "$unit" "unit-disabled:$unit" "$unit.service is configured (${R_VAR[$i]}) but not enabled and $a" \
                "sudo systemctl enable --now $unit.service"
        fi
    fi

    # 2. listening
    local listen_ok=0 foreign=0
    listen_probe "$proto" "$port" "$addr" "$expected"
    case "$LISTEN_STATE" in
        unavailable) setcell "$i" listen unknown "?" ;;
        ours)
            listen_ok=1
            setcell "$i" listen ok "sensor"
            ;;
        foreign)
            foreign=1
            setcell "$i" listen fail "OTHER:$LISTEN_NAMES"
            if [ "$LISTEN_EXPOSED" -eq 1 ]; then
                finding fail "$scope" "listen-foreign:$proto:$port" \
                    "$proto/$port is held by another process ($LISTEN_NAMES), not $expected: $unit cannot bind it, so $scope is not being collected. Stop that process or move it off $proto/$port (a database belongs on 127.0.0.1), then run: sudo systemctl restart $unit.service" \
                    "sudo ss -$([ "$proto" = udp ] && echo lunp || echo ltnp) 'sport = :$port'"
            else
                finding fail "$scope" "listen-loopback:$proto:$port" \
                    "$proto/$port is held on loopback only by another process ($LISTEN_NAMES), so it is not reachable from the network, but $unit cannot bind ${addr} over it and $scope is not being collected" \
                    "keep that process on loopback and give the sensor this host's network address instead (a specific address can share the port with a loopback listener): set ${R_VAR[$i]}=<this host's address>:$port in $ENV_DIR/*.env, then run: sudo systemctl restart $unit.service" manual
            fi
            ;;
        ownerless)
            if [ "$unit_known" -eq 1 ] && [ "$a" != active ]; then
                foreign=1
                setcell "$i" listen fail "OTHER:owner unknown"
                finding fail "$scope" "listen-ownerless:$proto:$port" \
                    "$proto/$port is bound by a process that is not $expected ($unit is not running); its name is hidden without root. Name it with the command below, stop it or move it off $proto/$port, then run: sudo systemctl restart $unit.service" \
                    "sudo ss -$([ "$proto" = udp ] && echo lunp || echo ltnp) 'sport = :$port'"
            else
                setcell "$i" listen unknown "bound, owner unknown"
                limit "socket owners hidden: ports show 'bound, owner unknown (run as root to name it)'"
            fi
            ;;
        none)
            setcell "$i" listen fail "nothing listening"
            if [ "$unit_down" -eq 0 ]; then
                finding fail "$scope" "listen-none:$proto:$port" \
                    "nothing is listening on $proto/$port although $unit is active (the bind failed and the sensor skipped it, or it is bound to another address)" \
                    "sudo journalctl -u $unit.service -n 50 --no-pager | grep -i bind"
            fi
            ;;
    esac

    # 3. firewall
    local chost
    chost="$(host_of "$addr")"
    if is_loopback "$chost"; then
        setcell "$i" firewall ok "loopback"
    else
        fw_state "$proto" "$port"
        case "$FW_STATE" in
            unknown) setcell "$i" firewall unknown "?" ;;
            none) setcell "$i" firewall ok "none detected" ;;
            open) setcell "$i" firewall ok "open" ;;
            limited) setcell "$i" firewall ok "open (limited)" ;;
            closed)
                if [ "$listen_ok" -eq 1 ]; then
                    setcell "$i" firewall warn "closed"
                    finding warn "$scope" "fw:$proto:$port" \
                        "$proto/$port is served by $expected but the $FW_KIND firewall does not allow it, so nothing reaches this sensor" \
                        "$(fw_open_fix "$proto" "$port")" "$(fw_fix_kind)"
                else
                    setcell "$i" firewall ok "closed"
                fi
                ;;
        esac
        if [ "$foreign" -eq 1 ] && [ "$LISTEN_EXPOSED" -eq 1 ] && [ "$FW_STATE" = open ]; then
            setcell "$i" firewall fail "OPEN to a non-sensor"
            finding fail "$scope" "danger:$proto:$port" \
                "DANGEROUS: $proto/$port is open in the $FW_KIND firewall and bound by a process that is not $expected${LISTEN_NAMES:+ ($LISTEN_NAMES)}: a real service is exposed to the internet through a honeypot port. Close the port with the line below, or stop/rebind that service to 127.0.0.1 and then run: sudo systemctl restart $unit.service" \
                "$(fw_close_fix "$proto" "$port")" "$(fw_fix_kind)"
        elif [ "$foreign" -eq 1 ] && [ "$LISTEN_EXPOSED" -eq 1 ] && [ "$FW_STATE" = none ]; then
            finding warn "$scope" "nofw:$proto:$port" \
                "no host firewall was detected and $proto/$port is held by a non-sensor process: it is reachable from anywhere the network allows" \
                "install and enable a host firewall, or move that service to 127.0.0.1" manual
        fi
    fi

    # 4. log
    local lp="${R_LOGPATH[$i]}" lstat lm ls age
    if [ -z "$lp" ]; then
        setcell "$i" log warn "relative default"
        finding warn "$scope" "logpath:$sensor" \
            "$sensor has no PROPOLIS_CATCHALL_LOG_PATH: its compiled default is a relative path the unit's sandbox cannot write" \
            "add PROPOLIS_CATCHALL_LOG_PATH=/var/log/propolis/catchall/events.jsonl to $ENV_DIR/catchall.env, then run: sudo systemctl restart $unit.service" manual
    elif lstat="$(stat -c '%Y %s' -- "$lp" 2>/dev/null)"; then
        lm="${lstat%% *}"
        ls="${lstat##* }"
        age=$((NOW - lm))
        local text
        text="$(human_age "$age") $(human_bytes "$ls")/$(human_bytes "$ROTATE_SIZE")"
        if [ "$ls" -ge $((ROTATE_SIZE * 3)) ]; then
            setcell "$i" log fail "$text"
            finding fail "$scope" "logsize-fail:$lp" \
                "$lp is $(human_bytes "$ls"), more than 3x the rotation size ($(human_bytes "$ROTATE_SIZE")): rotation is not keeping up. For a log the rotation refused, see docs/operations/retention.md, 'A log too large to rotate'" \
                "sudo systemctl start propolis-logrotate.service; sudo journalctl -u propolis-logrotate.service -n 30 --no-pager"
        elif [ "$ls" -ge $((ROTATE_SIZE * 2)) ]; then
            setcell "$i" log warn "$text"
            finding warn "$scope" "logsize-warn:$lp" \
                "$lp is $(human_bytes "$ls"), over 2x the rotation size ($(human_bytes "$ROTATE_SIZE"))" \
                "sudo systemctl start propolis-logrotate.service"
        elif [ "$listen_ok" -eq 1 ] && [ "$age" -gt $((STALE_HOURS * 3600)) ]; then
            setcell "$i" log warn "quiet $text"
            finding warn "$scope" "logquiet:$lp" \
                "$lp has not been written for $(human_age "$age") although $unit is bound and running: confirm traffic reaches the port (check the firewall and upstream filtering)" \
                "sudo journalctl -u $unit.service -n 50 --no-pager"
        else
            setcell "$i" log ok "$text"
        fi
    elif [ ! -x "$(dirname -- "$lp")" ] && [ -d "$(dirname -- "$lp")" ]; then
        setcell "$i" log unknown "?"
        limit "log files not traversable as this user (/var/log/propolis/* is owned by each sensor's account)"
    else
        setcell "$i" log warn "missing"
        if [ "$unit_down" -eq 0 ] && [ "$listen_ok" -eq 1 ]; then
            finding warn "$scope" "logmissing:$lp" \
                "$lp does not exist although $unit is running and bound: no event has been written, or the sensor writes elsewhere" \
                "sudo grep -H LOG_PATH $(q "$ENV_DIR")/*.env; sudo journalctl -u $unit.service -n 50 --no-pager"
        fi
    fi

    # 5. intake
    if [ "$INTAKE_STATE" = present ] && [ -n "$lp" ]; then
        local j found="" same_label=""
        local want_label
        want_label="$(label_of "$sensor")"
        for ((j = 0; j < ${#IN_PATH[@]}; j++)); do
            if [ "${IN_PATH[$j]}" = "$lp" ]; then
                found="${IN_LABEL[$j]}"
            fi
            if [ "${IN_LABEL[$j]}" = "$want_label" ]; then
                same_label="${IN_PATH[$j]}"
            fi
        done
        if [ -n "$found" ]; then
            setcell "$i" intake ok "$found"
        elif [ -n "$same_label" ]; then
            setcell "$i" intake fail "wrong path"
            finding fail "$scope" "intake-wrongpath:$lp" \
                "$INTAKE_VAR names '$want_label:$same_label' but $sensor writes $lp: intake tails a file the sensor never writes" \
                "in $INTAKE_FILE set the entry to $want_label:$lp, then run: sudo systemctl restart propolis.service && sudo $(q "$SCRIPT_DIR/watch-env.sh")" manual
        else
            setcell "$i" intake fail "absent"
            finding fail "$scope" "intake-absent:$lp" \
                "$lp is not in $INTAKE_VAR: events from $sensor are never ingested" \
                "append ,$want_label:$lp to $INTAKE_VAR in $INTAKE_FILE, then run: sudo systemctl restart propolis.service && sudo $(q "$SCRIPT_DIR/watch-env.sh")" manual
        fi
    elif [ "$INTAKE_STATE" = unreadable ]; then
        setcell "$i" intake unknown "?"
        limit "propolis.env / shipper.env not readable: PROPOLIS_SENSOR_LOGS cannot be checked (run as root)"
    elif [ -z "$lp" ]; then
        setcell "$i" intake skip "-"
    else
        setcell "$i" intake fail "no list"
    fi

    # 6. events
    if [ "$EV_STATE" = ok ]; then
        local age_s="${EV_AGE["$sensor"]:-}"
        if [ -z "$age_s" ]; then
            setcell "$i" events warn "none in 7d"
            finding warn "$scope" "events-none:$sensor" \
                "the ledger holds no event from sensor '$sensor' in the last 7 days: the first command shows its newest event ever; if the log is growing, the second shows whether intake is following it" \
                "$(ledger_query_fix "$sensor"); sudo journalctl -u propolis.service -n 50 --no-pager"
        elif [ "$age_s" -gt $((STALE_HOURS * 3600)) ]; then
            setcell "$i" events warn "$(human_age "$age_s") ago"
            finding warn "$scope" "events-old:$sensor" \
                "the newest '$sensor' event in the ledger is $(human_age "$age_s") old: check whether intake is following the log" \
                "sudo journalctl -u propolis.service -n 50 --no-pager"
        else
            setcell "$i" events ok "$(human_age "$age_s") ago"
        fi
    else
        setcell "$i" events skip "-"
    fi
}

# ---- host-wide checks ----------------------------------------------------------------------

check_rotation() {
    local e a mtime age parts=() worst=ok
    if [ "$SYSTEMCTL" -eq 1 ]; then
        e="$(sysq is-enabled propolis-logrotate.timer)"
        a="$(sysq is-active propolis-logrotate.timer)"
        if [ "$a" = active ]; then
            parts+=("timer active")
        else
            worst=fail
            parts+=("timer ${a:-not installed}")
            finding fail "logrotate" "timer" "propolis-logrotate.timer is ${a:-not installed}: nothing rotates the sensor logs (October 2026: a dead timer let one log reach 6.6 GB). If the timer unit is not installed at all, run the upgrade script instead: $(upgrade_fix)" \
                "sudo systemctl enable --now propolis-logrotate.timer"
        fi
        if [ "$a" = active ] && [ -n "$e" ] && ! { [ "$e" = enabled ] || [ "$e" = enabled-runtime ]; }; then
            if [ "$worst" = ok ]; then worst=warn; fi
            finding warn "logrotate" "timer-enabled" "propolis-logrotate.timer is active but $e, so it will not return after a reboot" \
                "sudo systemctl enable propolis-logrotate.timer"
        fi
        if [ "$(sysq is-failed propolis-logrotate.service)" = failed ]; then
            if [ "$worst" = ok ]; then worst=warn; fi
            parts+=("last run failed")
            finding warn "logrotate" "service-failed" "propolis-logrotate.service last exited non-zero (a log was refused by the free-space guard, or logrotate errored)" \
                "sudo journalctl -u propolis-logrotate.service -n 30 --no-pager"
        fi
    else
        worst=unknown
        parts+=("timer state unknown")
    fi
    if mtime="$(stat -c %Y -- "$ROTATE_STATE" 2>/dev/null)"; then
        age=$((NOW - mtime))
        parts+=("last run $(human_age "$age") ago")
        if [ "$age" -gt "$ROTATE_STALE_SECS" ]; then
            worst=fail
            finding fail "logrotate" "stale" "logrotate has not run for $(human_age "$age") (state file $ROTATE_STATE; the daemon's rotation-stale alert fires at 3h)" \
                "sudo systemctl start propolis-logrotate.service; sudo journalctl -u propolis-logrotate.service -n 30 --no-pager"
        fi
    else
        parts+=("never ran")
        if [ "$worst" = ok ]; then worst=warn; fi
        finding warn "logrotate" "never" "$ROTATE_STATE does not exist: logrotate has never run on this host's Propolis policy" \
            "sudo systemctl start propolis-logrotate.service"
    fi
    if [ ! -r "$ROTATE_POLICY" ]; then
        worst=fail
        parts+=("policy missing")
        finding fail "logrotate" "policy" "$ROTATE_POLICY is not installed" "sudo install -m 0644 $(q "$SCRIPT_DIR/logrotate-sensors.conf") $(q "$ROTATE_POLICY")"
    fi
    if [ ! -x "$ROTATE_GUARD" ]; then
        worst=fail
        parts+=("guard missing")
        finding fail "logrotate" "guard" "$ROTATE_GUARD is not installed or not executable: every rotation fails closed" \
            "sudo install -m 0755 $(q "$SCRIPT_DIR/logrotate-guard.sh") $(q "$ROTATE_GUARD")"
    fi
    local text="" p
    for p in "${parts[@]}"; do text="${text:+$text, }$p"; done
    global logrotate "$worst" "$text (rotation size: $ROTATE_SIZE_NOTE)"
}

# Whether the sets retention keeps can all sit beside the database without leaving the backup volume
# under the headroom deploy/backup.sh enforces (the ops monitor's low-disk threshold, and the
# logrotate guard's reserve). backup.sh refuses a run that would break it, so a node that fails this
# check stops backing up one night instead of filling the disk. Prints a finding and returns 1 when
# it cannot fit; prints nothing when it fits, or when the status predates the figures it needs or
# the retention is one backup.sh refuses to run with. A volume it cannot measure is reported with
# limit(), never as a pass.
backup_headroom() {
    local success="$1" unit_env dump archive set_bytes keep dir probe size avail pct keep_free
    local pct_bytes sets total tok used_sets other need
    dump="$(printf '%s' "$success" | sed -n 's/.*"dump_bytes":\([0-9]\{1,15\}\).*/\1/p')"
    archive="$(printf '%s' "$success" | sed -n 's/.*"archive_bytes":\([0-9]\{1,15\}\).*/\1/p')"
    # A status from before source_bytes was recorded predates the sizing this models.
    case "$success" in
        *'"source_bytes":'[0-9]*) ;;
        *) return 0 ;;
    esac
    if [ -z "$dump" ] || [ -z "$archive" ]; then
        return 0
    fi
    set_bytes=$((dump + archive))
    keep=7
    dir="${PROPOLIS_CC_BACKUP_DIR:-/var/backups/propolis}"
    if [ "$SYSTEMCTL" -eq 1 ]; then
        unit_env="$(sysq show --property=Environment --value propolis-backup.service)"
        for tok in $unit_env; do
            case "$tok" in
                PROPOLIS_BACKUP_KEEP=?*) keep="${tok#*=}" ;; # empty means backup.sh's default
                PROPOLIS_BACKUP_DIR=*) [ -n "${PROPOLIS_CC_BACKUP_DIR:-}" ] || dir="${tok#*=}" ;;
            esac
        done
    fi
    if ! [[ "$keep" =~ ^[0-9]{1,3}$ ]] || [ "$((10#$keep))" -lt 1 ] || [ "$((10#$keep))" -gt 365 ]; then
        return 0
    fi
    keep=$((10#$keep))
    if ! have df; then
        limit "df is not installed: the backup volume's headroom was not checked"
        return 0
    fi
    # The directory is root-only (0750), so a non-root run reads the volume's size from the nearest
    # ancestor it can reach; the sets themselves are measured below, and only as root.
    probe="$dir"
    while [ ! -d "$probe" ] || ! { read -r size avail < <(df --output=size,avail -B1 -- "$probe" 2>/dev/null | tail -n 1); [[ "$size" =~ ^[0-9]{1,18}$ && "$avail" =~ ^[0-9]{1,18}$ ]]; }; do
        [ "$probe" != / ] && [ "$probe" != . ] || { limit "the free space of $dir could not be read: the backup headroom was not checked"; return 0; }
        probe="$(dirname -- "$probe")"
    done
    pct="$(low_disk_pct "$ENV_DIR/propolis.env")"
    # The same arithmetic as backup.sh: the monitor fires strictly below the threshold.
    # shellcheck disable=SC2017 # dividing first is the overflow guard; the remainder is added back
    pct_bytes=$(( size / 100 * pct + (size % 100 * pct + 99) / 100 ))
    keep_free=$pct_bytes
    [ "$keep_free" -ge "$LOGROTATE_RESERVE_BYTES" ] || keep_free="$LOGROTATE_RESERVE_BYTES"
    # What else lives on the volume: everything that is not a set (the database, the logs, the
    # system) is the volume's used space minus the backup directory's. When the directory cannot be
    # measured (this user cannot read it, as for any non-root run of the real 0750 directory) the
    # answer is unknown, not zero: charging only the source size would drop the logs and the rest of
    # the system and stay silent where backup.sh refuses, so this is a limited check, never a pass.
    if used_sets="$(du -s -B1 -- "$dir" 2>/dev/null)" && [[ "${used_sets%%[[:space:]]*}" =~ ^[0-9]{1,18}$ ]]; then
        used_sets="${used_sets%%[[:space:]]*}"
        other=$((size - avail - used_sets))
        [ "$other" -ge 0 ] || other=0
    else
        limit "the backup directory $dir cannot be read as this user: the backup volume's headroom was not checked (run as root)"
        return 0
    fi
    # What backup.sh needs on the night it is tightest: it prunes the scheduled sets to KEEP-1, the
    # 3 pre-upgrade sets may all be present, and the new set is estimated at a fifth over the last.
    sets=$(( (keep > 1 ? keep - 1 : 1) + 3 ))
    need=$((set_bytes + set_bytes / 5))
    total=$((other + sets * set_bytes + need + keep_free))
    if [ "$total" -gt "$size" ]; then
        finding warn "backup" "backup-headroom" "retention cannot fit beside the rest of the volume: before a run of $keep scheduled backups the volume holds $(human_bytes "$other") of other data and $sets sets of about $(human_bytes "$set_bytes") ($(human_bytes $((sets * set_bytes)))), the next set needs $(human_bytes "$need") and the volume must keep $(human_bytes "$keep_free") free (the larger of the ${pct}% low-disk threshold and logrotate's $(human_bytes "$LOGROTATE_RESERVE_BYTES") reserve), which is $(human_bytes "$total") on $dir's $(human_bytes "$size") volume, short by $(human_bytes $((total - size))); backups will start refusing before the volume fills" \
            "lower PROPOLIS_BACKUP_KEEP for propolis-backup.service (sudo systemctl edit propolis-backup.service), or move the backup directory to a larger volume (PROPOLIS_BACKUP_DIR, and its ReadWritePaths in the same drop-in)" manual
        return 1
    fi
    return 0
}

# The nightly backup (deploy/backup.sh): the timer, the age of the last good set and whether sets
# are encrypted. Reads the script's own status files, so it agrees with the daemon's backup-stale.
check_backup() {
    local e a worst=ok parts=() success failure completed epoch age step
    if [ "$SYSTEMCTL" -eq 1 ]; then
        e="$(sysq is-enabled propolis-backup.timer)"
        a="$(sysq is-active propolis-backup.timer)"
        if [ "$a" = active ]; then
            parts+=("timer active")
        else
            worst=fail
            parts+=("timer ${a:-not installed}")
            finding fail "backup" "backup-timer" "propolis-backup.timer is ${a:-not installed}: nothing backs this node up. If the unit is not installed at all, run the upgrade script instead: $(upgrade_fix)" \
                "sudo systemctl enable --now propolis-backup.timer"
        fi
        if [ "$a" = active ] && [ -n "$e" ] && ! { [ "$e" = enabled ] || [ "$e" = enabled-runtime ]; }; then
            if [ "$worst" = ok ]; then worst=warn; fi
            finding warn "backup" "backup-timer-enabled" "propolis-backup.timer is active but $e, so it will not return after a reboot" \
                "sudo systemctl enable propolis-backup.timer"
        fi
    else
        worst=unknown
        parts+=("timer state unknown")
    fi
    success="$(cat -- "$BACKUP_STATUS/last-success" 2>/dev/null || true)"
    failure="$(cat -- "$BACKUP_STATUS/last-failure" 2>/dev/null || true)"
    step="$(printf '%s' "$failure" | sed -n 's/.*"step":"\([^"]*\)".*/\1/p')"
    completed="$(printf '%s' "$success" | sed -n 's/.*"completed_at":"\([^"]*\)".*/\1/p')"
    if [ -n "$completed" ] && epoch="$(date -u -d "$completed" +%s 2>/dev/null)"; then
        age=$((NOW - epoch))
        parts+=("last good backup $(human_age "$age") ago")
        local limit="$BACKUP_STALE_SECS" configured
        configured="$(read_env_var_in PROPOLIS_OPS_BACKUP_MAX_AGE_SECS "$ENV_DIR/propolis.env")"
        # The daemon refuses to start on a value it would not accept, so only an accepted one
        # (whole seconds, at least an hour) can be the limit it is alerting on.
        if [[ "$configured" =~ ^[0-9]{1,9}$ ]] && [ "$configured" -ge 3600 ]; then
            limit="$configured"
        fi
        if [ "$age" -gt "$limit" ]; then
            worst=fail
            finding fail "backup" "backup-stale" "the last good backup is $(human_age "$age") old (the daemon's backup-stale alert fires at $(human_age "$limit"))${step:+; the last run failed while $step}" \
                "sudo systemctl start propolis-backup.service; sudo journalctl -u propolis-backup.service -n 30 --no-pager"
        fi
        if ! backup_headroom "$success"; then
            if [ "$worst" = ok ]; then worst=warn; fi
            parts+=("retention too large for the volume")
        fi
        case "$success" in
            *'"encrypted":false'*)
                if [ "$worst" = ok ]; then worst=warn; fi
                parts+=("plaintext")
                finding warn "backup" "backup-plaintext" "backup sets are not encrypted, so they cannot safely leave this host" \
                    "install age (sudo apt install age) and put your age public key in $ENV_DIR/backup-recipients.txt; see docs/operations/backup-and-restore.md, \"The nightly backup\"" manual
                ;;
        esac
    else
        # A "not configured" record is a run from before DATABASE_URL existed, not a failed
        # backup: reported as never-ran, the same as the daemon's backup-stale reads it.
        if [ -n "$failure" ] && [[ "$step" != "not configured"* ]]; then
            worst=fail
            parts+=("never succeeded")
            finding fail "backup" "backup-failing" "no backup has ever completed${step:+; the last run failed while $step}" \
                "sudo journalctl -u propolis-backup.service -n 30 --no-pager"
        else
            if [ "$worst" = ok ]; then worst=warn; fi
            parts+=("never ran")
            finding warn "backup" "backup-never" "no backup has run on this host yet ($BACKUP_STATUS/last-success does not exist)" \
                "sudo systemctl start propolis-backup.service"
        fi
    fi
    if [ -s "$ENV_DIR/backup-recipients.txt" ] && ! command -v age >/dev/null 2>&1; then
        worst=fail
        finding fail "backup" "backup-age-missing" "$ENV_DIR/backup-recipients.txt names recipients but age is not installed, so every backup fails rather than write plaintext" \
            "install age with your package manager (sudo apt install age on Debian)" manual
    fi
    local text="" p
    for p in "${parts[@]}"; do text="${text:+$text, }$p"; done
    global backup "$worst" "$text"
}

# Whether anything reaches the operator when something breaks: the daemon's monitor (off by
# default), a push target for it, the dead-man's switch that covers a dead host, and the
# OnFailure= hook that covers a dead daemon.
check_alerting() {
    local file="$ENV_DIR/propolis.env" enabled url heartbeat worst=ok parts=()
    if [ ! -r "$file" ]; then
        global alerting unknown "$file is not readable"
        return
    fi
    enabled="$(read_env_var_in PROPOLIS_OPS_ENABLED "$file")"
    url="$(read_env_var_in PROPOLIS_OPS_NTFY_URL "$file")"
    heartbeat="$(read_env_var_in PROPOLIS_OPS_HEARTBEAT_URL "$file")"
    case "$(printf '%s' "$enabled" | tr '[:upper:]' '[:lower:]')" in
        true | 1 | yes | on) parts+=("monitor on") ;;
        *)
            worst=warn
            parts+=("monitor off")
            finding warn "alerting" "ops-monitor-off" "PROPOLIS_OPS_ENABLED is not true in $file: nothing pages when a sensor dies, intake stalls or a backup goes stale (docs/operations/health-and-observability.md)" \
                "set PROPOLIS_OPS_ENABLED=true in $file, then run: sudo systemctl restart propolis" manual
            ;;
    esac
    if [ -n "$url" ]; then
        parts+=("ntfy")
    else
        if [ "$worst" = ok ]; then worst=warn; fi
        parts+=("journal only")
        finding warn "alerting" "ops-no-push" "no PROPOLIS_OPS_NTFY_URL in $file: alerts are written to the journal, where nobody sees them unless they look" \
            "set PROPOLIS_OPS_NTFY_URL and PROPOLIS_OPS_NTFY_TOPIC in $file, then run: sudo systemctl restart propolis" manual
    fi
    if [ -n "$heartbeat" ]; then
        parts+=("heartbeat")
    else
        if [ "$worst" = ok ]; then worst=warn; fi
        parts+=("no heartbeat")
        finding warn "alerting" "ops-no-heartbeat" "no PROPOLIS_OPS_HEARTBEAT_URL in $file: if the whole host goes down, nothing tells you" \
            "create a dead-man's switch check (healthchecks.io or your own) and set PROPOLIS_OPS_HEARTBEAT_URL to its ping URL in $file, then run: sudo systemctl restart propolis" manual
    fi
    if [ ! -x "$ALERT_HOOK" ]; then
        worst=fail
        parts+=("failure hook missing")
        finding fail "alerting" "ops-failure-hook" "$ALERT_HOOK is not installed: a unit that dies (the daemon included) alerts nobody" \
            "$(upgrade_fix)"
    fi
    local text="" p
    for p in "${parts[@]}"; do text="${text:+$text, }$p"; done
    global alerting "$worst" "$text"
}

# Every timestamp Propolis keeps (event times, feed TTLs, backup ages) assumes the clock is right.
check_clock() {
    local synced
    if ! command -v timedatectl >/dev/null 2>&1; then
        global clock unknown "timedatectl is not available"
        return
    fi
    synced="$(timedatectl show -p NTPSynchronized --value 2>/dev/null || true)"
    case "$synced" in
        yes) global clock ok "synchronized" ;;
        no)
            global clock warn "not synchronized"
            finding warn "clock" "clock-unsynced" "the system clock is not NTP-synchronized: event times, feed expiry and backup ages drift with it" \
                "sudo timedatectl set-ntp true"
            ;;
        *) global clock unknown "timedatectl did not report NTPSynchronized" ;;
    esac
}

# The spool and quarantine directories hold bytes an attacker chose. install.sh creates the
# directories and prints the fstab lines but cannot size a mount, so whether noexec,nosuid,nodev
# is really in effect is only knowable here. Only directories that exist are checked, so a
# collector or a host without the fetcher is not told about mounts it does not have.
SPOOL_DIRS_DEFAULT="/var/spool/propolis/catchall /var/spool/propolis/ssh /var/spool/propolis/adb /var/spool/propolis/ftp /var/spool/propolis/telnet /var/spool/propolis/tftp /var/spool/propolis/mqtt /var/spool/propolis/fetched /var/lib/propolis/spool"
# The malware fetcher's own byte budget is 1 GB (FETCH_SPOOL_GLOBAL_BUDGET), so a smaller mount
# runs out of space before the daemon can report a clean error; install.sh sizes it the same way.
# The hint also carries the directory's current mode/uid/gid: a fresh tmpfs is root:root 1777 and
# would replace the owner provisioning set, so the values are read before the mount covers them.
spool_mount_size() {
    case "$1" in
        */fetched) printf '1200M' ;;
        *) printf '256M' ;;
    esac
}
check_spool_mounts() {
    local d opts flag lacking present=() bad=0 unread=0
    for d in ${PROPOLIS_CC_SPOOL_DIRS:-$SPOOL_DIRS_DEFAULT}; do
        if [ -d "$d" ]; then present+=("$d"); fi
    done
    [ "${#present[@]}" -gt 0 ] || return 0
    if ! have findmnt; then
        global spool-mounts unknown "findmnt is not available, so the spool mount flags are unknown"
        return
    fi
    for d in "${present[@]}"; do
        opts="$(findmnt -n -o OPTIONS --target "$d" 2>/dev/null || true)"
        if [ -z "$opts" ]; then
            unread=$((unread + 1))
            continue
        fi
        lacking=""
        for flag in noexec nosuid nodev; do
            case ",$opts," in
                *",$flag,"*) ;;
                *) lacking="$lacking${lacking:+,}$flag" ;;
            esac
        done
        if [ -n "$lacking" ]; then
            bad=$((bad + 1))
            finding warn "spool-mounts" "spool-mount:$d" "$d is on a mount without $lacking: a captured file stored there is one chmod from being executable, and the never-execute guarantee then rests on the daemon alone" \
                "add 'tmpfs $d tmpfs noexec,nosuid,nodev,mode=$(stat -c %a "$d" 2>/dev/null || printf 0750),uid=$(stat -c %u "$d" 2>/dev/null || printf 0),gid=$(stat -c %g "$d" 2>/dev/null || printf 0),size=$(spool_mount_size "$d") 0 0' (or a dedicated partition with those options; tmpfs does not survive a reboot) to /etc/fstab, run sudo mount -a, then confirm with: findmnt $(q "$d")" manual
        fi
    done
    if [ "$bad" -gt 0 ]; then
        global spool-mounts warn "$bad of ${#present[@]} spool directories lack noexec,nosuid,nodev"
    elif [ "$unread" -gt 0 ]; then
        global spool-mounts unknown "findmnt reported nothing for $unread of ${#present[@]} spool directories"
    else
        global spool-mounts ok "${#present[@]} spool directories mounted noexec,nosuid,nodev"
    fi
}

# The console serves plain HTTP and its /metrics route needs no login. Loopback is the default and
# the posture the docs require; any other address carries the operator password across the network
# in the clear unless something else terminates TLS in front of it, which only the operator knows.
check_console_bind() {
    local file="$ENV_DIR/propolis.env" bind host metrics="/metrics is unauthenticated (PROPOLIS_CONSOLE_METRICS_TOKEN is not set)"
    [ -e "$file" ] || return 0
    if [ ! -r "$file" ]; then
        global console-bind unknown "$file is not readable"
        return
    fi
    bind="$(read_env_var_in PROPOLIS_CONSOLE_BIND "$file")"
    if [ -z "$bind" ]; then
        global console-bind ok "loopback (default)"
        return
    fi
    host="$(host_of "$bind")"
    if is_loopback "$host"; then
        global console-bind ok "loopback ($(clean "$bind"))"
    else
        if [ -n "$(read_env_var_in PROPOLIS_CONSOLE_METRICS_TOKEN "$file")" ]; then
            metrics="the /metrics token does too"
        fi
        global console-bind warn "$(clean "$bind") is not loopback"
        finding warn "console-bind" "console-bind-routable" "PROPOLIS_CONSOLE_BIND in $file is $(clean "$bind"): the console speaks plain HTTP, so its password and session cookie cross the network in the clear and $metrics, unless a TLS-terminating reverse proxy is the only way in"             "set PROPOLIS_CONSOLE_BIND=127.0.0.1:8080 in $file, front it with a TLS reverse proxy (docs/security/hardening-checklist.md section 4), then run: sudo systemctl restart propolis" manual
    fi
}

# unit_filter_state UNIT: whether UNIT's effective SystemCallFilter= is still the broad list the
# units ship with. Prints `broad`, `tight`, `none` (no allowlist at all) or `unknown`. It reads the
# files systemd loaded, in its order (the unit, then its drop-ins) and by its rule: an empty
# assignment discards what came before. `systemctl show` prints the list expanded to single
# syscalls, where the group name this looks for no longer appears.
unit_filter_state() {
    local unit="$1" fragment dropins f line value state=none
    fragment="$(sysq show -p FragmentPath --value "$unit")"
    if [ -z "$fragment" ]; then printf 'unknown'; return; fi
    dropins="$(sysq show -p DropInPaths --value "$unit")"
    # shellcheck disable=SC2086 # DropInPaths is a space-separated list; unit paths hold no spaces
    for f in "$fragment" $dropins; do
        if [ ! -r "$f" ]; then printf 'unknown'; return; fi
        while IFS= read -r line || [ -n "$line" ]; do
            line="$(trim "$line")"
            case "$line" in SystemCallFilter=*) ;; *) continue ;; esac
            value="$(trim "${line#SystemCallFilter=}")"
            case "$value" in
                '') state=none ;;
                '~'*) ;;
                *@system-service*) state=broad ;;
                *) if [ "$state" = none ]; then state=tight; fi ;;
            esac
        done <"$f"
    done
    printf '%s' "$state"
}

# The units ship with @system-service minus @privileged and @resources, which admits far more than
# any one daemon calls. Until a host replaces it with a list derived from its own trace, the
# syscall sandbox is to be treated as absent, and nothing on the host said so.
check_syscall_filter() {
    local b unit broad=() seen=0 unread=0
    [ "$SYSTEMCTL" -eq 1 ] || return 0
    for b in "${INSTALL_BINS[@]}"; do
        probe_unit "$b"
        [ "${U_ACTIVE["$b"]}" = active ] || continue
        unit="$b.service"
        seen=$((seen + 1))
        case "$(unit_filter_state "$unit")" in
            broad | none) broad+=("$unit") ;;
            unknown) unread=$((unread + 1)) ;;
        esac
    done
    [ "$seen" -gt 0 ] || return 0
    if [ "${#broad[@]}" -gt 0 ]; then
        global syscall-filter warn "${#broad[@]} of $seen running units have the shipped placeholder filter"
        finding warn "syscall-filter" "syscall-filter-broad" "the syscall filter of ${broad[*]} is the broad placeholder the units ship with (or absent): it is not a sandbox to rely on until it is narrowed to what each binary calls" \
            "trace one unit under load, turn the trace into a drop-in with deploy/syscall-profile.sh and run it on one host in its EPERM mode for a day first: docs/security/hardening-checklist.md section 1" manual
    elif [ "$unread" -gt 0 ]; then
        global syscall-filter unknown "the unit files of $unread of $seen running units are not readable"
    else
        global syscall-filter ok "$seen running units have a narrowed filter"
    fi
}

# Which outbound paths propolis.env turns on. Only the operator knows which are meant, so an
# enabled path is listed and is not a finding. One that is switched on without its key is: the
# daemon treats it as off (crates/propolis/src/config.rs), so it looks configured and sends nothing.
check_egress() {
    local file="$ENV_DIR/propolis.env" entry flag key name on=() keyless=() text
    [ -e "$file" ] || return 0
    if [ ! -r "$file" ]; then
        global egress unknown "$file is not readable"
        return
    fi
    for entry in \
        "PROPOLIS_VT_ENABLED|PROPOLIS_VT_KEY|VirusTotal" \
        "PROPOLIS_VENDOR_ABUSEIPDB_ENABLED|PROPOLIS_VENDOR_ABUSEIPDB_KEY|AbuseIPDB" \
        "PROPOLIS_VENDOR_DSHIELD_ENABLED|PROPOLIS_VENDOR_DSHIELD_KEY|DShield" \
        "PROPOLIS_VENDOR_OTX_ENABLED|PROPOLIS_VENDOR_OTX_KEY|OTX" \
        "PROPOLIS_VENDOR_SPAMHAUS_ENABLED|PROPOLIS_VENDOR_SPAMHAUS_KEY|Spamhaus" \
        "PROPOLIS_FETCH_ENABLED||malware fetcher" \
        "PROPOLIS_CONSOLE_RDNS_ENABLED||reverse DNS"; do
        IFS='|' read -r flag key name <<<"$entry"
        # parse_bool_flag accepts `true` in any case and nothing else.
        case "$(read_env_var_in "$flag" "$file")" in [Tt][Rr][Uu][Ee]) ;; *) continue ;; esac
        if [ -n "$key" ] && [ -z "$(read_env_var_in "$key" "$file")" ]; then
            keyless+=("$name")
            finding warn "egress" "egress-keyless:$flag" "$flag is true in $file but $key is empty, so the daemon treats $name as off and sends nothing" \
                "set $key in $file, or set $flag=false, then run: sudo systemctl restart propolis" manual
        else
            on+=("$name")
        fi
    done
    if [ "${#on[@]}" -gt 0 ]; then
        printf -v text '%s, ' "${on[@]}"
        text="on: ${text%, }"
    else
        text="no enrichment or reporting path is on"
    fi
    if [ "${#keyless[@]}" -gt 0 ]; then
        printf -v name '%s, ' "${keyless[@]}"
        global egress warn "$text; on without a key: ${name%, }"
    else
        global egress ok "$text"
    fi
}

# The rotation guard (deploy/logrotate-guard.sh) skips a log whose reader has not caught up by
# reading the reader's saved cursor, and rotates anyway when it cannot find one. Each log in the
# intake list therefore needs a cursor file the guard can see: one under the cursor directory, and
# that directory visible to propolis-logrotate.service.
check_cursors() {
    [ "$INTAKE_STATE" = present ] || return 0
    local default_dir var override cdir configured hash lp i checked=0 missing=() worst=ok text
    if [ "$INTAKE_VAR" = PROPOLIS_SHIPPER_SENSOR_LOGS ]; then
        var=PROPOLIS_SHIPPER_CURSOR_DIR
        default_dir=/var/lib/propolis/shipper/cursors
    else
        var=PROPOLIS_CURSOR_DIR
        default_dir=/var/lib/propolis/cursors
    fi
    configured="$(read_env_var_in "$var" "$INTAKE_FILE")"
    cdir="${PROPOLIS_CC_CURSOR_DIR:-${configured:-$default_dir}}"

    if [ -n "$configured" ] && [ "$configured" != "$default_dir" ]; then
        override="${PROPOLIS_CC_ROTATE_DROPIN_DIR:-/etc/systemd/system/propolis-logrotate.service.d}"
        if ! grep -qsF -- "$configured" "$override"/*.conf 2>/dev/null; then
            worst=warn
            finding warn "logrotate" "cursor-dir-unseen" \
                "$var is $configured in $INTAKE_FILE, but propolis-logrotate.service does not read that file, so the rotation guard looks in $default_dir and, finding no cursor, rotates without checking whether intake has read the log" \
                "create $override/cursor-dir.conf containing [Service] and Environment=$var=$configured, then run: sudo systemctl daemon-reload" manual
        fi
    fi

    if [ -d "$cdir" ]; then
        for ((i = 0; i < ${#IN_PATH[@]}; i++)); do
            lp="${IN_PATH[$i]}"
            case "$lp" in /*) ;; *) continue ;; esac
            # A log that does not exist, or is empty, has had nothing read from it yet.
            [ -s "$lp" ] || continue
            checked=$((checked + 1))
            hash="$(printf '%s' "$(readlink -f -- "$lp" 2>/dev/null || printf '%s' "$lp")" | sha256sum | cut -d' ' -f1)"
            if [ ! -e "$cdir/$hash.json" ]; then
                missing+=("${IN_LABEL[$i]}")
                worst=warn
                finding warn "logrotate" "cursor-missing:$lp" \
                    "no cursor file for $lp in $cdir: the rotation guard cannot see how far intake has read it and rotates it without the unread-input check (intake saves a cursor after its first batch, so this means intake has not read the log, or keeps its cursors elsewhere)" \
                    "check that intake is running and reading this log: journalctl -u propolis.service -n 30 --no-pager" manual
            fi
        done
    fi

    if [ "$checked" -eq 0 ] && [ "$worst" = ok ]; then
        global cursors skip "no intake log has content or $cdir does not exist yet"
        return 0
    fi
    text="$checked logs checked in $cdir"
    if [ "${#missing[@]}" -gt 0 ]; then
        text="$text; no cursor for: ${missing[*]}"
    fi
    global cursors "$worst" "$text"
}

INSTALL_BINS=()
load_install_bins() {
    local line list
    line="$(grep -E '^INSTALL_BINS=\(' "$SCRIPT_DIR/upgrade.sh" 2>/dev/null | head -n 1)" || line=""
    list="${line#INSTALL_BINS=(}"
    list="${list%)}"
    # shellcheck disable=SC2206
    INSTALL_BINS=($list)
}

json_field() {
    local json="$1" key="$2"
    printf '%s' "$json" | sed -n "s/.*\"$key\": \"\\([^\"]*\\)\".*/\\1/p" | head -n 1
}

check_binaries() {
    local b missing=() differ=() unused=() worst=ok text n=0 unit role=""
    if [ -r "$ENV_DIR/role" ]; then role="$(tr -d '[:space:]' < "$ENV_DIR/role")"; fi
    if [ "${#INSTALL_BINS[@]}" -eq 0 ]; then
        global binaries unknown "cannot read INSTALL_BINS from $SCRIPT_DIR/upgrade.sh"
        limit "binary list unreadable: $SCRIPT_DIR/upgrade.sh has no INSTALL_BINS line"
        return 0
    fi
    for b in "${INSTALL_BINS[@]}"; do
        case "$role:$b" in
            control-plane:shipper | collector:propolis | collector:gateway)
                # upgrade.sh does not install it for this role, so a copy here is left from before.
                if [ -e "$BIN_DIR/$b" ]; then unused+=("$b"); fi
                continue
                ;;
        esac
        if [ ! -x "$BIN_DIR/$b" ]; then
            case "$b" in
                gateway | shipper)
                    # Role-specific: installed only on the box that runs that role.
                    probe_unit "$b"
                    if [ -z "${U_ENABLED["$b"]}" ]; then
                        continue
                    fi
                    ;;
            esac
            missing+=("$b")
            continue
        fi
        n=$((n + 1))
        if [ -f "$BUILD_DIR/$b" ] && ! cmp -s -- "$BUILD_DIR/$b" "$BIN_DIR/$b"; then
            differ+=("$b")
        fi
    done
    text="$n installed"
    if [ "${#unused[@]}" -gt 0 ]; then
        text="$text, not used by role $role: ${unused[*]}"
    fi
    if [ "${#missing[@]}" -gt 0 ]; then
        worst=fail
        text="$text, MISSING: ${missing[*]}"
        finding fail "binaries" "bins-missing" "binaries missing from $BIN_DIR: ${missing[*]} (the units that run them fail to start); the upgrade script builds and installs them" \
            "$(upgrade_fix)"
    fi
    if [ "${#differ[@]}" -gt 0 ]; then
        if [ "$worst" = ok ]; then worst=warn; fi
        text="$text, differ from $BUILD_DIR: ${differ[*]}"
        finding warn "binaries" "bins-differ" "installed binaries differ from the build in $BUILD_DIR: ${differ[*]} (built but not installed, or the install did not replace them)" \
            "$(upgrade_fix)"
    fi
    global binaries "$worst" "$text"

    # The deploy stamp: what the last deploy recorded, against the checkout.
    local stamp head installed git_head
    if [ ! -r "$STAMP_FILE" ]; then
        global deploy-stamp warn "$STAMP_FILE not found: no deploy has recorded itself"
        finding warn "deploy-stamp" "stamp-missing" "$STAMP_FILE not found, so the installed version cannot be compared with the checkout" \
            "$(upgrade_fix)"
        return 0
    fi
    stamp="$(cat -- "$STAMP_FILE" 2>/dev/null)" || stamp=""
    head="$(json_field "$stamp" head_sha)"
    installed="$(printf '%s' "$stamp" | sed -n 's/.*"installed": {"propolis": "\([^"]*\)".*/\1/p' | head -n 1)"
    worst=ok
    text="deployed head ${head:0:12}"
    if [ -z "$head" ]; then
        worst=warn
        text="stamp has no head_sha"
        finding warn "deploy-stamp" "stamp-nohead" "$STAMP_FILE records no head_sha" "$(upgrade_fix)"
    elif [ -z "$installed" ]; then
        worst=warn
        text="$text, installed propolis version not recorded"
        finding warn "deploy-stamp" "stamp-noinstalled" "the stamp records no installed propolis revision (the binary did not answer --version at deploy time)" \
            "$(upgrade_fix)"
    else
        case "$head" in
            "${installed%+dirty}"*) text="$text, propolis binary ${installed:0:12}" ;;
            *)
                worst=fail
                text="$text, propolis binary ${installed:0:12} (MISMATCH)"
                finding fail "deploy-stamp" "stamp-mismatch" "the installed propolis binary reports ${installed:0:12} but the deploy built $head: the install did not replace the binary (a first run after a script change re-executes itself; run the upgrade twice if the binary is still old)" \
                    "$(upgrade_fix)"
                ;;
        esac
    fi
    if have git; then
        git_head="$(git -C "$REPO_DIR" rev-parse HEAD 2>/dev/null)" || git_head=""
        if [ -n "$git_head" ] && [ -n "$head" ] && [ "$git_head" != "$head" ]; then
            if [ "$worst" = ok ]; then worst=warn; fi
            text="$text, checkout is at ${git_head:0:12}"
            finding warn "deploy-stamp" "stamp-behind" "the checkout is at ${git_head:0:12} but the last deploy was ${head:0:12}" \
                "$(upgrade_fix)"
        fi
    fi
    global deploy-stamp "$worst" "$text"
}

check_intake_list() {
    local i j worst=ok text="" lp k
    case "$INTAKE_STATE" in
        unreadable)
            global intake-list unknown "propolis.env / shipper.env not readable"
            return 0
            ;;
        missing)
            if [ "$ROW_COUNT" -gt 0 ]; then
                global intake-list fail "no PROPOLIS_SENSOR_LOGS in $ENV_DIR/propolis.env"
                finding fail "intake-list" "intake-none" "PROPOLIS_SENSOR_LOGS is not set in $ENV_DIR/propolis.env (nor PROPOLIS_SHIPPER_SENSOR_LOGS in shipper.env): the daemon refuses to start and no sensor log is ingested" \
                    "set PROPOLIS_SENSOR_LOGS=<label>:<path>,... in $ENV_DIR/propolis.env (see deploy/propolis.env.example), then run: sudo systemctl restart propolis.service" manual
            fi
            ;;
        present)
            local n_entries=$(( ${#IN_PATH[@]} + ${#IN_BAD[@]} ))
            text="$INTAKE_VAR: $n_entries entries"
            for ((i = 0; i < ${#IN_BAD[@]}; i++)); do
                worst=fail
                local sug
                sug="$(suggest_entry "${IN_BAD[$i]}" "${IN_BAD_WHY[$i]}")"
                finding fail "intake-list" "intake-bad:${IN_BAD[$i]}" \
                    "$INTAKE_VAR entry '${IN_BAD[$i]}' is malformed (${IN_BAD_WHY[$i]}; expected label:path): the daemon refuses to start" \
                    "edit $INTAKE_FILE${sug:+ and change it to $sug}, then run: sudo systemctl restart propolis.service" manual
            done
            for ((i = 0; i < ${#IN_LABEL[@]}; i++)); do
                for ((j = i + 1; j < ${#IN_LABEL[@]}; j++)); do
                    if [ "${IN_LABEL[$i]}" = "${IN_LABEL[$j]}" ]; then
                        worst=fail
                        finding fail "intake-list" "intake-duplabel:${IN_LABEL[$i]}" \
                            "label '${IN_LABEL[$i]}' appears twice in $INTAKE_VAR (${IN_PATH[$i]} and ${IN_PATH[$j]}): per-log state is keyed by label" \
                            "give each entry a unique label in $INTAKE_FILE, then run: sudo systemctl restart propolis.service" manual
                    elif [ "${IN_PATH[$i]}" = "${IN_PATH[$j]}" ]; then
                        if [ "$worst" = ok ]; then worst=warn; fi
                        finding warn "intake-list" "intake-duppath:${IN_PATH[$i]}" \
                            "path ${IN_PATH[$i]} is listed twice in $INTAKE_VAR (labels ${IN_LABEL[$i]} and ${IN_LABEL[$j]}): every event is read twice" \
                            "remove one of the two entries from $INTAKE_FILE, then run: sudo systemctl restart propolis.service" manual
                    fi
                done
            done
            for ((i = 0; i < ${#IN_PATH[@]}; i++)); do
                lp="${IN_PATH[$i]}"
                case "$lp" in
                    /*) ;;
                    *)
                        if [ "$worst" = ok ]; then worst=warn; fi
                        finding warn "intake-list" "intake-rel:$lp" \
                            "$INTAKE_VAR entry '${IN_LABEL[$i]}:$lp' has a relative path, which resolves against the daemon's working directory" \
                            "use an absolute path in $INTAKE_FILE" manual
                        continue
                        ;;
                esac
                local known=0
                for ((k = 0; k < ROW_COUNT; k++)); do
                    if [ "${R_LOGPATH[$k]}" = "$lp" ]; then known=1; fi
                done
                if [ "$known" -eq 0 ] && [ "$ROW_COUNT" -gt 0 ] && [ "${#UNREADABLE_ENV[@]}" -eq 0 ]; then
                    if [ ! -e "$lp" ] && [ ! -d "$(dirname -- "$lp")" ] && [ -x "$(dirname -- "$(dirname -- "$lp")")" ]; then
                        worst=fail
                        finding fail "intake-list" "intake-nodir:$lp" \
                            "$INTAKE_VAR entry '${IN_LABEL[$i]}:$lp' names a directory that does not exist, and no configured sensor writes to it (a typo?)" \
                            "correct the path in $INTAKE_FILE (sensors write under /var/log/propolis/<name>/), then run: sudo systemctl restart propolis.service" manual
                    else
                        if [ "$worst" = ok ]; then worst=warn; fi
                        finding warn "intake-list" "intake-orphan:$lp" \
                            "$INTAKE_VAR entry '${IN_LABEL[$i]}:$lp' matches no configured sensor's log path (a typo, or a sensor configured on another host)" \
                            "check the path against the sensor's *_LOG_PATH in $ENV_DIR, or remove the entry from $INTAKE_FILE" manual
                    fi
                fi
            done
            ;;
    esac

    # A variable-name typo: the real name never gets set, and the daemon reads the empty value.
    local hits line name tname file exact
    for file in "${ENV_FILES[@]}"; do
        [ -r "$file" ] || continue
        hits="$(grep -nE '^[[:space:]]*[A-Za-z_]*SENSOR[A-Za-z_]*LOG[A-Za-z_]*[[:space:]]*=' "$file" 2>/dev/null || true)"
        while IFS= read -r line; do
            [ -n "$line" ] || continue
            name="${line#*:}"
            name="${name%%=*}"
            name="${name#"${name%%[![:space:]]*}"}"
            tname="${name%"${name##*[![:space:]]}"}"
            exact=0
            if [ "$name" = "$tname" ] && { [ "$tname" = PROPOLIS_SENSOR_LOGS ] || [ "$tname" = PROPOLIS_SHIPPER_SENSOR_LOGS ]; }; then
                exact=1
            fi
            if [ "$exact" -eq 0 ]; then
                worst=fail
                finding fail "intake-list" "intake-name:$file:$tname" \
                    "$file sets '$name', which is not a variable anything reads (expected PROPOLIS_SENSOR_LOGS, or PROPOLIS_SHIPPER_SENSOR_LOGS on a collector, with no space before '=')" \
                    "rename it to PROPOLIS_SENSOR_LOGS in $file, then run: sudo systemctl restart propolis.service" manual
            fi
        done <<<"$hits"
    done
    if [ "$INTAKE_STATE" = present ]; then
        global intake-list "$worst" "${text:-present}"
    fi
}

# ---- gateway spool -------------------------------------------------------------------------

# The labels intake binds to one sensor (crates/sensor-wire/src/origin.rs bound_sensor: the name of
# every SENSORS row, and CRED_LABELS). config_check_test.rs holds this list to that file.
SPOOL_BOUND_LABELS="ssh telnet adb redis http ftp smtp tftp mqtt dns catchall vnc mysql mssql postgresql mongodb cred-vnc cred-mysql cred-mssql cred-pg cred-mongo"
# The names the daemon gives its own subsystems (crates/propolis/src/ops_alert/condition.rs
# DAEMON_SUBSYSTEMS). A tailer under one of them shares that subsystem's name in the supervisor,
# and the sensor-down alert never watches it. config_check_test.rs holds this list to that file.
SPOOL_SUBSYSTEM_NAMES="review feed virustotal fetcher console ops-monitor sample-retention listener-probe campaigns"
# Where gateway.service spools when gateway.env leaves PROPOLIS_GATEWAY_SPOOL_DIR unset.
GATEWAY_SPOOL_DEFAULT="${PROPOLIS_CC_GATEWAY_SPOOL_DIR:-/var/spool/propolis/gateway}"
# The most unlisted collectors given a finding each; the rest are counted in the row.
SPOOL_MAX_REPORTED=20
# How long an unlisted spool must have gone unwritten before "read to its end" is taken to mean
# its collector is gone. A capturing sensor writes a stats line every minute, so a collector that
# is still shipping writes its spool far more often than this; a spool written more recently may
# belong to a collector whose entry was removed by mistake, which is the case this check is for.
SPOOL_QUIET_SECS=600

# A spool directory name fit to print: cleaned, and cut at 64 characters, the most a certificate
# CommonName may hold (RFC 5280 ub-common-name), so nothing longer is a collector id anyway.
spool_name() {
    local s
    s="$(clean "$1")"
    if [ "${#s}" -gt 64 ]; then
        s="${s:0:64}..."
    fi
    printf '%s' "$s"
}

# spool_id_of PATH DIR RESOLVED_DIR: the collector id when PATH is DIR/<id>/events.jsonl, else
# nothing. The path is tried as written and canonicalized, so `//`, `./` or a symlinked spool
# directory still match the directory the gateway writes into. A path ending in `/` names no file
# (the daemon's open of `events.jsonl/` fails with ENOTDIR) and readlink -m would drop the slash,
# so such a path lists nothing.
spool_id_of() {
    local path="$1" p base rest
    case "$path" in /*) ;; *) return 0 ;; esac
    case "$path" in */) return 0 ;; esac
    for p in "$(readlink -m -- "$path" 2>/dev/null || true)" "$path"; do
        for base in "$3" "$2"; do
            [ -n "$p" ] && [ -n "$base" ] || continue
            rest="${p#"${base%/}"/}"
            [ "$rest" != "$p" ] || continue
            case "$rest" in
                */*/*) ;;
                ?*/events.jsonl)
                    printf '%s' "${rest%/events.jsonl}"
                    return 0
                    ;;
            esac
        done
    done
}

# spool_bound LABEL: the sensor a log under LABEL is bound to, or nothing for an unbound label.
spool_bound() {
    local w
    for w in $SPOOL_BOUND_LABELS; do
        if [ "$w" = "$1" ]; then
            case "$w" in
                cred-pg) printf 'postgresql' ;;
                cred-mongo) printf 'mongodb' ;;
                cred-*) printf '%s' "${w#cred-}" ;;
                *) printf '%s' "$w" ;;
            esac
            return 0
        fi
    done
}

# spool_subsystem NAME: succeeds when NAME is one of the daemon's own subsystem names.
spool_subsystem() {
    local w
    for w in $SPOOL_SUBSYSTEM_NAMES; do
        [ "$w" != "$1" ] || return 0
    done
    return 1
}

# env_file_value NAME FILE: the last assignment of NAME in FILE as systemd's EnvironmentFile=
# hands it to the unit: surrounding whitespace trimmed and one pair of surrounding quotes removed.
# read_env_var_in keeps trailing whitespace, so `DIR=/srv/spool ` would be read as another path.
env_file_value() {
    local line v
    line="$(grep -hE "^[[:space:]]*$1=" -- "$2" 2>/dev/null | tail -n 1)" || line=""
    [ -n "$line" ] || return 0
    v="$(trim "${line#*=}")"
    if [ "${#v}" -ge 2 ]; then
        case "$v" in
            \"*\" | \'*\') v="${v:1:${#v}-2}" ;;
        esac
    fi
    printf '%s' "$v"
}

# spool_read_state FILE CURSOR_DIR: how far intake read FILE, from the cursor the daemon keeps for
# it. The cursor is named by the SHA-256 of the file's resolved path, not by its label
# (crates/log-tailer/src/cursor.rs DurableCursor::cursor_file_path), so it outlives the entry that
# listed the file. Prints one of: `end` (read to its current size), `unread N` (N bytes written
# after the cursor), `none` (no cursor in that directory: not read, or the daemon keeps its
# cursors elsewhere), or `unknown REASON`.
spool_read_state() {
    local file="$1" cdir="$2" st inode size cur json c_inode c_offset
    st="$(stat -L -c '%i %s' -- "$file" 2>/dev/null)" || st=""
    inode="${st%% *}"
    size="${st##* }"
    if ! [[ "$inode" =~ ^[0-9]+$ ]] || ! [[ "$size" =~ ^[0-9]+$ ]]; then
        printf 'unknown %s could not be read with stat' "$file"
        return 0
    fi
    if [ ! -d "$cdir" ]; then
        printf 'none'
        return 0
    fi
    if [ ! -x "$cdir" ]; then
        printf 'unknown the cursor directory %s is not readable as this user' "$cdir"
        return 0
    fi
    cur="$cdir/$(printf '%s' "$(readlink -f -- "$file" 2>/dev/null || printf '%s' "$file")" | sha256sum | cut -d' ' -f1).json"
    if [ ! -e "$cur" ]; then
        printf 'none'
        return 0
    fi
    if ! json="$(cat -- "$cur" 2>/dev/null)"; then
        printf 'unknown its cursor %s is not readable as this user' "$cur"
        return 0
    fi
    c_inode="$(printf '%s' "$json" | sed -n 's/.*"inode":\([0-9][0-9]*\).*/\1/p')"
    c_offset="$(printf '%s' "$json" | sed -n 's/.*"offset":\([0-9][0-9]*\).*/\1/p')"
    if [ -z "$c_inode" ] || [ -z "$c_offset" ]; then
        printf 'unknown its cursor %s has no inode and offset' "$cur"
    elif [ "$c_inode" != "$inode" ]; then
        printf 'unknown its cursor %s is for inode %s, and the file is now inode %s' "$cur" "$c_inode" "$inode"
    elif [ "$c_offset" -gt "$size" ]; then
        printf 'unknown its cursor %s is at byte %s, past the file'"'"'s %s bytes, so the file was emptied after intake read it' "$cur" "$c_offset" "$size"
    elif [ "$c_offset" -eq "$size" ]; then
        printf 'end'
    else
        printf 'unread %s' "$((size - c_offset))"
    fi
}

# On a control plane the gateway accepts, acknowledges and spools every batch a collector ships,
# and the daemon ingests a spool only if PROPOLIS_SENSOR_LOGS lists it. A collector added, renamed
# or rebuilt without that entry has its evidence acknowledged and never ingested, and nothing else
# says so. Only a host with a gateway spool directory is checked; everywhere else this is silent.
check_gateway_spool() {
    local LC_ALL=C
    local genv="$ENV_DIR/gateway.env" penv="$ENV_DIR/propolis.env" configured="" sdir sdir_r
    if [ -e "$genv" ] && [ ! -r "$genv" ]; then
        global gateway-spool unknown "$genv not readable, so the spool directory is unknown"
        limit "gateway spool not checked: $genv is not readable as this user, so where the gateway spools is unknown; run as root"
        return 0
    fi
    if [ -r "$genv" ]; then
        configured="$(env_file_value PROPOLIS_GATEWAY_SPOOL_DIR "$genv")"
    fi
    sdir="${configured:-$GATEWAY_SPOOL_DEFAULT}"
    if [ -n "$configured" ] && [ ! -d "$sdir" ]; then
        # gateway.env names a spool, so this is a control plane: say the spool was not checked
        # rather than look like a host that has none.
        global gateway-spool unknown "PROPOLIS_GATEWAY_SPOOL_DIR in $genv is $(clean "$sdir"), which is not a directory: no collector has delivered a batch yet, or the path is wrong; collector spools were not checked"
        return 0
    fi
    # No spool directory: a single host or a collector, with nothing here to check.
    [ -d "$sdir" ] || return 0
    if [ ! -r "$sdir" ] || [ ! -x "$sdir" ]; then
        global gateway-spool unknown "$sdir not readable as this user"
        limit "gateway spool not checked: $sdir is not readable as this user, so a collector whose spool PROPOLIS_SENSOR_LOGS does not list would go unseen; run as root"
        return 0
    fi
    if [ -e "$penv" ] && [ ! -r "$penv" ]; then
        global gateway-spool unknown "$penv not readable"
        limit "gateway spool not checked: $penv is not readable as this user, so the spool cannot be compared with PROPOLIS_SENSOR_LOGS; run as root"
        return 0
    fi
    sdir_r="$(readlink -m -- "$sdir" 2>/dev/null)" || sdir_r="$sdir"

    local i id lp label lab sid bound relabel worst=ok n=0 ignored=0 unreadable=0 mislabelled=0
    local d name file st mtime size detail why subsys badname=0 ownid entry rs read lead
    local -a unlisted=() retired=()
    local -A listed=() trailing=()
    local restart newid cdir
    restart="sudo systemctl restart propolis.service && sudo $(q "$SCRIPT_DIR/watch-env.sh")"
    newid="give this collector a new id (docs/operations/split-deployment.md, Rebuilding a collector) and list $sdir/<new id>/events.jsonl under that id in PROPOLIS_SENSOR_LOGS in $penv, then run: $restart"
    # The daemon's cursor directory, the one check_cursors reads: a spool no entry lists any more
    # still has its cursor there, which tells whether intake read it to its end.
    cdir="${PROPOLIS_CC_CURSOR_DIR:-}"
    if [ -z "$cdir" ]; then
        [ ! -r "$penv" ] || cdir="$(read_env_var_in PROPOLIS_CURSOR_DIR "$penv")"
        cdir="${cdir:-/var/lib/propolis/cursors}"
    fi
    # Only the daemon's own list counts: a shipper.env list is a collector's, not this host's intake.
    if [ "$INTAKE_VAR" = PROPOLIS_SENSOR_LOGS ]; then
        for ((i = 0; i < ${#IN_PATH[@]}; i++)); do
            lp="${IN_PATH[$i]}"
            id="$(spool_id_of "$lp" "$sdir" "$sdir_r")"
            if [ -z "$id" ]; then
                # A spool path written with a trailing '/' lists nothing; remember the entry so
                # the spool's finding can say what is wrong with it.
                case "$lp" in
                    */)
                        id="$(spool_id_of "${lp%"${lp##*[!/]}"}" "$sdir" "$sdir_r")"
                        [ -z "$id" ] || trailing["$id"]="$(clean "${IN_LABEL[$i]}:$lp")"
                        ;;
                esac
                continue
            fi
            listed["$id"]=1
            label="${IN_LABEL[$i]}"
            bound="$(spool_bound "$label")"
            subsys=0
            if spool_subsystem "$label"; then subsys=1; fi
            # The collector id as the label is the convention, unless the id itself is a name
            # intake or the daemon treats specially: then relabelling cannot help, only a new id.
            ownid=0
            if [ "$label" = "$id" ]; then
                [ -n "$bound" ] || [ "$subsys" -eq 1 ] || continue
                ownid=1
                badname=$((badname + 1))
            else
                mislabelled=$((mislabelled + 1))
            fi
            lab="$(spool_name "$label")"
            sid="$(spool_name "$id")"
            if [ "$ownid" -eq 1 ] || [ -n "$(spool_bound "$id")" ] || spool_subsystem "$id"; then
                relabel="$newid"
            elif [[ "$id" =~ ^[A-Za-z0-9._-]{1,64}$ ]]; then
                relabel="in $INTAKE_FILE change the entry to $id:$lp (intake keeps its read position by path, so the new label does not read the spool again), then run: $restart"
            else
                relabel="in $INTAKE_FILE label the entry with the collector id, the spool directory's name, then run: $restart"
            fi
            if [ -n "$bound" ]; then
                worst=fail
                finding fail "gateway-spool" "spool-label-sensor:$lp" \
                    "PROPOLIS_SENSOR_LOGS entry '$lab:$lp' reads collector $sid's spool under the label '$lab', which names a sensor: intake binds the log to $bound alone, so every line in this collector's stream from any other sensor is refused and skipped, and lines already refused are not read again$(if [ "$ownid" -eq 1 ]; then printf '. The label is the collector id, as it should be, so the id itself is the problem: any other label would break the rule that a spool is labelled with its collector id, which also keys the collector'"'"'s capture counters'; fi)" \
                    "$relabel" manual
            elif [ "$subsys" -eq 1 ]; then
                if [ "$worst" = ok ]; then worst=warn; fi
                finding warn "gateway-spool" "spool-label-subsystem:$lp" \
                    "PROPOLIS_SENSOR_LOGS entry '$lab:$lp' reads collector $sid's spool under '$lab', the name of one of the daemon's own subsystems: its events are ingested, but the daemon supervises this tailer under the same name as that subsystem, so the sensor-down alert never watches it and a stop of either can be reported as the other" \
                    "$relabel" manual
            else
                if [ "$worst" = ok ]; then worst=warn; fi
                finding warn "gateway-spool" "spool-label-other:$lp" \
                    "PROPOLIS_SENSOR_LOGS entry '$lab:$lp' reads collector $sid's spool under the label '$lab' instead of its id: its events are still ingested (a label that is not a sensor's name binds the log to no one sensor), but intake's log lines and the sensor-down and intake-stalled alerts for this spool carry '$lab', and the collector's capture counters are stored under '$lab' and published on /metrics as collector=\"$lab\", so they name the wrong collector or none" \
                    "$relabel" manual
            fi
        done
    fi

    for d in "$sdir"/* "$sdir"/.[!.]* "$sdir"/..?*; do
        name="${d##*/}"
        # The gateway makes a collector directory only under a name that is a safe path component
        # (crates/gateway/src/state.rs is_safe_path_component): no control character, no
        # backslash, and it makes no symlinks. Anything else was not made by it and is no id.
        if [ -L "$d" ] || [ ! -d "$d" ]; then
            [ -L "$d" ] && ignored=$((ignored + 1))
            continue
        fi
        if [[ "$name" == *\\* ]] || [[ "$name" =~ [[:cntrl:]] ]]; then
            ignored=$((ignored + 1))
            continue
        fi
        n=$((n + 1))
        [ -z "${listed["$name"]+x}" ] || continue
        if [ ! -x "$d" ]; then
            unreadable=$((unreadable + 1))
            continue
        fi
        file="$d/events.jsonl"
        # A directory with no events file yet holds no evidence to lose.
        [ -f "$file" ] || continue
        sid="$(spool_name "$name")"
        entry="${trailing["$name"]:-}"
        rs="$(spool_read_state "$file" "$cdir")"
        st="$(stat -c '%Y %s' -- "$file" 2>/dev/null)" || st=""
        mtime="${st%% *}"
        size="${st##* }"
        quiet=""
        if [[ "$mtime" =~ ^[0-9]+$ ]]; then quiet=$((NOW - mtime)); fi
        # Read to its end, no longer listed and not written for a while: a collector retired or
        # rebuilt under a new id, whose spool stays until it is moved away. Nothing is lost, so
        # it is only counted. One written a moment ago is not taken for retired: its collector
        # may still be shipping, and its next batch would be acknowledged and never ingested.
        if [ -z "$entry" ] && [ "$rs" = end ] && [ -n "$quiet" ] && [ "$quiet" -ge "$SPOOL_QUIET_SECS" ]; then
            retired+=("$sid (last written $(human_age "$quiet") ago)")
            continue
        fi
        unlisted+=("$sid")
        worst=fail
        [ "${#unlisted[@]}" -le "$SPOOL_MAX_REPORTED" ] || continue
        detail=""
        if [ -n "$quiet" ] && [[ "$size" =~ ^[0-9]+$ ]]; then
            detail=" ($(human_bytes "$size"), last written $(human_age "$quiet") ago)"
        fi
        why=""
        if ! [[ "$name" =~ ^[A-Za-z0-9._-]{1,64}$ ]]; then
            why="its name is not a plain collector id (letters, digits, '.', '_' and '-', at most 64), so no entry is suggested"
        elif [ -n "$(spool_bound "$name")" ]; then
            why="its name is a sensor's name, which as a label would bind the spool to that one sensor, so no entry is suggested"
        elif spool_subsystem "$name"; then
            why="its name is one the daemon gives one of its own subsystems, which as a label would hide the spool from the sensor-down alert, so no entry is suggested"
        fi
        lead="the gateway is accepting and acknowledging collector $sid's evidence into $sdir/$sid/events.jsonl$detail, but no PROPOLIS_SENSOR_LOGS entry in $penv points at that file, so the daemon is not ingesting it and the collector counts it as delivered."
        case "$rs" in
            none) read=" Intake has no cursor for this file in $cdir: it has not read it, or keeps its cursors elsewhere." ;;
            end)
                if [ -n "$entry" ]; then
                    read=" Intake's cursor shows it read the file to its end before the entry changed, so only what arrives from now on is missed."
                else
                    read=" Intake's cursor shows it read the file to its end, but the file was written within the last $(human_age "$SPOOL_QUIET_SECS"), so the collector may still be shipping and what it sends from now on is not ingested. If the collector was retired or rebuilt under a new id, this finding clears once the file has gone unwritten that long."
                fi
                ;;
            unread\ *)
                read=" Intake read this file before it stopped being listed, and $(human_bytes "${rs#unread }") written to it since are not ingested."
                lead="the gateway accepted and acknowledged collector $sid's evidence into $sdir/$sid/events.jsonl$detail, but no PROPOLIS_SENSOR_LOGS entry in $penv points at that file now, so the daemon is not ingesting what was written after it stopped reading and the collector counts it as delivered."
                ;;
            *) read=" Whether intake read it before it stopped being listed could not be determined: ${rs#unknown }." ;;
        esac
        if [ -n "$entry" ]; then
            read="$read The entry '$entry' ends in '/', which names a directory, so the daemon's open of it fails with 'Not a directory' and it reads nothing."
        fi
        finding fail "gateway-spool" "spool-unlisted:$name" \
            "$lead$read Intake reads a newly listed log from its start (from its saved read position if the path was listed before), so what the file holds is ingested once it is listed${why:+; $why}" \
            "$(if [ -n "$entry" ]; then
                printf "in %s remove the trailing '/' from the entry %s, then run: %s" "$penv" "$entry" "$restart"
            elif [ -z "$why" ]; then
                printf 'append ,%s:%s to PROPOLIS_SENSOR_LOGS in %s, then run: %s' "$name" "$file" "$penv" "$restart"
            else
                printf '%s' "$newid"
            fi)" manual
    done

    if [ "$unreadable" -gt 0 ]; then
        if [ "$worst" = ok ]; then worst=unknown; fi
        limit "gateway spool: $unreadable collector directories under $sdir are not readable as this user and were not checked; run as root"
    fi
    local text="$n collectors in $sdir" shown="" k
    if [ "${#unlisted[@]}" -gt 0 ]; then
        for ((k = 0; k < ${#unlisted[@]} && k < 5; k++)); do shown="${shown:+$shown, }${unlisted[$k]}"; done
        if [ "${#unlisted[@]}" -gt 5 ]; then shown="$shown and $((${#unlisted[@]} - 5)) more"; fi
        text="$text, not in PROPOLIS_SENSOR_LOGS: $shown"
    fi
    if [ "${#retired[@]}" -gt 0 ]; then
        shown=""
        for ((k = 0; k < ${#retired[@]} && k < 3; k++)); do shown="${shown:+$shown, }${retired[$k]}"; done
        if [ "${#retired[@]}" -gt 3 ]; then shown="$shown and $((${#retired[@]} - 3)) more"; fi
        text="$text, ${#retired[@]} read to the end and no longer listed: $shown"
    fi
    if [ "$mislabelled" -gt 0 ]; then
        text="$text, $mislabelled listed under a label that is not the collector id"
    fi
    if [ "$badname" -gt 0 ]; then
        text="$text, $badname listed under an id that is a sensor's or a daemon subsystem's name"
    fi
    if [ "$ignored" -gt 0 ]; then
        text="$text, $ignored entries that are not collector directories ignored"
    fi
    global gateway-spool "$worst" "$text"
}

# Whether the watcher's own account can read $1, from the file's owner, group and mode. The
# check's own `-r` test answers for root in practice, and a watch.env at 0600 root:root passes
# it while propolis-watch cannot read the file (live, 2026-10-14).
watcher_can_read() {
    local owner group mode
    read -r owner group mode < <(stat -c '%U %G %a' -- "$1" 2>/dev/null) || return 0
    case "$mode" in '' | *[!0-7]*) return 0 ;; esac
    # The kernel picks ONE class (owner, else group, else other) and applies only its bits, so a
    # file the account owns at 0044 is unreadable to it although group and other can read it.
    if [ "$owner" = "$WATCH_ACCOUNT" ]; then
        [ $(( 8#$mode & 8#400 )) -ne 0 ]
    elif [ "$group" = "$WATCH_ACCOUNT" ]; then
        [ $(( 8#$mode & 8#040 )) -ne 0 ]
    else
        [ $(( 8#$mode & 8#004 )) -ne 0 ]
    fi
}

check_watcher() {
    local installed=0 worst=ok text parts=() src_line watch_line key_file
    if [ -x "$BIN_DIR/propolis-watch" ] || id -u propolis-watch >/dev/null 2>&1; then
        installed=1
    fi
    if [ "$installed" -eq 0 ]; then
        global watcher skip "propolis-watch not installed on this host"
        return 0
    fi
    local wenv="$ENV_DIR/watch.env"
    if [ ! -e "$wenv" ]; then
        worst=fail
        parts+=("watch.env missing")
        finding fail "watcher" "watch-env-missing" "$wenv does not exist: propolis-watch has no log list and exits" \
            "sudo $(q "$SCRIPT_DIR/watch-env.sh")"
    elif [ ! -r "$wenv" ]; then
        worst=unknown
        parts+=("watch.env unreadable")
        limit "watch.env not readable as this user"
    elif ! watcher_can_read "$wenv"; then
        worst=fail
        parts+=("watch.env not readable by $WATCH_ACCOUNT")
        finding fail "watcher" "watch-env-owner" "$wenv is not readable by the $WATCH_ACCOUNT account (it must be owned by root, group $WATCH_ACCOUNT, mode 0640): the watcher cannot read its log list and exits" \
            "sudo $(q "$SCRIPT_DIR/watch-env.sh")"
    else
        watch_line="$(grep -E '^PROPOLIS_SENSOR_LOGS=' "$wenv" 2>/dev/null | tail -n 1 || true)"
        if [ -z "$watch_line" ]; then
            worst=fail
            parts+=("watch.env has no PROPOLIS_SENSOR_LOGS")
            finding fail "watcher" "watch-env-empty" "$wenv sets no PROPOLIS_SENSOR_LOGS" "sudo $(q "$SCRIPT_DIR/watch-env.sh")"
        elif [ -r "$ENV_DIR/propolis.env" ]; then
            src_line="$(grep -E '^PROPOLIS_SENSOR_LOGS=' "$ENV_DIR/propolis.env" 2>/dev/null | tail -n 1 || true)"
            if [ "$src_line" = "$watch_line" ]; then
                parts+=("watch.env matches propolis.env")
            else
                worst=fail
                parts+=("watch.env differs from propolis.env")
                finding fail "watcher" "watch-env-drift" "$wenv differs from PROPOLIS_SENSOR_LOGS in propolis.env: the watcher follows a different list than the daemon" \
                    "sudo $(q "$SCRIPT_DIR/watch-env.sh")"
            fi
        else
            parts+=("watch.env present (propolis.env unreadable, drift not checked)")
            worst=unknown
        fi
    fi
    key_file="$WATCH_HOME/.ssh/authorized_keys"
    if [ -s "$key_file" ]; then
        parts+=("authorized key present")
    elif [ -e "$key_file" ]; then
        if [ "$worst" = ok ]; then worst=warn; fi
        parts+=("authorized_keys empty")
        finding warn "watcher" "watch-key-empty" "$key_file is empty: nobody can start the watcher" \
            "install the forced-command key per docs/operations/live-watch.md (template: deploy/watch-authorized-keys.example)" manual
    elif [ -d "$WATCH_HOME" ] && [ ! -x "$WATCH_HOME" ]; then
        parts+=("authorized_keys not readable")
        worst=unknown
        limit "watcher home not traversable as this user"
    else
        if [ "$worst" = ok ]; then worst=warn; fi
        parts+=("no authorized key")
        finding warn "watcher" "watch-key-missing" "$key_file does not exist: nobody can start the watcher" \
            "install the forced-command key per docs/operations/live-watch.md (template: deploy/watch-authorized-keys.example)" manual
    fi
    local p
    text=""
    for p in "${parts[@]}"; do text="${text:+$text, }$p"; done
    global watcher "$worst" "$text"
}

# An enabled or running sensor unit with no bind configured is the fingerprint of a misspelled
# bind variable: the sensor starts, finds nothing to bind and exits or idles.
check_unconfigured_units() {
    local b k have_row worst=ok list=""
    if [ "${#UNREADABLE_ENV[@]}" -gt 0 ]; then
        # An unreadable env file may be exactly the one holding the missing bind: say nothing
        # rather than accuse a sensor of having none.
        global units unknown "cannot tell which units lack a bind: ${#UNREADABLE_ENV[@]} env files unreadable"
        return 0
    fi
    for b in "${INSTALL_BINS[@]}"; do
        case "$b" in sensor-*) ;; *) continue ;; esac
        have_row=0
        for ((k = 0; k < ROW_COUNT; k++)); do
            if [ "${R_UNIT[$k]}" = "$b" ]; then have_row=1; fi
        done
        if [ "$have_row" -eq 1 ]; then continue; fi
        probe_unit "$b"
        if [ "${U_ACTIVE["$b"]}" = unavailable ]; then continue; fi
        if unit_is_enabled "$b" || [ "${U_ACTIVE["$b"]}" = active ]; then
            worst=fail
            list="${list:+$list, }$b"
            finding fail "units" "noconfig:$b" \
                "$b.service is enabled or running but no bind variable is set for it in $ENV_DIR (the sensor has nothing to bind; a misspelled variable name looks like this). List the bind variables the env files do set, compare them with deploy/sensor.env.example, fix the name, then run: sudo systemctl restart $b.service" \
                "sudo grep -H BIND $(q "$ENV_DIR")/*.env"
        fi
    done
    if [ "$worst" = ok ]; then
        global units ok "every enabled or running sensor unit has a configured bind"
    else
        global units "$worst" "enabled with no bind configured: $list"
    fi
}

# The widest mode an env file may have. fleet-listeners.env is generated, secret-free and written
# 0644 (deploy/fleet-listeners.sh); watch.env is written root:propolis-watch 0640 so the watcher's
# account can read its one line (deploy/watch-env.sh); every other env file carries a secret and
# is 0600 (docs/operations/secret-management.md).
# A blanket chmod 0600 over *.env breaks the watcher, which is why the finding text names both
# exceptions: it is the only text an operator reads before running the fix.
env_mode_limit() {
    case "${1##*/}" in
        fleet-listeners.env) printf '644' ;;
        watch.env) printf '640' ;;
        *) printf '600' ;;
    esac
}

# A group or other bit beyond the limit lets another account on the host read a secret. The
# sensor units deny themselves the files by mount, but nothing covers a shell account or an
# unrelated service, and a file's mode can be read without root even where its content cannot.
# A mode stricter than the limit (0400, or 0000 for a file being rotated) is not a finding.
check_env_files() {
    local f mode limit extra loose=() filled=0
    for f in "${ENV_FILES[@]}"; do
        # A file env-files.sh created empty is not configuration, and the two generated files
        # (a copy of one propolis.env line, the listener inventory) are not the operator's. An
        # unreadable file is counted as filled: its content is unknown, and UNREADABLE_ENV
        # already reports that limit.
        case "${f##*/}" in
            watch.env | fleet-listeners.env) ;;
            *)
                if [ ! -r "$f" ] || grep -Eq '^[[:space:]]*(export[[:space:]]+)?[A-Za-z_][A-Za-z0-9_]*=' -- "$f" 2>/dev/null; then
                    filled=$((filled + 1))
                fi
                ;;
        esac
        mode="$(stat -c %a -- "$f" 2>/dev/null)" || continue
        case "$mode" in '' | *[!0-7]*) continue ;; esac
        limit="$(env_mode_limit "$f")"
        extra=$(( 8#$mode & 8#077 & ~8#$limit ))
        if [ "$extra" -ne 0 ]; then
            loose+=("${f##*/}")
            finding fail "env-files" "env-mode:$f" \
                "$f is mode 0$mode, so accounts other than its owner can read or write it; it must be 0$limit (two files are meant to be wider and must NOT be chmod 0600: watch.env is 0640 root:propolis-watch so the watcher's account can read its one line, and the generated fleet-listeners.env is 0644; every other env file carries a secret: the database URL, the console password, vendor keys, a bind list another sensor need not see)" \
                "sudo chmod 0$limit $(q "$f")"
        fi
    done
    if [ "${#ENV_FILES[@]}" -eq 0 ]; then
        global env-files warn "no *.env files in $ENV_DIR"
        finding warn "env-files" "env-none" "no *.env files in $ENV_DIR: nothing is configured on this host" \
            "copy deploy/sensor.env.example and deploy/propolis.env.example to $ENV_DIR and fill them in (docs/operations/installation.md)" manual
    elif [ "${#loose[@]}" -gt 0 ]; then
        global env-files fail "${#ENV_FILES[@]} env files, readable or writable by other accounts: ${loose[*]}"
    elif [ "${#UNREADABLE_ENV[@]}" -gt 0 ]; then
        global env-files unknown "${#UNREADABLE_ENV[@]} of ${#ENV_FILES[@]} env files unreadable as this user"
    elif [ "$filled" -eq 0 ]; then
        global env-files warn "${#ENV_FILES[@]} env files, none sets anything"
        finding warn "env-files" "env-empty" "no env file in $ENV_DIR sets anything (provisioning creates them empty): nothing is configured on this host" \
            "copy deploy/sensor.env.example and deploy/propolis.env.example over the files in $ENV_DIR and fill them in (docs/operations/installation.md)" manual
    elif [ "$ROW_COUNT" -eq 0 ]; then
        global env-files ok "${#ENV_FILES[@]} env files, no sensor listener configured (a control-plane-only host)"
    else
        global env-files ok "${#ENV_FILES[@]} env files, $ROW_COUNT listeners configured"
    fi
}

# ---- run -----------------------------------------------------------------------------------

load_rotate_size
load_install_bins
detect_firewall
run_events
check_ledger_role

for ((idx = 0; idx < ROW_COUNT; idx++)); do
    check_listener "$idx"
done

check_env_files
check_rotation
check_backup
check_alerting
check_clock
check_spool_mounts
check_console_bind
check_syscall_filter
check_egress
check_binaries
check_intake_list
check_gateway_spool
check_cursors
check_unconfigured_units
check_watcher

# ---- totals --------------------------------------------------------------------------------

N_FAIL=0
N_WARN=0
for lvl in "${F_LEVEL[@]}"; do
    case "$lvl" in
        fail) N_FAIL=$((N_FAIL + 1)) ;;
        warn) N_WARN=$((N_WARN + 1)) ;;
    esac
done
STATUS=ok
EXIT_CODE=0
if [ "$N_FAIL" -gt 0 ]; then
    STATUS=fail
    EXIT_CODE=2
elif [ "$N_WARN" -gt 0 ] || [ "$UNKNOWN_COUNT" -gt 0 ]; then
    STATUS=warn
    EXIT_CODE=1
fi

row_status() {
    local i="$1" c lvl worst=ok
    for c in "${COLUMNS[@]}"; do
        lvl="$(cell_level "$i" "$c")"
        case "$lvl" in
            fail) worst=fail ;;
            warn) if [ "$worst" != fail ]; then worst=warn; fi ;;
            unknown) if [ "$worst" = ok ]; then worst=unknown; fi ;;
        esac
    done
    printf '%s' "$worst"
}

# ---- output --------------------------------------------------------------------------------

jstr() {
    local s
    s="$(clean "$1")"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    printf '"%s"' "$s"
}

emit_json() {
    local i c sep first
    printf '{"schema":1,"generated_at_epoch":%s,"env_dir":%s,"root":%s,' \
        "$NOW" "$(jstr "$ENV_DIR")" "$([ "$IS_ROOT" -eq 1 ] && echo true || echo false)"
    printf '"status":"%s","exit_code":%s,"counts":{"fail":%s,"warn":%s,"unknown":%s},' \
        "$STATUS" "$EXIT_CODE" "$N_FAIL" "$N_WARN" "$UNKNOWN_COUNT"
    printf '"firewall":{"kind":"%s","note":%s},' "$FW_KIND" "$(jstr "$FW_NOTE")"
    printf '"limited":['
    sep=""
    for c in "${LIMITED[@]}"; do
        printf '%s%s' "$sep" "$(jstr "$c")"
        sep=","
    done
    printf '],"listeners":['
    sep=""
    for ((i = 0; i < ROW_COUNT; i++)); do
        printf '%s{"sensor":%s,"protocol":%s,"bind":%s,"port":%s,"unit":%s,"status":"%s","checks":{' \
            "$sep" "$(jstr "${R_SENSOR[$i]}")" "$(jstr "${R_PROTO[$i]}")" "$(jstr "${R_ADDR[$i]}")" \
            "$([ "${R_BADBIND[$i]}" -eq 0 ] && echo "${R_PORT[$i]}" || echo null)" \
            "$(jstr "${R_UNIT[$i]}")" "$(row_status "$i")"
        first=""
        for c in "${COLUMNS[@]}"; do
            printf '%s"%s":{"state":"%s","text":%s}' "$first" "$c" "$(cell_level "$i" "$c")" "$(jstr "$(cell_text "$i" "$c")")"
            first=","
        done
        printf '}}'
        sep=","
    done
    printf '],"global":['
    sep=""
    for ((i = 0; i < ${#G_ID[@]}; i++)); do
        printf '%s{"id":%s,"state":"%s","text":%s}' "$sep" "$(jstr "${G_ID[$i]}")" "${G_LEVEL[$i]}" "$(jstr "${G_TEXT[$i]}")"
        sep=","
    done
    printf '],"findings":['
    sep=""
    for ((i = 0; i < ${#F_LEVEL[@]}; i++)); do
        printf '%s{"level":"%s","id":%s,"scope":%s,"message":%s,"fix":%s,"fix_kind":%s}' \
            "$sep" "${F_LEVEL[$i]}" "$(jstr "${F_ID[$i]}")" "$(jstr "${F_SCOPE[$i]}")" "$(jstr "${F_MSG[$i]}")" \
            "$(jstr "${F_FIX[$i]}")" "$(jstr "${F_KIND[$i]}")"
        sep=","
    done
    printf ']}\n'
}

mark() {
    case "$1" in
        ok) printf 'ok' ;;
        warn) printf 'WARN' ;;
        fail) printf 'FAIL' ;;
        unknown) printf '?' ;;
        *) printf '-' ;;
    esac
}

emit_text() {
    local i c w
    local -a widths=(14 4 4 6 8 3 6 6)
    local -a head=("LISTENER" "BIND" "UNIT" "LISTEN" "FIREWALL" "LOG" "INTAKE" "EVENTS")
    local -a vals
    local who="non-root"
    if [ "$IS_ROOT" -eq 1 ]; then who=root; fi
    printf 'Propolis configuration check (env %s, running as %s)\n\n' "$(clean "$ENV_DIR")" "$who"

    if [ "$ROW_COUNT" -gt 0 ]; then
        for ((i = 0; i < ROW_COUNT; i++)); do
            vals=("${R_SENSOR[$i]}/${R_PROTO[$i]}" "${R_ADDR[$i]}" "$(cell_text "$i" unit)" "$(cell_text "$i" listen)" \
                "$(cell_text "$i" firewall)" "$(cell_text "$i" log)" "$(cell_text "$i" intake)" "$(cell_text "$i" events)")
            for ((w = 0; w < 8; w++)); do
                if [ "${#vals[w]}" -gt "${widths[w]}" ]; then widths[w]="${#vals[w]}"; fi
            done
        done
        printf "%-${widths[0]}s  %-${widths[1]}s  %-${widths[2]}s  %-${widths[3]}s  %-${widths[4]}s  %-${widths[5]}s  %-${widths[6]}s  %-${widths[7]}s  %s\n" \
            "${head[@]}" "STATUS"
        for ((i = 0; i < ROW_COUNT; i++)); do
            vals=("${R_SENSOR[$i]}/${R_PROTO[$i]}" "${R_ADDR[$i]}" "$(cell_text "$i" unit)" "$(cell_text "$i" listen)" \
                "$(cell_text "$i" firewall)" "$(cell_text "$i" log)" "$(cell_text "$i" intake)" "$(cell_text "$i" events)")
            printf "%-${widths[0]}s  %-${widths[1]}s  %-${widths[2]}s  %-${widths[3]}s  %-${widths[4]}s  %-${widths[5]}s  %-${widths[6]}s  %-${widths[7]}s  %s\n" \
                "${vals[@]}" "$(mark "$(row_status "$i")")"
        done
        printf '\nfirewall: %s%s\n' "$FW_KIND" "${FW_NOTE:+ ($FW_NOTE)}"
        if [ "$EV_STATE" != ok ]; then
            printf 'events: skipped (%s)\n' "$EV_REASON"
        fi
    else
        printf 'No sensor listeners are configured in %s.\n' "$(clean "$ENV_DIR")"
    fi

    printf '\nHOST\n'
    for ((i = 0; i < ${#G_ID[@]}; i++)); do
        printf '  %-5s %-13s %s\n' "$(mark "${G_LEVEL[$i]}")" "${G_ID[$i]}" "${G_TEXT[$i]}"
    done

    if [ "${#F_LEVEL[@]}" -gt 0 ]; then
        printf '\nFINDINGS (%s)\n' "${#F_LEVEL[@]}"
        for ((i = 0; i < ${#F_LEVEL[@]}; i++)); do
            printf '  %s  %s: %s\n' "$(mark "${F_LEVEL[$i]}")" "${F_SCOPE[$i]}" "${F_MSG[$i]}"
            if [ -n "${F_FIX[$i]}" ]; then
                if [ "${F_KIND[$i]}" = manual ]; then
                    printf '        do:  %s\n' "${F_FIX[$i]}"
                else
                    printf '        fix: %s\n' "${F_FIX[$i]}"
                fi
            fi
        done
    fi

    if [ "${#LIMITED[@]}" -gt 0 ]; then
        printf '\nLIMITED CHECKS (reported as ?, never as a pass)\n'
        for c in "${LIMITED[@]}"; do
            printf '  - %s\n' "$c"
        done
    fi

    printf '\nSUMMARY: %s failure(s), %s warning(s), %s unknown check(s): %s\n' "$N_FAIL" "$N_WARN" "$UNKNOWN_COUNT" "$STATUS"
}

if [ "$JSON" -eq 1 ]; then
    emit_json
else
    emit_text
fi

if [ "$REPORT_ONLY" -eq 1 ]; then
    exit 0
fi
exit "$EXIT_CODE"
