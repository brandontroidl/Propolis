#!/usr/bin/env bash
#
# Split the database roles of a host whose PostgreSQL is on the same machine, so that the daemon
# can append to the event ledger and cannot change it. This is the procedure of
# docs/operations/database-roles.md as one command: everything that can be checked is checked
# before the daemon stops, and a step that fails afterwards is undone.
#
# The daemon keeps the login it has: propolis.env is read and never written. The role that will own
# the tables gets no password. PostgreSQL lets root, and no other account, be that role over its
# local socket, so /etc/propolis/migrate.env holds no secret.
#
# Usage: split-db-roles.sh [--apply]
#   (no flag)  check this host and say what --apply would do; changes nothing
#   --apply    do it (the daemon is stopped for a few seconds; the sensors keep logging)
# Run as root. Safe to repeat: on a host already split it says so and exits 0.
#
# Environment (tests only):
#   PROPOLIS_SPLIT_ROOT  find /etc/propolis and the installed programs under this directory

set -euo pipefail
umask 077

APPLY=0
case "${1:-}" in
    "") ;;
    --apply) APPLY=1 ;;
    *) echo "usage: $0 [--apply]" >&2; exit 2 ;;
esac
[ "$#" -le 1 ] || { echo "usage: $0 [--apply]" >&2; exit 2; }

ROOT="${PROPOLIS_SPLIT_ROOT:-}"
OWNER=propolis_owner
MAP=propolis-owner
ENV_DIR="$ROOT/etc/propolis"
BIN="$ROOT/usr/local/bin/propolis"
MIGRATE="$ROOT/usr/local/sbin/propolis-migrate"
BACKUP="$ROOT/usr/local/sbin/propolis-backup"

die() { echo "error: $*" >&2; exit 1; }
say() { echo "==> $*"; }

[ "$(id -u)" -eq 0 ] || die "must run as root"
cd /

# --- what this host is ---------------------------------------------------------------------

if [ -r "$ENV_DIR/role" ] && [ "$(tr -d '[:space:]' < "$ENV_DIR/role")" = collector ]; then
    die "this host is a collector: it has no database"
fi
[ -x "$BIN" ] && [ -x "$MIGRATE" ] && [ -x "$BACKUP" ] \
    || die "propolis, propolis-migrate or propolis-backup is not installed; run deploy/upgrade.sh first"
grep -q -a -F 'usage: propolis migrate' "$BIN" \
    || die "$BIN has no migrate subcommand; run deploy/upgrade.sh first"

# The value systemd would load, as migrate.sh reads it.
RUNTIME_URL="$(sed -n 's/^DATABASE_URL=//p' "$ENV_DIR/propolis.env" | tail -n 1)"
RUNTIME_URL="${RUNTIME_URL%\"}"; RUNTIME_URL="${RUNTIME_URL#\"}"
RUNTIME_URL="${RUNTIME_URL%\'}"; RUNTIME_URL="${RUNTIME_URL#\'}"
[ -n "$RUNTIME_URL" ] || die "no DATABASE_URL in $ENV_DIR/propolis.env"

# One query as the daemon's role. pg-exec hands psql the URL in its environment, so the password
# is on no command line.
as_daemon() {
    DATABASE_URL="$RUNTIME_URL" "$BIN" pg-exec psql -X -A -t -v ON_ERROR_STOP=1 -c "$1"
}
# One query as the superuser, over the local socket. $1 is the database.
as_super() {
    runuser -u postgres -- psql -X -A -t -v ON_ERROR_STOP=1 -d "$1" -c "$2"
}

who="$(as_daemon "SELECT current_user, current_database(), pg_postmaster_start_time()")" \
    || die "cannot connect with the DATABASE_URL in $ENV_DIR/propolis.env"
IFS='|' read -r RUNTIME DB started <<<"$who"
for name in "$RUNTIME" "$DB"; do
    [[ "$name" =~ ^[a-z_][a-z0-9_]*$ ]] \
        || die "'$name' is not a plain lower-case name; follow docs/operations/database-roles.md by hand"
done
[ "$RUNTIME" != "$OWNER" ] || die "the daemon already connects as $OWNER, which must be root's role alone"

if [ -e "$ENV_DIR/migrate.env" ]; then
    if "$MIGRATE" --configured; then
        "$MIGRATE" --check || die "$ENV_DIR/migrate.env names an owner role but the split is not complete: docs/operations/database-roles.md steps 3 to 7"
        say "the roles are already split; nothing to do"
        exit 0
    fi
fi

local_start="$(as_super "$DB" "SELECT pg_postmaster_start_time()" 2>/dev/null)" \
    || die "cannot connect to database $DB as the postgres superuser over the local socket"
[ "$local_start" = "$started" ] \
    || die "DATABASE_URL points at another PostgreSQL server than the one on this host; follow docs/operations/database-roles.md by hand"

super="$(as_super "$DB" "SELECT rolsuper FROM pg_roles WHERE rolname = '$RUNTIME'")"
[ "$super" = f ] || die "role $RUNTIME is a superuser. Check that nothing else relies on that, then: runuser -u postgres -- psql -c 'ALTER ROLE $RUNTIME NOSUPERUSER' and run this again"

IFS='|' read -r HBA IDENT sockets port version <<<"$(as_super "$DB" \
    "SELECT current_setting('hba_file'), current_setting('ident_file'), current_setting('unix_socket_directories'), current_setting('port'), current_setting('server_version_num')")"
SOCKET="${sockets%%,*}"
[[ "$SOCKET" =~ ^/[A-Za-z0-9_./-]+$ ]] && [[ "$port" =~ ^[0-9]{1,5}$ ]] \
    || die "PostgreSQL's socket directory and port could not be read ('$sockets', '$port')"
[ -f "$HBA" ] && [ -f "$IDENT" ] || die "cannot find $HBA and $IDENT"

OWNER_URL="postgres://$OWNER@localhost:$port/$DB?host=$SOCKET"
HBA_LINE="local   $DB   $OWNER   peer map=$MAP"
IDENT_LINE="$MAP   root   $OWNER"

# The number of lines PostgreSQL cannot read in the two files as they are on disk.
file_errors() {
    local sql="SELECT count(*) FROM pg_hba_file_rules WHERE error IS NOT NULL"
    [ "$version" -lt 150000 ] \
        || sql="SELECT ($sql) + (SELECT count(*) FROM pg_ident_file_mappings WHERE error IS NOT NULL)"
    as_super "$DB" "$sql"
}
[ "$(file_errors)" = 0 ] || die "$HBA or $IDENT already has a line PostgreSQL cannot read; fix that first"

owners="$(as_super "$DB" "SELECT string_agg(DISTINCT pg_get_userbyid(relowner), ' ') FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r', 'p', 'S', 'v', 'm')")"
size="$(as_super "$DB" "SELECT pg_size_pretty(pg_database_size('$DB'))")"

cat <<PLAN
This host can be split.
    PostgreSQL        $((version / 10000)), port $port, socket $SOCKET
    database          $DB ($size)
    daemon's role     $RUNTIME, not a superuser; its login and propolis.env stay as they are
    tables owned by   $owners

--apply will:
    1. take a backup
    2. create role $OWNER, with no password, and let root alone use it:
         $HBA    + $HBA_LINE
         $IDENT  + $IDENT_LINE
    3. try that login while the daemon still runs
    4. stop propolis, give the tables to $OWNER, set what $RUNTIME may do, check, start propolis
A step that fails is undone and propolis is started again.
PLAN
if [ "$APPLY" -eq 0 ]; then
    echo
    echo "Nothing was changed. To do it: $0 --apply"
    exit 0
fi

# --- apply ---------------------------------------------------------------------------------

say "taking a backup"
"$BACKUP" --reason pre-upgrade || die "the backup failed; nothing was changed"

SAVED="$(mktemp -d)"
cp -p -- "$HBA" "$SAVED/hba"
cp -p -- "$IDENT" "$SAVED/ident"
FILES=0 STOPPED=0 MOVED=0 DONE=0

undo() {
    local status=$?
    trap - EXIT
    set +e
    if [ "$DONE" -eq 1 ]; then
        rm -rf -- "$SAVED"
        exit "$status"
    fi
    [ "$status" -ne 0 ] || status=1
    echo "error: that step failed; putting things back" >&2
    local undone=1
    if [ "$MOVED" -eq 1 ]; then
        systemctl stop propolis.service
        # The owner's privileges come along with the tables, so the revoke the migrations made on
        # the ledger is made again.
        as_super "$DB" "REASSIGN OWNED BY $OWNER TO $RUNTIME; REVOKE UPDATE, DELETE, TRUNCATE ON event FROM $RUNTIME" >/dev/null || undone=0
    fi
    rm -f -- "$ENV_DIR/migrate.env"
    if [ "$FILES" -eq 1 ]; then
        # Written into the files that are there, which keeps their owner and mode.
        cat "$SAVED/hba" > "$HBA" || undone=0
        cat "$SAVED/ident" > "$IDENT" || undone=0
        as_super "$DB" "SELECT pg_reload_conf()" >/dev/null || undone=0
    fi
    if [ "$STOPPED" -eq 1 ]; then
        systemctl start propolis.service && systemctl is-active --quiet propolis.service || undone=0
    fi
    if [ "$undone" -eq 1 ]; then
        rm -rf -- "$SAVED"
        echo "The host is as it was before (role $OWNER may remain; it owns nothing). propolis is running." >&2
    else
        echo "NOT everything could be put back. The two PostgreSQL files as they were are in $SAVED; see 'Going back to one role' in docs/operations/database-roles.md, then: systemctl start propolis" >&2
    fi
    exit "$status"
}
trap undo EXIT
# A dropped SSH session must not leave the daemon stopped half way.
trap '' HUP
trap 'exit 130' INT TERM

say "creating role $OWNER and letting root use it over the local socket"
[ "$(as_super "$DB" "SELECT count(*) FROM pg_roles WHERE rolname = '$OWNER'")" = 1 ] \
    || as_super "$DB" "CREATE ROLE $OWNER LOGIN" >/dev/null
FILES=1
# The first rule that matches decides, so the line goes above the first rule of any kind.
if ! grep -q -x -F -- "$HBA_LINE" "$HBA"; then
    awk -v line="$HBA_LINE" '
        !done && /^[[:space:]]*(local|host|include)/ {
            print "# Propolis: root, and no other account, may be the role that owns the schema."
            print line
            done = 1
        }
        { print }
        END { if (!done) print line }' "$SAVED/hba" > "$SAVED/hba.new"
    cat "$SAVED/hba.new" > "$HBA"
fi
grep -q -x -F -- "$IDENT_LINE" "$IDENT" \
    || printf '\n# Propolis: map name, OS account, database role.\n%s\n' "$IDENT_LINE" >> "$IDENT"
# Asked before the reload: the view reads the files, not what the server is running with.
[ "$(file_errors)" = 0 ] || { echo "error: PostgreSQL cannot read the new line" >&2; exit 1; }
as_super "$DB" "SELECT pg_reload_conf()" >/dev/null

say "trying the new login"
as_owner() { DATABASE_URL="$OWNER_URL" "$@" pg-exec psql -X -A -t -c 'SELECT current_user' 2>/dev/null; }
for try in 1 2 3 4 5; do
    [ "$(as_owner "$BIN" || true)" != "$OWNER" ] || break
    [ "$try" -lt 5 ] || { echo "error: root cannot connect as $OWNER" >&2; exit 1; }
    sleep 1
done
if [ -n "$(as_owner runuser -u propolis -- "$BIN" || true)" ]; then
    echo "error: the daemon's account can connect as $OWNER too, which would make the split worthless; another rule in $HBA or $IDENT lets it" >&2
    exit 1
fi

say "stopping propolis (the sensors keep logging)"
STOPPED=1
systemctl stop propolis.service
for try in $(seq 1 15); do
    left="$(as_super "$DB" "SELECT count(*) FROM pg_stat_activity WHERE datname = '$DB' AND usename = '$RUNTIME'")"
    [ "$left" != 0 ] || break
    sleep 1
done

say "giving the tables to $OWNER"
MOVED=1
runuser -u postgres -- env "PROPOLIS_ADMIN_DATABASE_URL=postgres://postgres@${SOCKET//\//%2F}:$port/$DB" \
    "$BIN" migrate --init-roles --owner "$OWNER" --runtime "$RUNTIME"
printf '# Written by deploy/split-db-roles.sh. No password: PostgreSQL lets root be this role over its socket.\nPROPOLIS_MIGRATE_DATABASE_URL=%s\n' \
    "$OWNER_URL" > "$ENV_DIR/migrate.env"
chmod 0600 "$ENV_DIR/migrate.env"

say "setting what $RUNTIME may do, and checking it"
"$MIGRATE"
"$MIGRATE" --check
# The nightly backup reads everything as the daemon's role.
unread="$(as_daemon "SELECT count(*) FROM pg_class WHERE relnamespace = 'public'::regnamespace AND ((relkind IN ('r', 'p', 'v', 'm') AND NOT has_table_privilege(oid, 'SELECT')) OR (relkind = 'S' AND NOT has_sequence_privilege(oid, 'SELECT')))")"
[ "$unread" = 0 ] || { echo "error: role $RUNTIME cannot read $unread tables or sequences, so the backup would fail" >&2; exit 1; }

say "starting propolis"
systemctl start propolis.service
# It exits within a moment if it does not accept the schema or its grants.
sleep 5
systemctl is-active --quiet propolis.service \
    || { journalctl -u propolis.service -n 15 --no-pager >&2 || true; exit 1; }

DONE=1
say "done: $RUNTIME can append to the ledger and cannot change it. Upgrades now migrate as $OWNER by themselves"
