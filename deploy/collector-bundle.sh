#!/usr/bin/env bash
#
# Packs everything one new collector needs into a single file, on the control plane. The collector
# runs deploy/collector-join.sh on it (docs/operations/split-deployment.md, "The short way").
#
# The bundle holds the CA certificate, this collector's own certificate and key, a filled-in
# shipper.env, the shared canary.env if there is one, and a copy of the env file of every sensor
# this host runs, so the new site presents the same services. What belongs to this host is taken
# out of the copies: its WAN maps, its persona hostname, its proxy settings and its addresses (a
# bind on this host's own address becomes a placeholder the collector fills in with its own).
#
# It never reads propolis.env, and refuses to pack a database URL, a vendor key or a console
# setting: a collector must hold no central secret.
#
# The first run creates the CA in /root/propolis-certs and prints how to install the gateway's half.
# Later runs add a collector to it. Nothing running is touched.
#
# Usage: sudo ./collector-bundle.sh --gateway IP:PORT [--gateway-name NAME] [--sensors "ssh http"] ID
#   --gateway       the address collectors dial: this host's, with the gateway's port
#   --gateway-name  the name in the gateway's certificate; only used when the CA is created
#                   (default gateway.propolis.internal; it need not resolve)
#   --sensors       which sensors to run there (default: the ones enabled on this host)
# Environment:
#   PROPOLIS_ROOT         prefix for every path, for tests
#   PROVISION_CERTS_BIN   provision-certs (default <repo>/target/release/provision-certs)

set -euo pipefail
umask 077

ROOT="${PROPOLIS_ROOT:-}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROVISION="${PROVISION_CERTS_BIN:-$SCRIPT_DIR/../target/release/provision-certs}"
CERTS="$ROOT/root/propolis-certs"
ENV_DIR="$ROOT/etc/propolis"
ALL_SENSORS=(catchall ssh telnet redis adb http ftp smtp tftp mqtt dns cred)

die() { echo "error: $*" >&2; exit 1; }
usage() { sed -n 's/^# \(Usage:.*\)/\1/p' "$0" >&2; exit 2; }

GATEWAY="" NAME=gateway.propolis.internal SENSORS="" ID=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        --gateway) [ "$#" -ge 2 ] || usage; GATEWAY="$2"; shift ;;
        --gateway-name) [ "$#" -ge 2 ] || usage; NAME="$2"; shift ;;
        --sensors) [ "$#" -ge 2 ] || usage; SENSORS="$2"; shift ;;
        -*) usage ;;
        *) [ -z "$ID" ] || usage; ID="$1" ;;
    esac
    shift
done
[ -n "$ID" ] && [ -n "$GATEWAY" ] || usage
[ -n "$ROOT" ] || [ "$(id -u)" -eq 0 ] || die "must run as root"
[[ "$ID" =~ ^[a-z0-9][a-z0-9-]{0,62}$ ]] || die "the collector id must be lowercase letters, digits and hyphens"
[[ "$GATEWAY" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}:[0-9]{4,5}$ ]] ||
    die "--gateway must be a literal IPv4 address and a port of 1024 or above: the shipper resolves no names"
# Intake binds a log named after a sensor, or after one of the daemon's own parts, to that alone.
case " ${ALL_SENSORS[*]} vnc mysql mssql postgresql mongodb cred-vnc cred-mysql cred-mssql cred-pg cred-mongo ca gateway local intake review feed fetch console " in
    *" $ID "*) die "'$ID' is a name Propolis uses itself; pick a site name" ;;
esac
[ -x "$PROVISION" ] || die "$PROVISION is not built: run cargo build --release"

if [ -z "$SENSORS" ]; then
    for s in "${ALL_SENSORS[@]}"; do
        if systemctl is-enabled --quiet "sensor-$s.service" 2>/dev/null; then SENSORS+="$s "; fi
    done
    [ -n "$SENSORS" ] || die "no sensor is enabled on this host to copy from; name them with --sensors"
fi
read -ra SENSORS <<< "$SENSORS"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir "$WORK/b" "$WORK/b/env"

# ---- sensor env files ----

mapfile -t OWN < <(ip -o -4 addr show scope global 2>/dev/null | awk '{sub(/\/.*/, "", $4); print $4}')
# The value of NAME in FILE, as systemd reads it: last one wins, surrounding quotes dropped.
value_of() { sed -n "s/^[[:space:]]*$1=//p" "$2" | tail -n 1 | sed 's/[[:space:]]*$//; s/^"\(.*\)"$/\1/; s/^'\''\(.*\)'\''$/\1/'; }

LOGS=""
for s in "${SENSORS[@]}"; do
    case " ${ALL_SENSORS[*]} " in *" $s "*) ;; *) die "no sensor is called '$s'" ;; esac
    src="$ENV_DIR/$s.env" out="$WORK/b/env/$s.env"
    [ -s "$src" ] || die "$src is missing or empty, so there is nothing to copy for sensor-$s"
    if grep -qE '^[[:space:]]*(DATABASE_URL|PROPOLIS_(VT|VENDOR|CONSOLE|OPS)_[A-Z_]*)=' "$src"; then
        die "$src holds a central secret, which must never reach a collector; remove it there first"
    fi
    # Settings that describe this host, not the sensor. The WAN map's public address may appear
    # elsewhere in the file, so it is read before the line goes.
    mapfile -t wan < <(value_of '[A-Z_]*_WAN_MAP' "$src" | tr ',' '\n' | sed -n 's/^.*=//p')
    grep -vE '^[[:space:]]*(#|$)|^[[:space:]]*([A-Z_]+_WAN_MAP|PROPOLIS_HOSTNAME|PROPOLIS_COLLECTOR_ID|PROPOLIS_CANARY_KEY|PROPOLIS_HTTP_(UPSTREAM|TRUSTED_PROXIES|PROXY_)[A-Z_]*)=' "$src" > "$out" || true
    for a in "${OWN[@]}"; do [ -n "$a" ] && sed -i "s/\b${a//./\\.}\b/@LOCAL@/g" "$out"; done
    for a in "${wan[@]}"; do [ -n "$a" ] && sed -i "s/\b${a//./\\.}\b/@PUBLIC@/g" "$out"; done
    if grep -qE '^[^#]*_(BIND|BIND_ADDRS)=.*\[[0-9a-fA-F]*:[0-9a-fA-F:]*[0-9a-fA-F]+\]' "$out"; then
        die "$src binds a specific IPv6 address, which this script does not translate; set up sensor-$s there by hand"
    fi
    up="${s^^}"
    # One hostname per site, so the sites do not all introduce themselves alike.
    {
        printf 'PROPOLIS_%s_WAN_MAP=@LOCAL@=@PUBLIC@\n' "$up"
        printf 'PROPOLIS_COLLECTOR_ID=%s\n' "$ID"
        printf 'PROPOLIS_HOSTNAME=srv-%s\n' "$(printf '%s' "$ID" | sha256sum | cut -c1-4)"
    } >> "$out"
    if [ "$s" = cred ]; then
        dir="$(value_of PROPOLIS_CRED_LOG_DIR "$out")"
        for p in VNC:vnc MYSQL:mysql MSSQL:mssql PG:postgresql MONGO:mongodb; do
            [ -n "$(value_of "PROPOLIS_CRED_${p%%:*}_BIND" "$out")" ] || continue
            n="${p%%:*}"
            LOGS+=",cred-${n,,}:${dir:-/var/log/propolis/cred}/${p#*:}.jsonl"
        done
    else
        path="$(value_of "PROPOLIS_${up}_LOG_PATH" "$out")"
        if [ -z "$path" ]; then
            path="/var/log/propolis/$s/events.jsonl"
            # sensor-catchall alone has a relative default.
            [ "$s" != catchall ] || printf 'PROPOLIS_CATCHALL_LOG_PATH=%s\n' "$path" >> "$out"
        fi
        LOGS+=",$s:$path"
    fi
done
if [ -s "$ENV_DIR/canary.env" ]; then
    grep -E '^[[:space:]]*PROPOLIS_CANARY_KEY=' "$ENV_DIR/canary.env" > "$WORK/b/env/canary.env" || rm -f "$WORK/b/env/canary.env"
fi

# ---- certificates, last, so a refusal above issues nothing ----

FIRST=0
if [ ! -e "$CERTS/ca.key" ]; then
    [ ! -e "$CERTS/ca.crt" ] ||
        die "$CERTS holds a CA without its key, made before the key was kept; move the directory aside and run again for a new CA"
    install -d -m 0700 "$CERTS"
    "$PROVISION" "$CERTS" "$NAME" "$ID" > /dev/null
    FIRST=1
elif [ ! -e "$CERTS/$ID.crt" ]; then
    "$PROVISION" --add-collector "$CERTS" "$ID" > /dev/null
elif [ ! -e "$CERTS/$ID.key" ]; then
    die "$ID already has a certificate and its key is gone from here, so it was delivered; to replace that collector, first run: $PROVISION --revoke-collector $CERTS $ID"
fi
NAME="$(openssl x509 -in "$CERTS/gateway.crt" -noout -subject -nameopt RFC2253 | sed 's/^subject=//; s/^CN=//')"

cat > "$WORK/b/env/shipper.env" <<ENV
PROPOLIS_SHIPPER_GATEWAY_ADDR=$GATEWAY
PROPOLIS_SHIPPER_GATEWAY_DNS=$NAME
PROPOLIS_SHIPPER_CA_CERT_PATH=/etc/propolis/certs/ca.crt
PROPOLIS_SHIPPER_CLIENT_CERT_PATH=/etc/propolis/certs/$ID.crt
PROPOLIS_SHIPPER_CLIENT_KEY_PATH=/etc/propolis/certs/$ID.key
PROPOLIS_COLLECTOR_ID=$ID
PROPOLIS_SHIPPER_SENSOR_LOGS=${LOGS#,}
RUST_LOG=info,rustls=error
ENV
printf '%s\n' "$ID" > "$WORK/b/id"
cp "$CERTS/ca.crt" "$CERTS/$ID.crt" "$CERTS/$ID.key" "$WORK/b/"
tar -C "$WORK/b" --owner=0 --group=0 -cf "$CERTS/.$ID.tar.new" .
mv "$CERTS/.$ID.tar.new" "$CERTS/$ID.tar"

echo "==> $CERTS/$ID.tar: sensors ${SENSORS[*]}, gateway $GATEWAY"
if [ "$FIRST" -eq 1 ]; then
    cat <<TXT

A new CA was created. Install the gateway's half once, on this host:
  install -m 0644 $CERTS/ca.crt $CERTS/ca.crl $CERTS/gateway.crt /etc/propolis/certs/
  install -m 0600 -o propolis-gateway -g propolis-gateway $CERTS/gateway.key /etc/propolis/certs/
TXT
fi
cat <<TXT

Next, for $ID:
  1. add to PROPOLIS_SENSOR_LOGS in /etc/propolis/propolis.env, then restart propolis:
       $ID:/var/spool/propolis/gateway/$ID/events.jsonl
  2. let the collector's address reach port ${GATEWAY##*:} here
  3. copy $CERTS/$ID.tar to the collector and run deploy/collector-join.sh on it there
  4. once it has joined: rm $CERTS/$ID.tar $CERTS/$ID.key
The bundle holds a private key: send it over SSH and nothing else.
TXT
