#!/usr/bin/env bash
#
# Turns a host set up with `install.sh --role collector` into a working collector, from the bundle
# deploy/collector-bundle.sh made on the control plane.
#
# Every check comes before the first change: the bundle is whole, the certificate matches its key
# and id, the gateway answers, and no other program holds a port a sensor needs. The usual clash is
# this host's own SSH server on port 22. This script does not move it: a mistake there locks you
# out, so it stops and says so.
#
# Then it installs the certificates and env files (keeping any it replaces beside them as
# NAME.env.before-join), starts the sensors and the shipper, and waits until the gateway has
# acknowledged a batch. Safe to run again.
#
# Usage: sudo ./collector-join.sh [--public-ip IP] [--check] BUNDLE.tar
#   --public-ip  this host's public address, needed only behind NAT
#   --check      run the checks and change nothing
# Environment:
#   PROPOLIS_ROOT   prefix for every path, for tests
#   JOIN_WAIT_SECS  how long to wait for the first acknowledged batch (default 120)

set -euo pipefail
umask 077

ROOT="${PROPOLIS_ROOT:-}"
ENV_DIR="$ROOT/etc/propolis"
CERT_DIR="$ENV_DIR/certs"
STATE_DIR="$ROOT/var/lib/propolis/shipper/state"

die() { echo "error: $*" >&2; echo "nothing was changed" >&2; exit 1; }
usage() { sed -n 's/^# \(Usage:.*\)/\1/p' "$0" >&2; exit 2; }

PUBLIC="" CHECK=0 BUNDLE=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        --public-ip) [ "$#" -ge 2 ] || usage; PUBLIC="$2"; shift ;;
        --check) CHECK=1 ;;
        -*) usage ;;
        *) [ -z "$BUNDLE" ] || usage; BUNDLE="$1" ;;
    esac
    shift
done
[ -n "$BUNDLE" ] || usage
[ -n "$ROOT" ] || [ "$(id -u)" -eq 0 ] || die "must run as root"
[ -f "$BUNDLE" ] || die "$BUNDLE is not a file"
[ "$(cat "$ENV_DIR/role" 2>/dev/null)" = collector ] ||
    die "this host is not set up as a collector: run deploy/install.sh --role collector first"
[ ! -s "$ENV_DIR/propolis.env" ] ||
    die "$ENV_DIR/propolis.env exists, and a collector must hold no database credential"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
# Only the names a bundle has, and only plain files and directories.
if tar -tvf "$BUNDLE" | grep -vqE '^[-d]'; then die "$BUNDLE holds something other than plain files"; fi
if tar -tf "$BUNDLE" | grep -vqE '^\./(env/)?([a-z0-9-]+(\.(crt|key|env))?)?$'; then die "$BUNDLE is not a collector bundle"; fi
tar -C "$WORK" --no-same-owner -xf "$BUNDLE"
ID="$(cat "$WORK/id" 2>/dev/null)" || die "$BUNDLE is not a collector bundle"
[[ "$ID" =~ ^[a-z0-9][a-z0-9-]{0,62}$ ]] || die "the bundle's collector id is not valid"
for f in ca.crt "$ID.crt" "$ID.key" env/shipper.env; do [ -s "$WORK/$f" ] || die "the bundle has no $f"; done

[ "$(openssl x509 -in "$WORK/$ID.crt" -noout -pubkey)" = "$(openssl pkey -in "$WORK/$ID.key" -pubout)" ] ||
    die "the certificate and key in the bundle do not belong together"
openssl verify -CAfile "$WORK/ca.crt" "$WORK/$ID.crt" > /dev/null 2>&1 ||
    die "the certificate in the bundle is not signed by its CA"

held="$(sed -n 's/^PROPOLIS_COLLECTOR_ID=//p' "$ENV_DIR/shipper.env" 2>/dev/null || true)"
[ -z "$held" ] || [ "$held" = "$ID" ] ||
    die "this host is already collector '$held'; joining as '$ID' would split its evidence chain"

# ---- addresses ----

LOCAL="$(ip -4 route get 192.0.2.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n 1)"
[ -n "$LOCAL" ] || die "cannot tell this host's own IPv4 address"
if [ -z "$PUBLIC" ]; then
    if [[ "$LOCAL" =~ ^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|169\.254\.) ]]; then
        die "this host's address $LOCAL is private, so it is behind NAT: pass --public-ip"
    fi
    PUBLIC="$LOCAL"
fi
[[ "$PUBLIC" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || die "--public-ip must be an IPv4 address"
sed -i "s/@LOCAL@/$LOCAL/g; s/@PUBLIC@/$PUBLIC/g" "$WORK"/env/*.env

SENSORS=()
for f in "$WORK"/env/*.env; do
    s="$(basename "$f" .env)"
    case "$s" in shipper | canary) continue ;; esac
    [ -x "$ROOT/usr/local/bin/sensor-$s" ] || die "sensor-$s is not installed: run deploy/install.sh --role collector"
    SENSORS+=("$s")
done
[ "${#SENSORS[@]}" -gt 0 ] || die "the bundle names no sensor"
[ -x "$ROOT/usr/local/bin/shipper" ] || die "shipper is not installed: run deploy/install.sh --role collector"

# ---- ports ----

# `proto address:port program` of everything listening that is not one of our sensors.
LISTENING="$(ss -Hltunp 2>/dev/null | awk '{ p = "-"; if (match($0, /\(\("[^"]*"/)) p = substr($0, RSTART + 3, RLENGTH - 4); print $1, $5, p }' | grep -v ' sensor-' || true)"
CLASH="" OPEN=""
for s in "${SENSORS[@]}"; do
    protos=tcp
    case "$s" in dns | catchall) protos="tcp udp" ;; tftp) protos=udp ;; esac
    while IFS= read -r bind; do
        [ -n "$bind" ] || continue
        port="${bind##*:}" addr="${bind%:*}"
        OPEN+=" $port"
        for proto in $protos; do
            while read -r lp la prog; do
                [ "$lp" = "$proto" ] && [ "${la##*:}" = "$port" ] || continue
                host="${la%:*}" host="${host%%%*}"
                case "$addr" in 0.0.0.0 | '[::]') ;; *) case "$host" in 0.0.0.0 | '*' | '[::]' | "$addr") ;; *) continue ;; esac ;; esac
                CLASH+="  sensor-$s needs $proto port $port, held by $prog on $la"$'\n'
            done <<< "$LISTENING"
        done
    done < <(sed -n 's/^[A-Z_]*BIND\(_ADDRS\)\{0,1\}=//p' "$WORK/env/$s.env" | tr -d "\"' " | tr ',' '\n')
done
if [ -n "$CLASH" ]; then
    printf '%s' "$CLASH" | sort -u >&2
    if grep -q 'port 22, held by \(sshd\|systemd\)' <<< "$CLASH"; then
        echo "  Move your own SSH server first: give it another port, open that port, and log in on it from a second terminal before closing this one." >&2
    fi
    die "those ports have to be free"
fi

# ---- gateway ----

GATEWAY="$(sed -n 's/^PROPOLIS_SHIPPER_GATEWAY_ADDR=//p' "$WORK/env/shipper.env")"
timeout 8 bash -c "exec 3<>/dev/tcp/${GATEWAY%:*}/${GATEWAY##*:}" 2>/dev/null ||
    die "nothing answers at $GATEWAY: start gateway.service there and let $PUBLIC reach that port"

echo "==> checks passed: $ID, $PUBLIC, sensors ${SENSORS[*]}, gateway $GATEWAY"
if [ "$CHECK" -eq 1 ]; then exit 0; fi

# ---- install ----

die() { echo "error: $*" >&2; exit 1; }
own() { [ "$(id -u)" -ne 0 ] || chown "$1" "$2"; }

install -m 0644 "$WORK/ca.crt" "$WORK/$ID.crt" "$CERT_DIR/"
install -m 0600 "$WORK/$ID.key" "$CERT_DIR/$ID.key"
[ -n "$ROOT" ] || own propolis-shipper:propolis-shipper "$CERT_DIR/$ID.key"
for f in "$WORK"/env/*.env; do
    to="$ENV_DIR/$(basename "$f")"
    if [ -s "$to" ] && ! cmp -s "$f" "$to"; then
        [ -e "$to.before-join" ] || cp -p "$to" "$to.before-join"
        echo "    replaced $to; the old one is $to.before-join"
    fi
    install -m 0600 "$f" "$to"
done

# How many batches the gateway has acknowledged. The wait below needs a new one: on a second run an
# old acknowledgement would pass for success.
acked() { sed -n 's/.*"last_seq": *\([0-9]*\).*/\1/p' "$STATE_DIR/$ID.json" 2>/dev/null | head -n 1; }
BEFORE="$(acked || true)"

# Restart, not only enable: a second run has to pick up what changed.
for s in "${SENSORS[@]}"; do
    systemctl enable --quiet "sensor-$s.service"
    systemctl restart "sensor-$s.service"
done
systemctl enable --quiet shipper.service
systemctl restart shipper.service

echo "==> started; waiting for the gateway to acknowledge a batch"
left="${JOIN_WAIT_SECS:-120}"
until NOW="$(acked || true)" && [ "${NOW:-0}" -gt "${BEFORE:-0}" ]; do
    [ "$left" -gt 0 ] || die "no batch was acknowledged in time: read journalctl -u shipper -n 30 here, and journalctl -u gateway on the control plane"
    sleep 1
    left=$((left - 1))
done
DOWN=""
for u in "${SENSORS[@]/#/sensor-}" shipper; do
    systemctl is-active --quiet "$u.service" || DOWN+=" $u"
done
[ -z "$DOWN" ] || die "not running:$DOWN; read journalctl -u NAME -n 30"

echo "==> $ID has joined"
echo "    let the internet reach these ports, here and in the provider's firewall:$(tr ' ' '\n' <<< "$OPEN" | sort -nu | tr '\n' ' ')"
echo "    then delete the bundle here, and its copy and key on the control plane: rm $BUNDLE"
