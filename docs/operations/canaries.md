# Canary credentials

A canary is a made-up password left where an intruder looks for real ones. When somebody logs in with
it, on any sensor at any site, the event says where it was planted and which address was shown it. That
links the address that found the password to the address that used it, which nothing else here can do:
passwords are never stored, so two sources sharing one are otherwise invisible.

They are off until you set a key.

## Turn them on

`install.sh` and `upgrade.sh` create `/etc/propolis/canary.env` empty, which means off. Create one key and give the same file to every host that runs sensors:

```sh
sudo sh -c 'umask 077; printf "PROPOLIS_CANARY_KEY=%s\n" "$(openssl rand -hex 32)" > /etc/propolis/canary.env'
sudo systemctl restart sensor-ssh sensor-telnet sensor-http sensor-ftp sensor-smtp sensor-redis sensor-mqtt sensor-cred
```

Those eight units load the file (`deploy/sensor-ssh.service`). A host
with a different key does not recognise the others' canaries, and changing the key makes every canary
already taken unrecognisable, so copy the file and leave it alone. A key shorter than 32 characters is
reported in the sensor's log and leaves the canaries off
(`crates/sensor-framework/src/canary.rs#MIN_KEY_LEN`).

## What is planted

| Where | What the intruder finds | Recorded as |
|---|---|---|
| `/.env` on the HTTP sensor, and `/var/www/portal/.env` in the shell | the settings of a small PHP site, with one password for its database, Redis and mail | `web-env` |
| `/root/.bash_history` in the SSH and telnet shell | a password on two old command lines; `history` shows the same lines | `shell-history` |
| `/root/.my.cnf` in the same shell | a MySQL client login | `mysql-config` |
| `/.git/config` on the HTTP sensor, and `/var/www/portal/.git/config` in the shell | a clone address with a login | `web-git` |
| the portal's settings page and database export (HTTP, after signing in) | the mail password | `portal-admin` |
| the `settings` table in MySQL, and in the shell's `mysql` and `mysqldump` | the mail password | `database` |
| the `settings` table in PostgreSQL, and in the shell's `psql` | the mail password | `postgres` |
| `portal_cache:settings` in Redis, and in the shell's `redis-cli` | the mail password | `redis-cache` |

Every account is `deploy`, and every host named is this one, so trying the password brings the intruder
back to a sensor. It opens nothing: the sensors accept any password. There are no cloud keys among them, because their use
would be seen by the cloud provider and not by you.

Without a key `/.env` and `/.git` are a 404, the two files do not exist, and the mail password is blank.

## What is recorded

The login event gains one field:

```json
"canary": { "planted": "web-env", "read_by": "203.0.113.5" }
```

`read_by` is the address the password was shown to; for IPv6 it is the /64. The event's own source is
whoever used it. The [`canary-login` rule](../reference/attack-tagging.md#rules) tags the source with
T1078 Valid Accounts and shows both parts on its page in the console.

The password itself is the record: it holds the place and the address, encrypted and authenticated with
the key (`crates/sensor-framework/src/canary.rs#Canaries::password`). Nothing has to be kept or shared
between sites, and the chance of an ordinary password passing as a canary is one in 2^40.

The rule that passwords are never stored is unchanged. A sensor compares the submitted password in
memory and records the field above or nothing
(`crates/sensor-framework/src/canary.rs#note`).

## What it cannot see

- **MySQL, PostgreSQL, MongoDB and VNC logins.** Those clients send a hash of the password, never the
  password, so a canary tried there is an ordinary login. SSH, telnet, FTP, SMTP, Redis, MQTT, SQL Server
  and HTTP (a form, JSON, the query string or Basic) are recognised.
- **Use anywhere else.** A canary tried on somebody else's server is never reported to you.
- **Who shared it.** Two addresses joined by a canary may be one person behind two hosts, or a buyer and
  a seller. The event shows that the password travelled, not how.
- **SSH keys.** None is planted; `/root/.ssh` stays empty.
