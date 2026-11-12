<!--
title: Database roles
audience: operator
status: current
owner: maintainer
applies-to: 0.4.0 (untagged; latest tag v0.1.0)
last-verified: 2026-11-12
-->

# Database roles

Propolis can run with **two PostgreSQL roles**: an owner role that changes the schema and a
runtime role the daemon connects as, which can append to the event ledger and cannot change
it. This page is the procedure. The reasoning is in
[filesystem and database protections](../security/filesystem-and-db-protections.md#database-layer-protections).

A node with one role keeps working unchanged. The daemon then says at every start that the
ledger's append-only control does not bind its own role, which is the reason to split.

## Why two roles

The ledger's append-only control is a `REVOKE UPDATE, DELETE, TRUNCATE ON event`. PostgreSQL
applies a revoke to every role except the table's owner: the owner can grant the privilege back,
disable the chain trigger, or drop the table. A daemon that connects as the role that ran the
migrations is that owner.

| | Owner role (`propolis_owner`) | Runtime role (`propolis`) |
|---|---|---|
| Used by | `propolis migrate`, run by root | the daemon, the backup, `config-check.sh` |
| Credential in | `/etc/propolis/migrate.env` | `/etc/propolis/propolis.env` (`DATABASE_URL`) |
| Read by | root only; no unit loads it, and the daemon's and every sensor's unit deny it by mount | the daemon's unit |
| Owns the tables | yes | no |
| `event` | everything | `SELECT`, `INSERT` |
| Other tables | everything | `SELECT`, `INSERT`, `UPDATE`, `DELETE` |
| Migration history tables | everything | `SELECT` |
| Create, alter or drop objects | yes | no |

The runtime role's privileges are defined in one place
(`crates/propolis/src/db_roles.rs#reconcile_runtime_grants`) and reset after every migration,
so a table a migration adds is covered and a privilege granted by hand does not survive.

The owner role must not be named `propolis`: an applied migration revokes ledger privileges from
a role of that name. Keep `propolis` as the runtime role.

## Splitting the roles on an existing node

Plan a few minutes with the daemon stopped. Sensors keep writing their logs; intake catches up
when the daemon starts again.

1. **Upgrade first**, so the installed binary and `/usr/local/sbin/propolis-migrate` are the
   release that has `propolis migrate` ([upgrade](upgrade-rollback-and-dr.md)).
2. **Stop the daemon.** The step below refuses while the runtime role has connections open.

   ```
   # Example - run as root.
   systemctl stop propolis.service
   ```

3. **Move ownership**, as a PostgreSQL superuser. This creates `propolis_owner` if it does not
   exist and hands it the database and everything `propolis` owns in it. It is one transaction
   and safe to repeat.

   ```
   # Example - run as root; connects as the postgres superuser over the local socket.
   sudo -u postgres env \
     PROPOLIS_ADMIN_DATABASE_URL='postgres://postgres@%2Fvar%2Frun%2Fpostgresql/propolis' \
     /usr/local/bin/propolis migrate --init-roles --owner propolis_owner --runtime propolis
   ```

4. **Give the owner role a way to log in.** With password authentication:

   ```
   # Example - run as root; psql prompts for the new password.
   sudo -u postgres psql -c '\password propolis_owner'
   ```

5. **Write the owner's URL** where only root reads it. `deploy/env-files.sh`, run by every
   install and upgrade, keeps the file closed to group and other; `propolis-migrate` refuses it
   otherwise.

   ```
   # Example - run as root; replace the password.
   install -m 0600 -o root -g root /dev/null /etc/propolis/migrate.env
   echo 'PROPOLIS_MIGRATE_DATABASE_URL=postgres://propolis_owner:CHANGE_ME@localhost:5432/propolis' \
     > /etc/propolis/migrate.env
   ```

6. **Migrate as the owner and set the runtime role's grants.** Until this runs the runtime role
   cannot read a table, and the daemon refuses to start.

   ```
   # Example - run as root.
   propolis-migrate
   ```

7. **Check, then start.** The check connects as the daemon's role and exits 0 only when the
   schema is current and that role can append to the ledger and do nothing else to it.

   ```
   # Example - run as root.
   propolis-migrate --check
   systemctl start propolis.service
   ```

   `deploy/config-check.sh` reports the same thing among its findings: `ledger-owner` while the
   daemon's role still owns the ledger, nothing once it does not
   ([configuration check](service-lifecycle.md#configuration-check)).

   Expected output of the check:

   ```
   role: propolis
   schema: current
   ledger: protected (this role can append and read, nothing else)
   ```

## A new node

Create both roles and a database the owner role owns, then follow steps 4 to 7 above. Step 3 is
not needed: nothing is owned by the runtime role yet.

```
# Example - run as a PostgreSQL superuser.
psql -c 'CREATE ROLE propolis_owner LOGIN' -c 'CREATE ROLE propolis LOGIN'
psql -c 'CREATE DATABASE propolis OWNER propolis_owner TEMPLATE template0'
```

## Upgrades afterwards

`deploy/upgrade.sh` sees the owner URL and, in place of restarting the daemon, stops it, runs
`propolis-migrate`, and starts it. A failed migration leaves the daemon stopped and ends the
upgrade with the error. The daemon itself never migrates on such a node: started against a
schema older or newer than its binary it exits, naming each migration that differs
(`crates/propolis/src/db_roles.rs#prepare_schema`).

## Restoring a dump

`pg_dump` records ownership and grants but not roles. Create **both** roles on the new server
before restoring, and make the owner role the database's owner; the grants then come back with
the dump ([restore procedure](backup-and-restore.md#restore-procedure)). Run
`propolis-migrate --check` afterwards.

## Going back to one role

Needed only to roll back to a release from before `propolis migrate` existed, whose daemon
migrates as the role it connects as. Stop the daemon, then as a superuser, in the database:

```
# Example - run as a PostgreSQL superuser, connected to the propolis database.
psql -d propolis -c 'REASSIGN OWNED BY propolis_owner TO propolis'
```

Remove `/etc/propolis/migrate.env` so upgrades stop using the owner role.

## What this does not cover

- **A compromised root account or PostgreSQL superuser.** Either can read the owner's
  credential or change the ledger directly. The control against that is the chain head recorded
  in backups held off the host
  ([backup and restore](backup-and-restore.md#when-the-ledger-does-not-match-a-backup)).
- **Authentication.** How each role logs in (password, peer, certificate) is set in
  `pg_hba.conf` and is the operator's choice; this page uses passwords.
- **Deleting rows from other tables.** The runtime role needs that for the review queue and
  retention. Only `event` is append-only.

## Related

- [Filesystem and database protections](../security/filesystem-and-db-protections.md)
- [Backup and restore](backup-and-restore.md)
- [Upgrade, rollback and DR](upgrade-rollback-and-dr.md)
- [Environment variables](../reference/environment-variables.md)
