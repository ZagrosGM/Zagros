# Native binary CLI: maintenance and recovery

These commands are for a **native systemd binary installation**, not the
Docker installation. Rebuild and publish the binary release after changing
this code. A previously published release does not acquire these commands by
updating only its shell script.

## Commands

* `zagros backup [--logs]` stops a running panel temporarily and writes a
  mode-0600 native archive in `/var/lib/zagros/backups`. It contains a
  database snapshot, `.env`, panel data and core files. Logs are excluded by
  default. The panel binary, operating-system packages and systemd unit are
  not included. The archive is verified before it is reported as complete.
* `zagros restore <file|latest> [--yes]` validates the native archive and its
  database identity before stopping the panel. It creates a full pre-restore
  safety archive, restores data/config/database and restarts a previously
  running service. Failed restores attempt recovery from the safety archive;
  if recovery fails, the service stays stopped.
* `zagros update [--version vX.Y.Z]` downloads the architecture-specific
  binary asset and `SHA256SUMS` from the GitHub release, checks the digest,
  and requires the native update protocol marker. It stops the panel, takes
  both a database snapshot and a full pre-update archive, installs the new
  binary, runs Alembic, checks panel health and replaces the CLI. It attempts
  to restore the pre-update archive and old binary on failure. Digest checking
  detects corruption but does not independently authenticate a compromised
  GitHub release.
* `zagros advanced rollback [--to vX.Y.Z] [--yes]` uses the retained previous
  binary and pre-update full archive from a completed native update. **It
  replaces current data with the pre-update data**, so changes made since the
  update are not present after rollback. A pre-rollback safety archive is
  created first. Rollback currently refuses a previous binary without the
  native protocol marker and hostctl health support; this includes older
  releases such as v1.1.5.
* `zagros advanced migrate` makes a full safety backup and runs Alembic while
  the service is stopped. Failure attempts to restore the safety backup.
* `zagros builder install|status|restart|logs|uninstall` manages an optional
  Compose project using the official build-worker image and loopback-only Redis.
  Docker and the Compose plugin are required for the builder only; the panel
  stays native. This stack can consume several GB. The worker is not guaranteed
  enrolled merely because its container started: check `status` and `logs`.
  `builder stop` / `builder start` stop and start the worker without deleting
  its state. For consistency, backup, restore, update, rollback, migrate and
  repair refuse to run while the worker is running; stop it first, then start
  it again when maintenance completes. Existing listeners on port 6379 and
  custom Redis URLs are not replaced.
* **Builder queue security:** the current official worker and panel use RQ's
  pickle serializer. Loopback binding and protected mode prevent remote
  exposure, but do not protect against malicious local users who can connect
  to Redis. Use this stack only on a trusted host; it is not safe multi-user
  isolation. The worker image and its toolchain are managed separately from
  the native panel release.
* `zagros advanced install-host-agent` installs the agents bundled in the
  binary release: systemd path watchers for Panel Network changes and restarts,
  plus the read-only SSH accounting collector. Readiness is published only
  after the watchers and an accounting heartbeat are verified. `jq`, `curl`,
  `python3`, `ss`, `openssl` and `flock` are required on the host.
* `zagros env set ZAGROS_SECRET_KEY ...` refuses to replace an existing
  non-empty master key without `--force`, including for network databases.
  Rotating that key without re-encrypting stored credentials can make data
  unreadable.
* Update temporarily starts a stopped service for health validation and
  returns it to the stopped state afterwards; failed updates do not start a
  panel that was initially stopped.
* `zagros advanced doctor [--json]` performs native binary, service, database
  schema, host-agent readiness and disk-space checks. It is a compact native
  report rather than the complete Docker diagnostics report.
* `zagros advanced repair` creates a safety archive, restores missing native
  service scaffolding, applies migrations and checks panel health. It does not
  reinstall a missing binary or replace an existing service unit.
* `zagros advanced backup-service` archives the environment file, systemd unit
  and host CLI only; it is not a database backup and is not accepted by
  `zagros restore`. The live `host-actions` directory is not archived or
replayed: it contains privileged pending requests and readiness state. The
collector and watchers are refreshed after data restoration.
* `zagros advanced clean [--keep N]` prunes ordinary native archives, keeping
  seven by default. Pre-update, pre-restore, pre-migration and pre-rollback
  safety archives are retained separately.
* `zagros advanced prune [--keep N]` removes completed old binary rollback
  directories, retaining the newest by default and preserving safety archives
  and incomplete transactions. This is not Docker image pruning.

Restores require the current database targets **and credentials** to match
those recorded when the archive was made. They do not migrate a panel to a
new database host. Native and Docker backup formats are not interchangeable.

## Database requirements and limitations

SQLite, MySQL/MariaDB and PostgreSQL are supported. Database client tools must
be installed on the host: `mysql`/`mysqldump` for MySQL and MariaDB;
`psql`/`pg_dump`/`pg_restore` for PostgreSQL. Database credentials do not
appear in subprocess arguments or snapshot manifests. Database URL query
parameters are currently rejected rather than silently dropping TLS/driver
options.

The MySQL/MariaDB restore drops and recreates the **dedicated panel database**
using the dump, so its user must have the necessary database-level rights.
PostgreSQL restore drops and recreates `public`; it only permits a dedicated
database with no custom schemas and requires the panel user to own `public`.
Existing PostgreSQL 14 deployments may need a database administrator to run
`ALTER SCHEMA public OWNER TO <panel_user>` first. PostgreSQL restores use
`--no-owner --no-privileges`; custom role/ACL arrangements are not preserved.
Do not use this rollback mechanism for a database shared with other software.
Backups contain secrets and must be stored and transferred securely.

## Recovery after an error

Read the CLI's error output before restarting anything. If automatic recovery
fails, the CLI intentionally leaves the service stopped and prints the safety
archive and/or binary directory. Preserve these files. Investigate available
disk space, database availability and database-user privileges before trying a
manual recovery. Completed update directories under `/opt/zagros/.native-update.*`
contain the previous binary and metadata; do not delete them if rollback may be
needed. Temporary/staging archives and retained rollback copies consume disk
space.

## Remaining differences

The native CLI still does **not** implement all Docker CLI operations or all
Docker boot behavior. The optional builder uses Docker by operator choice, and
native repair, doctor and prune are not identical to the Docker commands. Native boot
now runs `dbmerge` in a separate process followed by platform Alembic under a
shared lock. A local frozen binary passed fresh SQLite and isolated MySQL,
MariaDB and PostgreSQL smoke tests, plus a minimal populated SQLite legacy
fixture. This does not cover full historical customer databases. Do not
interpret the included tests as a full panel interoperability or security
review. End-to-end testing with a newly built, published native binary is still
required before production deployment.

## Binary build and database layout checks

A local Debian x86-64 PyInstaller build was smoke-tested with fresh SQLite:
`dbmerge`, platform migrations, hostctl health and an HTTP dashboard response
worked. The same frozen binary ran dbmerge, migrations and hostctl health
against isolated MySQL 8, MariaDB 10.6 and PostgreSQL 14 (UTF-8) servers on
the test server through SSH tunnels. A separate SQLite fixture confirmed that
one legacy admin row is copied before the source file is retired. This is not
a comprehensive historical-data migration test. An SQL_ASCII PostgreSQL test
failed in the driver/SQLAlchemy before migration; use UTF-8 databases. This
build used Python 3.13 and is **not** a release artifact for the
Ubuntu 22.04 GitHub runners. The sandbox lacked permission to create the panel's
normal `/var/lib/zagros` directory, so the HTTP run reported degraded runtime
path/bandwidth initialization; it was not a complete end-to-end panel test.

New installations configure distinct platform and legacy database URLs, as
Docker does. The dbmerge step can subsequently consolidate the legacy tables
into the platform DB and retire the source (including deleting a SQLite legacy
file). Always take and verify a full backup before migration or first startup
on an existing installation. Existing configurations with the same URL are not
automatically rewritten: inspect their schema and back up before attempting
any changes. PostgreSQL installs now use the included psycopg 3 driver; the
psycopg2 driver remains packaged for existing configurations.

### Isolated end-to-end test coverage

The actual locally frozen panel, Redis 7, and the official worker's Python
code from the public image were run together in an isolated user/mount
namespace. The test covered worker enrollment and heartbeat, authenticated
panel app/build creation, Redis dispatch, worker claim and execution, status
reporting, artifact upload and authenticated download. Its pinned local Git
repositories and output are **test fixtures**: the `.apk` is a 35-byte
placeholder, not an Android application. The resource guard was disabled only
for this fixture. The actual Docker image/Compose installation and a real
Flutter/Android build have not yet been validated.

Run this test on Linux with unprivileged user namespaces, the frozen binary,
a Redis server, the official worker source tree and Python worker dependencies:

```sh
PYTHON=/path/to/python tests/offline/builder-e2e.sh \
  dist/zagros/zagros /path/to/official-worker-source /path/to/redis-server
```

`tests/offline/frozen-update-e2e.sh dist/zagros` also exercises the frozen
panel, SQLite migrations, checksum rejection, update, a safety backup, CLI
replacement, dashboard HTTP and rollback. Its HTTP download and systemctl
are **mocks**, and its old/new bundles are the same local build. It does not
prove a published GitHub release, cross-version migration, or actual systemd
integration. It currently targets x86-64 and requires user namespaces.

A nested Docker daemon was attempted in the sandbox, but containers could not
start due to user namespace UID mappings and network namespace permissions.
The real test server has under 1 GB free, insufficient for the worker image
and Android toolchain. Complete Docker/Compose and real app-build tests still
require a suitably provisioned host.
