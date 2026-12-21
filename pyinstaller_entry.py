"""
Dedicated entrypoint for PyInstaller frozen binary builds of Zagros.
Supports:
  - `zagros --version`          : print version
  - `zagros cli [args...]`      : run the real Zagros CLI (zagros-cli.py)
  - `zagros` (no args)          : run Alembic migrations + start Uvicorn
"""
import logging
import os
import sys
import locale

# A frozen interpreter may inherit the POSIX/C locale (e.g. from systemd).
# Alembic and logging read UTF-8 configuration files through locale encoding.
# Prefer the universally available Debian/Ubuntu UTF-8 locale in that case.
if locale.getencoding().lower() in ("ascii", "ansi_x3.4-1968", "us-ascii"):
    try:
        locale.setlocale(locale.LC_CTYPE, "C.UTF-8")
    except locale.Error:
        pass

import uvicorn

# Ensure bundle directory is on sys.path
if getattr(sys, "frozen", False):
    BUNDLE_DIR = getattr(sys, "_MEIPASS", os.path.dirname(sys.executable))
    if BUNDLE_DIR not in sys.path:
        sys.path.insert(0, BUNDLE_DIR)
else:
    BUNDLE_DIR = os.path.dirname(os.path.abspath(__file__))

# Version check
if len(sys.argv) > 1 and sys.argv[1] in ("--version", "-v"):
    from app import __version__
    print(__version__)
    raise SystemExit(0)

# Management bridge used by the native systemd CLI. It must run before
# migrations/server startup, just like `python -m app.platform.hostctl` in Docker.
if len(sys.argv) > 1 and sys.argv[1] == "hostctl":
    from app.platform.hostctl import main as hostctl_main
    raise SystemExit(hostctl_main(sys.argv[2:]))


# dbmerge must run in a separate interpreter like Docker's boot pipeline.
# It imports legacy models before writing the merge marker; keeping those
# imports cached in the migration/server process would route it to stale DBs.
if len(sys.argv) > 1 and sys.argv[1] == "--native-dbmerge":
    from app.dbmerge import main as merge_databases
    raise SystemExit(merge_databases())


# Native updater feature probe is safe even when the panel is running.
if len(sys.argv) > 1 and sys.argv[1] == "--native-update-capabilities":
    print("sqlite-snapshot-v1 migrate-v1 cli-export-v1")
    raise SystemExit(0)

if len(sys.argv) > 1 and sys.argv[1] == "--native-check-db":
    from config import SQLALCHEMY_DATABASE_URL, ZAGROS_DATABASE_URL
    from app.platform.native_update import check_databases
    check_databases([ZAGROS_DATABASE_URL, SQLALCHEMY_DATABASE_URL])
    raise SystemExit(0)

if len(sys.argv) > 1 and sys.argv[1] in ("--native-backup-db", "--native-restore-db"):
    if len(sys.argv) != 3:
        raise SystemExit("Expected a snapshot directory")
    from config import SQLALCHEMY_DATABASE_URL, ZAGROS_DATABASE_URL
    from app.platform.native_update import backup_databases, restore_databases
    operation = backup_databases if sys.argv[1] == "--native-backup-db" else restore_databases
    operation(sys.argv[2], [ZAGROS_DATABASE_URL, SQLALCHEMY_DATABASE_URL])
    raise SystemExit(0)


if len(sys.argv) > 1 and sys.argv[1] in (
    "--native-create-backup", "--native-validate-backup", "--native-restore-backup"
):
    action = sys.argv[1]
    if len(sys.argv) not in (3, 4) or (len(sys.argv) == 4 and
                                      (action != "--native-create-backup" or sys.argv[3] != "--logs")):
        raise SystemExit("Expected an archive path and optional --logs for backup")
    from config import SQLALCHEMY_DATABASE_URL, ZAGROS_DATABASE_URL
    from app.platform import native_backup, native_update
    urls = [ZAGROS_DATABASE_URL, SQLALCHEMY_DATABASE_URL]
    data_dir = "/var/lib/zagros"
    env_file = os.environ.get("ZAGROS_ENV_FILE", "/opt/zagros/.env")
    if action == "--native-create-backup":
        print(native_backup.create_backup(sys.argv[2], data_dir, env_file, urls,
                                          native_update, len(sys.argv) == 4))
    elif action == "--native-validate-backup":
        native_backup.validate_backup(sys.argv[2], data_dir, urls, native_update)
        print("Backup validated")
    else:
        native_backup.restore_backup(sys.argv[2], data_dir, env_file, urls, native_update)
        print("Backup restored")
    raise SystemExit(0)


# Real CLI passthrough: `zagros cli ...`
if len(sys.argv) > 1 and sys.argv[1] == "cli":
    sys.argv = [sys.argv[0]] + sys.argv[2:]
    import importlib.util
    cli_path = os.path.join(BUNDLE_DIR, "zagros-cli.py")
    if os.path.isfile(cli_path):
        spec = importlib.util.spec_from_file_location("zagros_cli", cli_path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        if hasattr(mod, "app"):
            mod.app(prog_name="zagros cli")
        elif hasattr(mod, "cli"):
            mod.cli()
        raise SystemExit(0)
    else:
        from cli import app as cli_app
        cli_app()
        raise SystemExit(0)


def run_migrations(strict: bool = False) -> None:
    """Run the EXACT same boot sequence as Docker: bootwait -> dbmerge -> alembic upgrade head (app/persistence/alembic)."""
    logger = logging.getLogger("zagros.migrations")

    # 1. Wait for configured SQL server (MySQL/MariaDB/PostgreSQL; SQLite is a no-op)
    try:
        import runpy
        runpy.run_module("app.bootwait", run_name="__main__")
    except SystemExit as exc:
        if strict and exc.code not in (0, None):
            raise
    except Exception as exc:
        if strict:
            raise
        logger.warning("app.bootwait failed: %s", exc)

    # Docker serializes dbmerge and Alembic together. The native lock lives in
    # the persistent data directory so every panel/CLI invocation shares it.
    import fcntl
    from contextlib import contextmanager

    @contextmanager
    def migration_lock():
        path = os.environ.get("ZAGROS_MIGRATION_LOCK", "/var/lib/zagros/.zagros-migrate.lock")
        with open(path, "a", encoding="utf-8") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

    with migration_lock():
        # Run dbmerge in a fresh process; model/engine caches it initializes
        # must never be reused after the marker changes.
        import subprocess
        command = ([sys.executable] if getattr(sys, "frozen", False)
                   else [sys.executable, os.path.abspath(__file__)])
        try:
            subprocess.run(command + ["--native-dbmerge"], check=True)
        except Exception as exc:
            if strict:
                raise
            logger.warning("app.dbmerge failed; continuing on existing layout: %s", exc)
        _run_alembic(strict, logger)


def _run_alembic(strict: bool, logger: logging.Logger) -> None:
    # Run Alembic upgrade head using app/persistence/alembic on ZAGROS_DATABASE_URL
    ini_path = os.path.join(BUNDLE_DIR, "alembic.ini")
    platform_loc = os.path.join(BUNDLE_DIR, "app", "persistence", "alembic")
    if os.path.isfile(ini_path) and os.path.isdir(platform_loc):
        try:
            from alembic import command
            from alembic.config import Config
            from config import ZAGROS_DATABASE_URL

            platform_cfg = Config(ini_path)
            platform_cfg.set_main_option("script_location", platform_loc)
            platform_cfg.set_main_option("sqlalchemy.url", ZAGROS_DATABASE_URL)
            command.upgrade(platform_cfg, "head")
            logger.info("Platform DB migrations applied (app/persistence/alembic -> head).")
        except Exception as exc:
            if strict:
                raise
            logger.warning("Platform DB migration failed: %s", exc)
    else:
        if strict:
            raise RuntimeError("alembic.ini or platform migrations not found")
        logger.warning("alembic.ini or app/persistence/alembic not found; skipping migration.")

    # Docker runs only the platform Alembic tree. The platform revisions
    # provision/migrate legacy models as needed; running the historical legacy
    # tree here would recreate a retired separate DB after dbmerge.


if len(sys.argv) > 1 and sys.argv[1] == "--native-migrate":
    run_migrations(strict=True)
    raise SystemExit(0)

run_migrations()

from main import app, logger, validate_cert_and_key, _warn_plain_http  # noqa: E402
from app.platform.bindargs import BindArgsError, compute_bind_args  # noqa: E402
from config import (  # noqa: E402
    DEBUG,
    TLS_MODE,
    TRUSTED_PROXIES,
    UVICORN_HOST,
    UVICORN_PORT,
    UVICORN_SSL_CA_CERTFILE,
    UVICORN_SSL_CA_TYPE,
    UVICORN_SSL_CERTFILE,
    UVICORN_SSL_KEYFILE,
    UVICORN_UDS,
)


def main() -> None:
    ca_type = UVICORN_SSL_CA_TYPE if UVICORN_SSL_CA_TYPE in ("public", "private") else "public"

    try:
        bind_args, tls_active = compute_bind_args(
            host=UVICORN_HOST,
            port=UVICORN_PORT,
            uds=UVICORN_UDS,
            tls_mode=TLS_MODE,
            ssl_certfile=UVICORN_SSL_CERTFILE,
            ssl_keyfile=UVICORN_SSL_KEYFILE,
            ssl_ca_certfile=UVICORN_SSL_CA_CERTFILE,
        )
    except BindArgsError as exc:
        logger.critical("invalid bind/TLS configuration: %s", exc)
        raise SystemExit(2)

    if tls_active:
        validate_cert_and_key(UVICORN_SSL_CERTFILE, UVICORN_SSL_KEYFILE, ca_type)
        if UVICORN_SSL_CA_CERTFILE and not os.path.isfile(UVICORN_SSL_CA_CERTFILE):
            raise ValueError(
                f"SSL CA certificate file '{UVICORN_SSL_CA_CERTFILE}' does not exist."
            )
    else:
        if UVICORN_SSL_CA_CERTFILE and TLS_MODE != "off":
            logger.warning(
                "UVICORN_SSL_CA_CERTFILE is set but TLS is not active — the CA file is ignored."
            )
        if "host" in bind_args:
            _warn_plain_http(bind_args["host"], bind_args["port"])

    try:
        uvicorn.run(
            app,
            **bind_args,
            workers=1,
            reload=False,
            proxy_headers=bool(TRUSTED_PROXIES),
            forwarded_allow_ips=",".join(TRUSTED_PROXIES) if TRUSTED_PROXIES else "",
            log_level=logging.DEBUG if DEBUG else logging.INFO,
        )
    except FileNotFoundError:
        pass


if __name__ == "__main__":
    main()
