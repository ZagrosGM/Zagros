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


def run_migrations() -> None:
    """Run the EXACT same boot sequence as Docker: bootwait -> dbmerge -> alembic upgrade head (app/persistence/alembic)."""
    logger = logging.getLogger("zagros.migrations")

    # 1. Wait for configured SQL server (MySQL/MariaDB/PostgreSQL; SQLite is a no-op)
    try:
        import runpy
        runpy.run_module("app.bootwait", run_name="__main__")
    except SystemExit:
        pass
    except Exception as exc:
        logger.warning("app.bootwait failed: %s", exc)

    # 2. Run Alembic upgrade head using app/persistence/alembic on ZAGROS_DATABASE_URL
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
            logger.warning("Platform DB migration failed: %s", exc)
    else:
        logger.warning("alembic.ini or app/persistence/alembic not found; skipping migration.")

    # 3. Also run legacy Alembic migrations on SQLALCHEMY_DATABASE_URL if distinct
    legacy_loc = os.path.join(BUNDLE_DIR, "app", "db", "migrations")
    if os.path.isfile(ini_path) and os.path.isdir(legacy_loc):
        try:
            from alembic import command
            from alembic.config import Config
            from config import SQLALCHEMY_DATABASE_URL, ZAGROS_DATABASE_URL

            if SQLALCHEMY_DATABASE_URL != ZAGROS_DATABASE_URL:
                legacy_cfg = Config(ini_path)
                legacy_cfg.set_main_option("script_location", legacy_loc)
                legacy_cfg.set_main_option("sqlalchemy.url", SQLALCHEMY_DATABASE_URL)
                command.upgrade(legacy_cfg, "head")
                logger.info("Legacy DB migrations applied (app/db/migrations -> head).")
        except Exception as exc:
            logger.warning("Legacy DB migration failed: %s", exc)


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
    run_migrations()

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
