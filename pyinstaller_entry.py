"""
Dedicated entrypoint for PyInstaller frozen binary builds of Zagros.
Passes the FastAPI `app` object directly to uvicorn instead of the string
"main:app", which avoids dynamic import failures inside the frozen bundle.
"""
import logging
import os
import sys

import uvicorn

# Ensure working directory / env files are respected
if getattr(sys, "frozen", False):
    BUNDLE_DIR = getattr(sys, "_MEIPASS", os.path.dirname(sys.executable))
    if BUNDLE_DIR not in sys.path:
        sys.path.insert(0, BUNDLE_DIR)

# Optional CLI subcommand passthrough: `zagros --version`
if len(sys.argv) > 1 and sys.argv[1] in ("--version", "-v"):
    from app import __version__
    print(__version__)
    raise SystemExit(0)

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
