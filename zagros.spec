# -*- mode: python ; coding: utf-8 -*-
"""
PyInstaller spec file for Zagros (--onedir mode).
Produces dist/zagros/zagros plus bundled dashboard, alembic, and hidden imports.
"""
from PyInstaller.utils.hooks import collect_data_files, collect_submodules

block_cipher = None

# Data files required at runtime (dashboard static build, alembic migrations, config)
datas = [
    ("alembic.ini", "."),
    ("xray_config.json", "."),
    ("zagros-cli.py", "."),
    (".env.example", "."),
    ("cli", "cli"),
    ("app/dashboard/build", "app/dashboard/build"),
    ("app/cores/drivers", "app/cores/drivers"),
    ("app/jobs", "app/jobs"),
    ("native-agent", "native-agent"),
    ("app/persistence/alembic", "app/persistence/alembic"),
    ("xray_api", "xray_api"),
]

# Include alembic migrations directory if present
import os
if os.path.isdir("app/db/migrations"):
    datas.append(("app/db/migrations", "app/db/migrations"))
elif os.path.isdir("migrations"):
    datas.append(("migrations", "migrations"))

# Include templates / static assets if present
for extra_dir in ("app/templates", "app/subscription/templates", "app/static"):
    if os.path.isdir(extra_dir):
        datas.append((extra_dir, extra_dir))

# Collect package data for libraries that load non-python files at runtime
for pkg in ("uvicorn", "fastapi", "pydantic", "cryptography", "apscheduler", "alembic", "sqlalchemy"):
    try:
        datas += collect_data_files(pkg)
    except Exception:
        pass

hiddenimports = [
    # Entrypoint & core app
    "main",
    "config",
    "app",
    # Uvicorn dynamic imports
    "uvicorn.logging",
    "uvicorn.loops",
    "uvicorn.loops.auto",
    "uvicorn.loops.asyncio",
    "uvicorn.loops.uvloop",
    "uvicorn.protocols",
    "uvicorn.protocols.http",
    "uvicorn.protocols.http.auto",
    "uvicorn.protocols.http.h11_impl",
    "uvicorn.protocols.http.httptools_impl",
    "uvicorn.protocols.websockets",
    "uvicorn.protocols.websockets.auto",
    "uvicorn.protocols.websockets.websockets_impl",
    "uvicorn.protocols.websockets.wsproto_impl",
    "uvicorn.lifespan",
    "uvicorn.lifespan.on",
    "uvicorn.lifespan.off",
    # Database drivers
    "sqlite3",
    "aiosqlite",
    "pymysql",
    "cryptography",
    "psycopg2",
    "psycopg2.extras",
    "psycopg",
    "sqlalchemy.dialects.sqlite",
    "sqlalchemy.dialects.mysql",
    "sqlalchemy.dialects.mysql.pymysql",
    "sqlalchemy.dialects.postgresql",
    "sqlalchemy.dialects.postgresql.psycopg2",
    # Misc common dynamic imports
    "multipart",
    "python_multipart",
    "email.mime.multipart",
    "email.mime.text",
    "zoneinfo",
]

# Dynamically collect all Zagros app submodules (including app.cores.drivers.*)
# Collect application modules by path rather than importing the app while
# executing the spec. The latter can fail in isolated PyInstaller analysis
# and silently omit modules referenced only from Alembic revision files.
from pathlib import Path
for source in Path("app").rglob("*.py"):
    relative = source.with_suffix("")
    if source.name == "__init__.py":
        relative = relative.parent
    if all(part.isidentifier() for part in relative.parts):
        hiddenimports.append(".".join(relative.parts))
hiddenimports += collect_submodules("cli")
hiddenimports += collect_submodules("typer")
hiddenimports += collect_submodules("rich")
hiddenimports += collect_submodules("xray_api")
hiddenimports += collect_submodules("uvicorn")
hiddenimports += collect_submodules("alembic")
hiddenimports += collect_submodules("passlib")
hiddenimports += collect_submodules("bcrypt")
hiddenimports += collect_submodules("grpc")
hiddenimports += collect_submodules("google.protobuf")
hiddenimports += collect_submodules("sqlalchemy.dialects")

a = Analysis(
    ["pyinstaller_entry.py"],
    pathex=["."],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["pytest", "tkinter", "matplotlib", "numpy", "scipy", "pandas"],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="zagros",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.zipfiles,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="zagros",
)
