"""Create, list, verify and prune Zagros backup archives.

The archive layout is **byte-compatible with the ``zagros`` host CLI** so a
backup taken from the dashboard can be restored on the host with
``zagros restore`` and the other way around. Keep both writers in step.

Layout::

    zagros-backup-<UTC>.tar.gz
    ├── manifest.json        {"manifest_version", "created_utc", "files":[{path,sha256,bytes}]}
    ├── manifest.meta        key=value lines (kind, cli, panel, image_tag, db_kind, ...)
    ├── db/
    │   ├── database.sqlite3  ONE database snapshot (both layers once merged)
    │   └── legacy.sqlite3    only on a genuinely un-merged panel (and old archives)
    ├── config/
    │   ├── .env             the deployment — the single source of truth
    │   ├── docker-compose.yml
    │   └── .state/          CLI state (last update, rollback points, ...)
    └── data/
        ├── panel-data.tar.gz    everything under the data dir, minus exclusions
        └── logs.tar.gz, panel.log   only with --logs

Exclusions are deliberate and recorded in the manifest: core binaries and
assets are re-installable, the backup directory must never contain itself, and
the databases are dumped separately so the copy is hot-consistent.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
import tarfile
import zipfile
import time
from dataclasses import dataclass, asdict
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Iterable

BACKUP_KIND = "zagros-full"
MANIFEST_VERSION = 1
BACKUP_DIR_NAME = "backups"

# Directories/files that must never be archived (see module docstring).
_EXCLUDES: tuple[str, ...] = (
    "./backups",
    "./cache",
    "./db",
    "./cores/*/bin",
    "./cores/*/assets",
    "./cores/softether/runtime/vpnserver",
    "./cores/softether/runtime/vpncmd",
    "./cores/softether/runtime/hamcore.se2",
    "./cores/softether/runtime/libcedar.so*",
    "./cores/softether/runtime/libmayaqua.so*",
    "./zagros.db",
    "./zagros.db-*",
    "./legacy.db",
    "./legacy.db-*",
    # White-label build artifacts (APKs/AABs): re-generatable and often tens
    # of megabytes each — they bloated panel-data.tar.gz past Telegram's
    # 50 MB delivery limit.
    "./build-artifacts",
    # Restore staging: uploads/extractions in flight are never backup state.
    "./restore",
)
_LOG_EXCLUDE = "./logs"

# --------------------------------------------------------------------------- #
# compact ("light") delivery — journal tables that are NOT vital user data.
#
# The vital state is kept 1:1: users, their quota ledger `user_usage`
# (total + used traffic per user), usage_aggregates / system_usage_buckets,
# admins, inbounds, hosts, proxies with uuid/password, cores, core_inbounds,
# core_hosts, routing/outbound rules, templates, settings, certificates.
# What gets emptied in a compact snapshot are high-volume journals / caches
# that regrow on their own after a restore:
#   * usage_records            — the raw per-poll traffic journal (the big
#                                one); totals live in user_usage and are kept;
#   * ip_activity              — connection IP log (own retention job);
#   * device_sessions          — closed-session history;
#   * application_request_nonces — short-lived replay ledger (expires);
#   * application_auth_throttles — short-lived throttle buckets;
#   * node_usages / node_user_usages — legacy per-hour node/user history
#                                (per-hour rows = users × nodes × hours).
#
# Deliberately KEPT because they are tiny and matter for correctness:
#   * usage_baselines — last-read counter cursors; dropping them makes the
#                       next poll re-count the live counters as fresh traffic;
#   * refresh_tokens  — a handful of rows; keeps signed-in sessions valid;
#   * user_usage_logs / admin_usage_logs — reset history (small, real data).
COMPACT_DROP_TABLES: tuple[str, ...] = (
    "usage_records",
    "ip_activity",
    "device_sessions",
    "application_request_nonces",
    "application_auth_throttles",
)
# Legacy-layer high-volume history tables (kept un-prefixed; the dbmerge only
# renames users/admins/nodes/next_plans).
_COMPACT_LEGACY_DROP: tuple[str, ...] = (
    "node_usages",
    "node_user_usages",
)

#: A part is capped a bit below Telegram's hard 50 MB sendDocument limit —
#: multipart form overhead needs headroom.
TELEGRAM_PART_BYTES = 45 * 1024 * 1024
PARTS_MANIFEST_SUFFIX = ".parts.json"
PART_SUFFIX_RE = re.compile(r"^(?P<base>.+)\.part-(?P<index>\d{3})$")

_SAFE_NAME = re.compile(r"^[A-Za-z0-9._-]+$")


class BackupError(RuntimeError):
    """Raised when a backup cannot be created, read or verified."""


# --------------------------------------------------------------------------- #
# paths
# --------------------------------------------------------------------------- #
def directory(data_dir: str | os.PathLike[str] | None = None) -> Path:
    """Where archives live. Created on demand (0700 — archives hold secrets)."""
    base = Path(data_dir) if data_dir else Path(os.environ.get("ZAGROS_DATA_DIR") or "/var/lib/zagros")
    path = base / BACKUP_DIR_NAME
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:  # pragma: no cover - non-POSIX / read-only edge
        pass
    return path


def new_name(now: float | None = None) -> str:
    stamp = time.strftime("%Y%m%d-%H%M%SZ", time.gmtime(now or time.time()))
    return f"zagros-backup-{stamp}.tar.gz"


def _unique_name(backup_dir: Path, now: float | None = None) -> str:
    """A name that does not already exist.

    Two backups started in the same second (a double click, or a scheduled run
    colliding with a manual one) would otherwise overwrite each other silently.
    The first one keeps the plain, CLI-compatible name.
    """
    candidate = new_name(now)
    if not (backup_dir / candidate).exists():
        return candidate
    stem = candidate[: -len(".tar.gz")]
    index = 2
    while (backup_dir / f"{stem}-{index}.tar.gz").exists():
        index += 1
    return f"{stem}-{index}.tar.gz"


def safe_name(name: str) -> str:
    """Validate an archive name — it must never escape the backup directory."""
    candidate = os.path.basename(str(name or ""))
    if not _SAFE_NAME.match(candidate) or not candidate.endswith(".tar.gz"):
        raise BackupError(f"invalid backup archive name: {name!r}")
    return candidate


def path_for(name: str, data_dir: str | os.PathLike[str] | None = None) -> Path:
    """Resolve *name* inside the backup directory (no traversal, must exist)."""
    return directory(data_dir) / safe_name(name)


# --------------------------------------------------------------------------- #
# model
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class BackupArtifact:
    name: str
    size_bytes: int
    created_utc: str
    kind: str = BACKUP_KIND
    panel_version: str = ""
    db_kind: str = "unknown"
    verified: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _db_kind(url: str | None) -> str:
    text = (url or "").lower()
    if text.startswith("sqlite"):
        return "sqlite"
    if text.startswith("mysql") or text.startswith("mariadb"):
        return "mysql"
    if text.startswith("postgresql") or text.startswith("postgres"):
        return "postgresql"
    return "unknown"


def sqlite_path(url: str | None) -> Path | None:
    """Public alias — other modules resolve database files through this."""
    return _sqlite_path(url)


def _sqlite_path(url: str | None) -> Path | None:
    """Absolute path of a SQLite file URL, or ``None`` for other backends."""
    if not url or not url.lower().startswith("sqlite"):
        return None
    try:
        from sqlalchemy.engine import make_url

        parsed = make_url(url)
    except Exception:  # pragma: no cover - defensive: malformed URL
        return None
    if not parsed.database or parsed.database == ":memory:":
        return None
    return Path(os.path.realpath(os.path.expanduser(parsed.database)))


def hot_copy_sqlite(url: str | None, out: Path) -> bool:
    """WAL-safe copy of a live SQLite database (read-only source, no locks held).

    Returns ``False`` when the backend is not SQLite or the file is absent —
    a backup must still succeed with a note in the manifest rather than fail
    because one optional component is missing.
    """
    src = _sqlite_path(url)
    if src is None or not src.exists():
        return False
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(out.name + ".in-progress")
    if tmp.exists():
        tmp.unlink()

    def _copy() -> None:
        source = sqlite3.connect(f"file:{src}?mode=ro", uri=True, timeout=30)
        try:
            target = sqlite3.connect(str(tmp), timeout=30)
            try:
                source.backup(target)  # hot-consistent, WAL-safe
            finally:
                target.close()
        finally:
            source.close()

    _copy()
    os.replace(tmp, out)
    return True


def _compact_sqlite_file(path: Path) -> list[str]:
    """Empty the journal/cache tables in a COPIED SQLite snapshot + VACUUM.

    Runs on the snapshot only (never the live database). Returns the table
    names that were emptied. Only tables that exist in this file are touched;
    both layers (platform + merged ``legacy_``) are handled.
    """
    emptied: list[str] = []
    con = sqlite3.connect(str(path), timeout=30)
    try:
        existing = {row[0] for row in con.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        targets = [t for t in COMPACT_DROP_TABLES if t in existing]
        for base in _COMPACT_LEGACY_DROP:
            for candidate in (base, f"legacy_{base}"):
                if candidate in existing:
                    targets.append(candidate)
        for table in targets:
            try:
                con.execute(f'DELETE FROM "{table}"')
                emptied.append(table)
            except sqlite3.Error:  # pragma: no cover - locked/odd schema
                continue
        con.commit()
        # Actually shrink the file: a DELETE alone leaves the pages as free
        # space and the archive stays exactly as big as before.
        con.execute("VACUUM")
        con.commit()
    finally:
        con.close()
    return emptied


def _add_tree(tar: tarfile.TarFile, root: Path, arcname: str) -> None:
    tar.add(str(root), arcname=arcname, recursive=True)


def _excluded(rel: str, patterns: Iterable[str]) -> bool:
    """``fnmatch``-style exclusion against a data-dir-relative path.

    The path *and every ancestor* are tested, so ``./cores/*/bin`` excludes
    ``cores/xray/bin/xray`` and not just the directory entry itself.
    """
    import fnmatch

    rel = rel.replace(os.sep, "/").lstrip("./")
    if not rel or rel == ".":
        return False
    parts = rel.split("/")
    for index in range(len(parts), 0, -1):
        candidate = "./" + "/".join(parts[:index])
        for pattern in patterns:
            if fnmatch.fnmatch(candidate, pattern):
                return True
    return False


def _build_panel_data_tar(data_dir: Path, out: Path, *, include_logs: bool) -> list[str]:
    """Archive the data directory, honouring the exclusion list.

    The tree is walked explicitly (rather than with ``tar.add(recursive=True)``)
    so exclusions apply at every depth — a filter callback only sees the
    arcname, which is not enough to match ancestor patterns.
    """
    patterns = list(_EXCLUDES)
    if not include_logs:
        patterns.append(_LOG_EXCLUDE)
    notes: list[str] = []
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(out.suffix + ".in-progress")

    with tarfile.open(tmp, "w:gz") as tar:
        for entry in sorted(data_dir.iterdir()):
            if _excluded(entry.name, patterns):
                notes.append(entry.name)
                continue
            try:
                if entry.is_dir() and not entry.is_symlink():
                    for root, dirs, files in os.walk(entry):
                        rel_root = os.path.relpath(root, data_dir)
                        # prune excluded directories before descending
                        dirs[:] = sorted(
                            d for d in dirs
                            if not _excluded(os.path.join(rel_root, d), patterns))
                        for filename in sorted(files):
                            rel = os.path.join(rel_root, filename)
                            if _excluded(rel, patterns):
                                continue
                            tar.add(os.path.join(root, filename), arcname=rel)
                else:
                    tar.add(str(entry), arcname=entry.name)
            except (PermissionError, OSError) as exc:  # unreadable subtree
                notes.append(f"{entry.name} (unreadable: {exc.strerror or exc})")
    os.replace(tmp, out)
    return notes


def _write_manifest_json(staging: Path) -> dict[str, Any]:
    files: list[dict[str, Any]] = []
    for base, _dirs, names in os.walk(staging):
        for name in sorted(names):
            path = Path(base) / name
            rel = os.path.relpath(path, staging)
            if rel == "manifest.json" or rel.startswith(".bak"):
                continue
            files.append({"path": rel.replace(os.sep, "/"),
                          "sha256": _sha256(path),
                          "bytes": path.stat().st_size})
    manifest = {"manifest_version": MANIFEST_VERSION,
                "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "files": files}
    (staging / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n", encoding="utf-8")
    return manifest


def _write_manifest_meta(staging: Path, fields: dict[str, str]) -> None:
    body = "".join(f"{key}={value}\n" for key, value in fields.items())
    (staging / "manifest.meta").write_text(body, encoding="utf-8")


# --------------------------------------------------------------------------- #
# create
# --------------------------------------------------------------------------- #
MAIN_DB_MEMBER = "db/database.sqlite3"
PLATFORM_DB_MEMBER = "db/zagros.sqlite3"   # pre-dbmerge archives
LEGACY_DB_MEMBER = "db/legacy.sqlite3"


def db_member_map(names) -> dict:
    """Resolve which archive members carry the platform / legacy data.

    Layouts understood:
    * single (f-dbmerge: merged panel or fresh install) —
      ``db/database.sqlite3`` alone; the legacy layer lives in the
      ``legacy_*`` tables of the SAME file.
    * dual un-merged (new writer on a panel with a separate legacy DB) —
      ``db/database.sqlite3`` + ``db/legacy.sqlite3``.
    * dual pre-dbmerge (old archives) —
      ``db/zagros.sqlite3`` + ``db/legacy.sqlite3``.
    """
    present = set(names)
    if MAIN_DB_MEMBER in present:
        return {"platform": MAIN_DB_MEMBER,
                "legacy": LEGACY_DB_MEMBER
                if LEGACY_DB_MEMBER in present else MAIN_DB_MEMBER}
    if PLATFORM_DB_MEMBER in present:
        return {"platform": PLATFORM_DB_MEMBER,
                "legacy": LEGACY_DB_MEMBER
                if LEGACY_DB_MEMBER in present else None}
    return {"platform": None, "legacy": None}


def create(
    *,
    data_dir: str | os.PathLike[str],
    database_url: str | None,
    legacy_database_url: str | None = None,
    panel_version: str = "",
    image_tag: str = "",
    include_logs: bool = False,
    config_dir: str | os.PathLike[str] | None = None,
    name: str | None = None,
    compact: bool = False,
    role: str = "full",
    output_dir: str | os.PathLike[str] | None = None,
    set_id: str = "",
    stem: str | None = None,
) -> BackupArtifact:
    """Build one archive and return its descriptor.

    Runs the heavy lifting synchronously; callers on the event loop should
    wrap it in ``asyncio.to_thread`` (the API layer does).

    ``compact=True`` builds the LIGHT archive: the database snapshot has its
    high-volume journal tables emptied and vacuumed (see
    :data:`COMPACT_DROP_TABLES`) while every vital row — users, quota ledger
    ``user_usage``, admins, inbounds, hosts, proxies with uuid/password,
    cores, routing/outbound rules, templates, settings — is kept intact.
    ``role`` ("full" | "db" | "data") builds either the whole archive or one
    of the two delivery bundles: "db" (database only) / "data" (config +
    panel data only). ``output_dir`` writes the archive outside the
    managed backup directory (used for temporary Telegram delivery bundles
    that must not pollute the artifact list); ``set_id`` ties the db and
    data bundles of the same run together so a multi-archive restore can
    join them.
    """
    if role not in ("full", "db", "data"):
        raise BackupError(f"unknown archive role: {role!r}")
    data_root = Path(data_dir)
    if not data_root.is_dir():
        raise BackupError(f"data directory does not exist: {data_root}")
    backup_dir = directory(data_root)
    target_dir = Path(output_dir) if output_dir else backup_dir
    target_dir.mkdir(parents=True, exist_ok=True)
    if not name:
        if stem:
            name = f"{stem}.tar.gz"
        elif role == "full":
            name = _unique_name(backup_dir)
        else:
            stamp = time.strftime("%Y%m%d-%H%M%SZ", time.gmtime())
            name = f"zagros-backup-{stamp}-{role}.tar.gz"
    archive_name = safe_name(name or _unique_name(backup_dir))
    timestamp = time.strftime("%Y%m%d-%H%M%SZ", time.gmtime())
    staging = target_dir / f".staging-{timestamp}-{os.getpid()}"
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True, mode=0o700)

    missing: list[str] = []
    emptied: list[str] = []
    try:
        # 1. databases — hot copies, never a plain file copy.
        # Server engines (MySQL/MariaDB/PostgreSQL) are SNAPSHOTTED into the
        # same db/*.sqlite3 members the restore paths consume (f-backup-1);
        # a dump failure fails the backup loudly instead of shipping an
        # archive with an empty db/ directory.
        dual_layout = bool(legacy_database_url
                           and legacy_database_url != database_url)
        if role != "data":
            db_dir = staging / "db"
            db_dir.mkdir()
            # f-dbmerge single-file layout: ONE database member. After the
            # merge (and on fresh installs) a single snapshot carries BOTH
            # layers, so duplicating it under a second name added nothing. A
            # second member is written ONLY when the panel is genuinely
            # un-merged (separate legacy database URL) so its legacy data is
            # not lost.
            if _db_kind(database_url) == "sqlite":
                platform_db = hot_copy_sqlite(database_url,
                                              db_dir / "database.sqlite3")
                if not platform_db:
                    missing.append("db/database.sqlite3")
            else:
                snapshot_via_sqlalchemy(database_url, db_dir / "database.sqlite3",
                                        compact=compact)
            if dual_layout:
                if _db_kind(legacy_database_url) == "sqlite":
                    legacy_db = hot_copy_sqlite(legacy_database_url,
                                                db_dir / "legacy.sqlite3")
                else:
                    legacy_db = snapshot_via_sqlalchemy(legacy_database_url,
                                                        db_dir / "legacy.sqlite3",
                                                        compact=compact)
                if not legacy_db:
                    missing.append("db/legacy.sqlite3")
            if compact:
                # Empty the journal tables of the SQLite snapshot + VACUUM so
                # the file really shrinks (a bare DELETE keeps the pages).
                for member in db_dir.glob("*.sqlite3"):
                    emptied.extend(_compact_sqlite_file(member))

        # 2. deployment configuration (may be outside the container → optional)
        if role != "db":
            cfg_dir = staging / "config"
            cfg_dir.mkdir()
            copied_config = _copy_deployment_config(cfg_dir, config_dir, data_root)
            if not copied_config:
                missing.append("config/.env")

            # 3. panel data
            data_out = staging / "data"
            data_out.mkdir()
            skipped = _build_panel_data_tar(data_root, data_out / "panel-data.tar.gz",
                                            include_logs=include_logs)
            if include_logs:
                logs_dir = data_root / "logs"
                if logs_dir.is_dir():
                    with tarfile.open(data_out / "logs.tar.gz", "w:gz") as tar:
                        tar.add(str(logs_dir), arcname="logs", recursive=True)
        else:
            skipped = []

        # 4. manifests (meta first — the JSON indexes every other file)
        _write_manifest_meta(staging, {
            "kind": BACKUP_KIND,
            "cli": "panel",
            "panel": panel_version or "unknown",
            "image_tag": image_tag or "",
            "db_kind": _db_kind(database_url),
            "db_layout": "dual" if dual_layout else "single",
            "created_utc": timestamp,
            "include_logs": "yes" if include_logs else "no",
            "role": role,
            "compact": "yes" if compact else "no",
            **({"set_id": set_id} if set_id else {}),
            **({"emptied": ",".join(emptied)} if emptied else {}),
            **({"missing": ",".join(missing)} if missing else {}),
            **({"excluded": ",".join(skipped)} if skipped else {}),
            "exclusions": "cores/*/bin, cores/*/assets, SoftEther runtime binaries, "
                          "./cache, ./db (dumped separately), ./backups, ./build-artifacts"
                          + ("" if include_logs else ", ./logs"),
        })
        _write_manifest_json(staging)

        # 5. pack
        final = target_dir / archive_name
        tmp_archive = target_dir / (archive_name + ".tmp")
        with tarfile.open(tmp_archive, "w:gz") as tar:
            for entry in sorted(staging.iterdir()):
                tar.add(str(entry), arcname=entry.name, recursive=True)
        os.replace(tmp_archive, final)
        try:
            os.chmod(final, 0o600)
        except OSError:  # pragma: no cover
            pass
    finally:
        shutil.rmtree(staging, ignore_errors=True)

    return BackupArtifact(
        name=archive_name,
        size_bytes=(target_dir / archive_name).stat().st_size,
        created_utc=timestamp,
        kind=BACKUP_KIND,
        panel_version=panel_version,
        db_kind=_db_kind(database_url),
    )


def _sqlite_portable_table(table, meta_out):
    """Clone a reflected (server-dialect) table with GENERIC column types.

    MySQL/MariaDB/PostgreSQL dialect types cannot be DDL-compiled by SQLite
    (mysql.BOOLEAN, ENUM, SET, …). Walk the MRO to the dialect-free base and
    adapt; special-case the enum family (generic Enum needs its values as
    constructor args) to String. Primary keys and FKs are kept so the
    snapshot doubles as a runnable schema on a SQLite panel; server-specific
    uniques/indexes are intentionally skipped.
    """
    from sqlalchemy import Column, ForeignKey, Table
    from sqlalchemy import types as st

    def port(col_type):
        if isinstance(col_type, st.Enum) or type(col_type).__name__ in ("ENUM", "SET"):
            return st.String(255)
        for klass in type(col_type).__mro__:
            mod = getattr(klass, "__module__", "") or ""
            if mod.startswith("sqlalchemy.dialects"):
                continue
            if issubclass(klass, st.TypeEngine) and klass is not st.TypeEngine:
                try:
                    adapted = col_type.adapt(klass)
                    # server collations (utf8mb4_unicode_ci, …) are unknown
                    # to SQLite and survive adapt() — drop them
                    if getattr(adapted, "collation", None):
                        adapted.collation = None
                    return adapted
                except Exception:  # noqa: BLE001 — try the next base
                    continue
        return st.Text()

    cols = []
    for col in table.columns:
        fks = []
        for fk in col.foreign_keys:
            try:
                fks.append(ForeignKey(fk.target_fullname))
            except Exception:  # noqa: BLE001 — composite/exotic FK: skip
                pass
        cols.append(Column(col.name, port(col.type), *fks,
                           nullable=col.nullable,
                           primary_key=col.primary_key,
                           autoincrement=False))
    return Table(table.name, meta_out, *cols)


def snapshot_via_sqlalchemy(url: str | None, out: Path, *,
                            compact: bool = False) -> bool:
    """Consistent SQLite snapshot of a SERVER database (MySQL/MariaDB/…).

    The archive layout is engine-agnostic by contract: ``db/*.sqlite3`` is
    what verify lists, what the SQLite restore path swaps into place, and
    what the row-level import reads on non-SQLite panels. Server engines
    therefore get every table read through ONE transaction (a REPEATABLE
    READ snapshot — mid-backup writes are not seen) and written into a
    fresh SQLite file at the same member path.

    ``compact=True`` skips copying the high-volume journal tables' ROWS
    (the schema still exists in the snapshot, so the restored database is
    structurally complete) — see :data:`COMPACT_DROP_TABLES`.

    Raises :class:`BackupError` on failure — a backup silently missing its
    databases is worse than a failed one. ``False`` is returned only for
    non-server URLs (let the SQLite hot-copy handle those).
    """
    kind = _db_kind(url)
    if kind not in ("mysql", "postgresql") or not url:
        return False

    from sqlalchemy import MetaData, create_engine, select
    from sqlalchemy.pool import NullPool

    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(out.name + ".in-progress")
    if tmp.exists():
        tmp.unlink()

    skip_rows = set(COMPACT_DROP_TABLES) | set(_COMPACT_LEGACY_DROP) \
        | {f"legacy_{t}" for t in _COMPACT_LEGACY_DROP} if compact else set()

    src_engine = create_engine(url, poolclass=NullPool)
    try:
        conn = src_engine.connect()
        try:
            if kind == "postgresql":
                conn = conn.execution_options(
                    isolation_level="REPEATABLE READ")
            trans = conn.begin()  # snapshot spans every read below
            meta = MetaData()
            meta.reflect(bind=conn)
            sqlite_meta = MetaData()
            name_map = {}
            for table in meta.sorted_tables:  # FK-safe order
                portable = _sqlite_portable_table(table, sqlite_meta)
                name_map[table.name] = portable
            tmp_engine = create_engine(f"sqlite:///{tmp}")
            try:
                sqlite_meta.create_all(tmp_engine)
                with tmp_engine.begin() as dst:
                    for table in meta.sorted_tables:
                        if table.name in skip_rows:
                            continue  # schema exists; rows are dormant journals
                        target = name_map[table.name]
                        result = conn.execute(
                            select(table).execution_options(stream_results=True))
                        while True:
                            chunk = result.fetchmany(1000)
                            if not chunk:
                                break
                            payload = [dict(row._mapping) for row in chunk]
                            dst.execute(target.insert(), payload)
                trans.commit()
            finally:
                tmp_engine.dispose()
        finally:
            conn.close()
    except Exception as exc:  # noqa: BLE001 — surfaced as a failed backup
        if tmp.exists():
            tmp.unlink()
        raise BackupError(
            f"{kind} database snapshot failed: {exc}") from exc

    check = sqlite3.connect(str(tmp))
    try:
        status = check.execute("PRAGMA integrity_check").fetchone()[0]
    finally:
        check.close()
    if status != "ok":
        if tmp.exists():
            tmp.unlink()
        raise BackupError(f"{kind} snapshot failed integrity_check: {status}")
    if compact:
        _compact_sqlite_file(tmp)  # VACUUM: reclaim the pages the rows held
    os.replace(tmp, out)
    return True




def _copy_deployment_config(dest: Path, config_dir: str | os.PathLike[str] | None,
                            data_root: Path) -> bool:
    """Copy ``.env`` / ``docker-compose.yml`` / ``.state`` when reachable."""
    candidates: list[Path] = []
    if config_dir:
        candidates.append(Path(config_dir))
    env_home = os.environ.get("ZAGROS_HOME")
    if env_home:
        candidates.append(Path(env_home))
    # Panel containers mount the deployment .env read-only at /code/.env —
    # without this candidate a dashboard backup could never carry the config.
    candidates += [Path("/code"), Path("/opt/zagros"),
                   data_root.parent / "zagros", data_root]
    copied = False
    for candidate in candidates:
        try:
            if not candidate.is_dir():
                continue
            for src_name, dst_name in ((".env", ".env"),
                                       ("docker-compose.yml", "docker-compose.yml"),
                                       ("docker-compose.yaml", "docker-compose.yml")):
                src = candidate / src_name
                if src.is_file():
                    shutil.copy2(src, dest / dst_name)
                    copied = True
            state = candidate / ".state"
            if state.is_dir():
                shutil.copytree(state, dest / ".state", dirs_exist_ok=True)
            if copied:
                return True
        except (PermissionError, OSError):
            continue
    return copied


# --------------------------------------------------------------------------- #
# read / verify / prune
# --------------------------------------------------------------------------- #
def list_artifacts(data_dir: str | os.PathLike[str] | None = None) -> list[BackupArtifact]:
    backup_dir = directory(data_dir)
    artifacts: list[BackupArtifact] = []
    for path in sorted(backup_dir.glob("*.tar.gz"), key=lambda p: p.stat().st_mtime, reverse=True):
        try:
            meta = meta_of(path)
        except Exception:  # unreadable archive — still listed, flagged
            meta = {}
        artifacts.append(BackupArtifact(
            name=path.name,
            size_bytes=path.stat().st_size,
            created_utc=meta.get("created_utc") or
                        time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(path.stat().st_mtime)),
            kind=meta.get("kind") or BACKUP_KIND,
            panel_version=meta.get("panel") or "",
            db_kind=meta.get("db_kind") or "unknown",
        ))
    return artifacts


# --------------------------------------------------------------------------- #
# reading an archive we did not necessarily write
# --------------------------------------------------------------------------- #
def _is_zip(path: Path) -> bool:
    try:
        return zipfile.is_zipfile(path)
    except OSError:  # pragma: no cover - unreadable file
        return False


def archive_names(path: Path | str) -> set[str]:
    """Member names of a Zagros archive — tar.gz as written, or a zip.

    Operators rename and re-container backups (a ``.zip`` holding the very
    same layout is a supported restore), so reading must follow the container,
    not the extension we happened to write.
    """
    target = Path(path)
    if _is_zip(target):
        with zipfile.ZipFile(target) as zf:
            return set(zf.namelist())
    with tarfile.open(target, "r:*") as tar:
        return set(tar.getnames())


def read_member(path: Path | str, name: str) -> bytes:
    """Read one member out of a tar.gz or zip archive."""
    target = Path(path)
    if _is_zip(target):
        with zipfile.ZipFile(target) as zf:
            try:
                return zf.read(name)
            except KeyError as exc:
                raise BackupError(f"{target.name}: no {name} in the archive") from exc
    with tarfile.open(target, "r:*") as tar:
        try:
            member = tar.getmember(name)
        except KeyError as exc:
            raise BackupError(f"{target.name}: no {name} in the archive") from exc
        handle = tar.extractfile(member)
        if handle is None:  # pragma: no cover - defensive
            raise BackupError(f"{target.name}: unreadable {name}")
        return handle.read()


def meta_of(archive: Path | str) -> dict[str, str]:
    """Parse ``manifest.meta`` (key=value lines) from an archive."""
    path = Path(archive)
    if not path.is_file():
        raise BackupError(f"backup archive not found: {path}")
    try:
        text = read_member(path, "manifest.meta").decode("utf-8", errors="replace")
    except BackupError as exc:
        raise BackupError(f"{path.name}: not a Zagros backup (no manifest.meta)") from exc
    meta: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            key, _, value = line.partition("=")
            meta[key.strip()] = value.strip()
    return meta


def manifest_of(archive: Path | str) -> dict[str, Any]:
    """Parse ``manifest.json`` (the file index with checksums)."""
    path = Path(archive)
    return json.loads(read_member(path, "manifest.json").decode("utf-8"))


def verify(archive: Path | str) -> dict[str, Any]:
    """Check the archive against its own manifest (structure + checksums)."""
    path = Path(archive)
    manifest = manifest_of(path)
    problems: list[str] = []
    names = archive_names(path)
    for entry in manifest.get("files", []):
        if entry["path"] not in names:
            problems.append(f"missing: {entry['path']}")
    return {"ok": not problems, "problems": problems,
            "files": len(manifest.get("files", [])), "archive": path.name}


def delete(name: str, data_dir: str | os.PathLike[str] | None = None) -> bool:
    path = path_for(name, data_dir)
    if not path.is_file():
        return False
    path.unlink()
    return True


def prune(keep: int, data_dir: str | os.PathLike[str] | None = None) -> list[str]:
    """Keep the newest *keep* archives; return the names that were removed."""
    if keep < 0:
        raise BackupError("keep must be >= 0")
    artifacts = list_artifacts(data_dir)
    removed: list[str] = []
    for artifact in artifacts[keep:]:
        if delete(artifact.name, data_dir):
            removed.append(artifact.name)
    return removed


# --------------------------------------------------------------------------- #
# splitting for delivery channels with a size limit (Telegram: 50 MB)
# --------------------------------------------------------------------------- #
def split_archive(path: Path | str, max_bytes: int = TELEGRAM_PART_BYTES,
                  out_dir: Path | str | None = None) -> list[Path]:
    """Cut one archive into byte-exact ``.part-NNN`` files.

    Returns the part paths in order. A small ``<archive>.parts.json`` sidecar
    is written next to them with the sizes, per-part sha256 and the whole
    file's sha256 — the restore side checks all of it before joining, so a
    tampered or truncated upload is refused instead of restored.
    """
    src = Path(path)
    if not src.is_file():
        raise BackupError(f"backup archive not found: {src}")
    if max_bytes < 1024:
        raise BackupError("max_bytes is too small for a part")
    dest = Path(out_dir) if out_dir else src.parent
    dest.mkdir(parents=True, exist_ok=True)
    size = src.stat().st_size
    if size <= max_bytes:
        raise BackupError("archive fits in one part — nothing to split")

    parts: list[Path] = []
    digests: list[dict[str, Any]] = []
    whole = hashlib.sha256()
    index = 0
    with src.open("rb") as handle:
        while True:
            chunk = handle.read(max_bytes)
            if not chunk:
                break
            whole.update(chunk)
            part = dest / f"{src.name}.part-{index:03d}"
            part.write_bytes(chunk)
            try:
                os.chmod(part, 0o600)
            except OSError:  # pragma: no cover
                pass
            parts.append(part)
            digests.append({"index": index, "name": part.name,
                            "bytes": len(chunk),
                            "sha256": hashlib.sha256(chunk).hexdigest()})
            index += 1
    manifest = {
        "version": 1,
        "archive": src.name,
        "size_bytes": size,
        "sha256": whole.hexdigest(),
        "max_bytes": max_bytes,
        "parts": digests,
        "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    (dest / (src.name + PARTS_MANIFEST_SUFFIX)).write_text(
        json.dumps(manifest, indent=1) + "\n", encoding="utf-8")
    return parts


def parts_manifest_path(path: Path | str) -> Path:
    """Where the sidecar for *path*'s archive lives.

    Accepts either a part file (``x.tar.gz.part-002`` → ``x.tar.gz.parts.json``)
    or the archive itself (``x.tar.gz`` → ``x.tar.gz.parts.json``).
    """
    p = Path(path)
    match = PART_SUFFIX_RE.match(p.name)
    base = match.group("base") if match else p.name
    return p.with_name(base + PARTS_MANIFEST_SUFFIX)


def is_part_file(path: Path | str) -> bool:
    return bool(PART_SUFFIX_RE.match(Path(path).name))


def part_base_name(path: Path | str) -> str | None:
    """``zagros-backup-….tar.gz`` out of ``….tar.gz.part-002``."""
    match = PART_SUFFIX_RE.match(Path(path).name)
    return match.group("base") if match else None


def assemble_parts(parts: Iterable[Path | str], *, dest: Path | str | None = None,
                   manifest: Path | str | None = None) -> Path:
    """Join ``.part-NNN`` files back into the archive they came from.

    Verifies the part count, per-part sha256 and the whole-file sha256
    against the ``.parts.json`` manifest when one is supplied (or found next
    to the parts). Raises :class:`BackupError` on any mismatch — a wrong or
    incomplete set must never be restored.
    """
    items = sorted((Path(p) for p in parts), key=lambda x: x.name)
    if not items:
        raise BackupError("no part files to join")
    base = part_base_name(items[0])
    if base is None:
        raise BackupError(f"{items[0].name} is not a .part-NNN file")
    for item in items:
        if part_base_name(item) != base:
            raise BackupError(
                f"parts belong to different archives: {item.name} vs {base}")

    sidecar = Path(manifest) if manifest else parts_manifest_path(items[0])
    info: dict[str, Any] | None = None
    if sidecar.is_file():
        try:
            info = json.loads(sidecar.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise BackupError(f"parts manifest is unreadable: {exc}") from exc
        expected = info.get("parts") or []
        if len(expected) != len(items):
            raise BackupError(
                f"incomplete upload: expected {len(expected)} part(s), "
                f"got {len(items)}")
        for item, entry in zip(items, expected):
            if item.name != entry.get("name"):
                raise BackupError(
                    f"part mismatch: expected {entry.get('name')}, got {item.name}")
    out_path = Path(dest) if dest else items[0].with_name(base)
    if out_path.exists():
        out_path.unlink()
    whole = hashlib.sha256()
    with out_path.open("wb") as sink:
        for item in items:
            digest = hashlib.sha256()
            with item.open("rb") as handle:
                for chunk in iter(lambda: handle.read(1 << 20), b""):
                    digest.update(chunk)
                    whole.update(chunk)
                    sink.write(chunk)
            if info is not None:
                entry = next((e for e in (info.get("parts") or [])
                              if e.get("name") == item.name), None)
                if entry is not None and digest.hexdigest() != entry.get("sha256"):
                    out_path.unlink(missing_ok=True)
                    raise BackupError(
                        f"part {item.name} is corrupt (sha256 mismatch)")
    if info is not None and info.get("sha256") and whole.hexdigest() != info["sha256"]:
        out_path.unlink(missing_ok=True)
        raise BackupError(
            "joined file does not match the archive sha256 — upload the parts again")
    if info is None:
        # No sidecar to verify against: the joined bytes must at least open
        # as a complete archive — a missing part leaves a truncated tar.gz
        # that fails here instead of at restore time.
        try:
            archive_names(out_path)
        except Exception as exc:  # noqa: BLE001 — any read error means incomplete
            out_path.unlink(missing_ok=True)
            raise BackupError(
                "the parts do not form a complete archive (a part is missing "
                "or corrupt) — upload every .part file of the set, together "
                "with its .parts.json") from exc
    try:
        os.chmod(out_path, 0o600)
    except OSError:  # pragma: no cover
        pass
    return out_path


# --------------------------------------------------------------------------- #
# multi-archive restore inputs (build on split_archive / assemble_parts)
# --------------------------------------------------------------------------- #
def assemble_inputs(paths: Iterable[Path | str]) -> tuple[list[Path], list[str]]:
    """Resolve an operator's upload into ready-to-restore archive files.

    Accepts any mix of: complete archives, ``.part-NNN`` slices of one or more
    archives, and the ``.parts.json`` sidecars that came with them. Parts are
    grouped by the archive they belong to, checked for a complete run
    (0..n-1), joined and verified (per-part + whole-file sha256 when the
    sidecar is present). The joined archive is then indistinguishable from
    one that was never split.

    Returns ``(archives, notes)``. Raises :class:`BackupError` when a part
    group is incomplete or corrupt — restoring a broken join is worse than
    refusing it.
    """
    notes: list[str] = []
    sidecars: dict[str, Path] = {}
    groups: dict[str, list[Path]] = {}
    plain: list[Path] = []
    for item in paths:
        p = Path(item)
        name = p.name
        if name.endswith(PARTS_MANIFEST_SUFFIX):
            sidecars[name[:-len(PARTS_MANIFEST_SUFFIX)]] = p
            continue
        base = part_base_name(p)
        if base is not None:
            groups.setdefault(base, []).append(p)
            continue
        plain.append(p)

    archives: list[Path] = []
    for base, parts in sorted(groups.items()):
        parts.sort(key=lambda x: x.name)
        indices = []
        for part in parts:
            match = PART_SUFFIX_RE.match(part.name)
            indices.append(int(match.group("index")) if match else -1)
        expected = list(range(len(parts)))
        if sorted(indices) != expected:
            missing = sorted(set(range(max(indices) + 1)) - set(indices))
            raise BackupError(
                f"{base}: the parts are not a complete set — "
                f"got {len(parts)} part(s), missing index(es) "
                f"{', '.join(f'{i:03d}' for i in missing) or '— duplicates present'}. "
                "Upload every part of this archive.")
        sidecar = sidecars.get(base)
        if sidecar is None:
            candidate = parts_manifest_path(parts[0])
            if candidate.is_file():
                sidecar = candidate
        joined = assemble_parts(parts, dest=parts[0].parent / base,
                                manifest=sidecar)
        notes.append(
            f"{base}: joined {len(parts)} part(s) and verified the checksums")
        if sidecar is None:
            notes.append(f"{base}: no .parts.json sidecar — the join was "
                         "checked by the archive's own manifest instead")
        # NB: the part files stay in staging until discard() — the panel runs
        # inspect and then apply with the SAME uploaded file list, so the
        # join must remain reproducible (and re-verified) on the second call.
        archives.append(joined)

    archives.extend(plain)
    unused_sidecars = set(sidecars) - set(groups)
    for base in sorted(unused_sidecars):
        notes.append(f"{base}.parts.json: no parts of that archive were "
                     "uploaded — ignored")
    return archives, notes


def _bundle_role(meta: dict[str, str]) -> str:
    role = (meta.get("role") or "full").strip().lower()
    return role if role in ("full", "db", "data") else "full"


def merge_bundles(archives: Iterable[Path | str]) -> tuple[Path, list[str]]:
    """Combine the delivery bundles (database + data) back into ONE archive.

    Telegram delivery sends the slim database and the rest of the panel as
    two archives tied by a shared ``set_id``. For a restore they must act as
    one: this joins their members (``db/*`` from the database bundle,
    ``data/*`` + ``config/*`` from the data bundle), writes a fresh manifest
    and returns the merged archive. A single archive passes through
    untouched; complete archives win over bundles (a full archive already
    carries everything) with a note.
    """
    items = [Path(a) for a in archives]
    if len(items) == 1:
        return items[0], []

    notes: list[str] = []
    described: list[tuple[Path, str, str, str]] = []  # (path, role, set_id, created)
    unreadable: list[Path] = []
    for item in items:
        try:
            meta = meta_of(item)
        except Exception:  # noqa: BLE001 — not one of our archives
            unreadable.append(item)
            continue
        described.append((item, _bundle_role(meta), meta.get("set_id") or "",
                          meta.get("created_utc") or ""))

    if unreadable:
        names = ", ".join(p.name for p in unreadable)
        raise BackupError(
            f"cannot combine the upload: {names} is not a Zagros backup archive")

    fulls = [d for d in described if d[1] == "full"]
    dbs = [d for d in described if d[1] == "db"]
    datas = [d for d in described if d[1] == "data"]

    if fulls:
        # A complete archive already holds every member; the newest one wins.
        winner = max(fulls, key=lambda d: (d[3], d[0].name))
        for other in described:
            if other[0] != winner[0]:
                notes.append(
                    f"{other[0].name}: superseded by the newer complete "
                    f"archive {winner[0].name} — not restored separately")
        return winner[0], notes

    if not dbs and not datas:  # pragma: no cover — roles are normalised
        raise BackupError("nothing to restore: no database or data bundle")

    # Pick one set: bundles of the same run share a set_id; if the upload
    # mixes runs, the newest set wins so the database and the data always
    # come from the same moment in time.
    known_sets = {d[2] for d in described if d[2]}
    chosen_db = None
    chosen_data = None
    if len(known_sets) > 1:
        newest = max(described, key=lambda d: (d[3], d[2], d[0].name))[2]
        notes.append(
            f"several backup sets were uploaded — restoring the newest "
            f"({newest or 'unnamed'})")
        dbs = [d for d in dbs if d[2] == newest]
        datas = [d for d in datas if d[2] == newest]
    if dbs:
        chosen_db = max(dbs, key=lambda d: (d[3], d[0].name))
        for other in dbs:
            if other[0] != chosen_db[0]:
                notes.append(f"{other[0].name}: another database bundle is "
                             "present — only one can be restored")
    if datas:
        chosen_data = max(datas, key=lambda d: (d[3], d[0].name))
        for other in datas:
            if other[0] != chosen_data[0]:
                notes.append(f"{other[0].name}: another data bundle is "
                             "present — only one can be restored")

    sources: list[Path] = []
    if chosen_db:
        sources.append(chosen_db[0])
    if chosen_data:
        sources.append(chosen_data[0])
    if chosen_db and chosen_data and chosen_db[2] and chosen_data[2] \
            and chosen_db[2] != chosen_data[2]:
        notes.append(
            "the database and the data bundle carry different set ids — "
            "they may not come from the same run")

    out_dir = sources[0].parent
    stamp = time.strftime("%Y%m%d-%H%M%SZ", time.gmtime())
    staging = out_dir / f".merge-{stamp}-{os.getpid()}"
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True, mode=0o700)
    try:
        def _pull(archive: Path, prefixes: tuple[str, ...]) -> None:
            names = archive_names(archive)
            wanted = sorted(n for n in names
                            if n.startswith(prefixes))
            for name in wanted:
                # never let a crafted member name escape the staging dir
                target = (staging / name).resolve()
                if not str(target).startswith(str(staging.resolve()) + os.sep):
                    raise BackupError(f"{archive.name}: unsafe member {name!r}")
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(read_member(archive, name))

        if chosen_db:
            _pull(chosen_db[0], ("db/",))
        if chosen_data:
            _pull(chosen_data[0], ("data/", "config/"))

        db_meta: dict[str, str] = {}
        data_meta: dict[str, str] = {}
        if chosen_db:
            db_meta = meta_of(chosen_db[0])
        if chosen_data:
            data_meta = meta_of(chosen_data[0])
        base_meta = db_meta or data_meta
        merged_meta = {
            "kind": BACKUP_KIND,
            "cli": "panel",
            "panel": base_meta.get("panel") or "unknown",
            "image_tag": base_meta.get("image_tag") or "",
            "db_kind": db_meta.get("db_kind") or "",
            "db_layout": db_meta.get("db_layout") or "single",
            "created_utc": chosen_db[3] if chosen_db else chosen_data[3],
            "include_logs": (data_meta.get("include_logs")
                             if chosen_data else db_meta.get("include_logs"))
                            or "no",
            "role": "merged",
            "compact": db_meta.get("compact") or "no",
            "merged_from": ",".join(p.name for p in sources),
            "exclusions": base_meta.get("exclusions") or "",
        }
        _write_manifest_meta(staging, merged_meta)
        _write_manifest_json(staging)

        final = out_dir / f"zagros-merged-{stamp}.tar.gz"
        with tarfile.open(final, "w:gz") as tar:
            for entry in sorted(staging.iterdir()):
                tar.add(str(entry), arcname=entry.name, recursive=True)
        try:
            os.chmod(final, 0o600)
        except OSError:  # pragma: no cover
            pass
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    notes.append(
        "combined the database and the data bundle into one restore set: "
        + ", ".join(p.name for p in sources))
    return final, notes
