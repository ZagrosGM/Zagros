"""Restore a backup — our own archive, or a foreign panel's.

Two very different jobs share one API:

``zagros``
    A full archive (databases + config + data). Restored by swapping the files
    back, then asking the host agent to restart the container.
``marzban`` / ``pasarguard`` / ``3x-ui``
    Only the *data* is imported, through the migration pipeline. The archive is
    not trusted to describe our deployment, so nothing outside the database is
    touched — importing users from another panel must never rewrite this
    panel's ``.env``.

Both paths are preview-first: ``inspect()`` reports what would happen and
changes nothing.
"""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.platform import backup_store
from app.platform import restore_formats
from app.platform import restore_sources
from app.platform.restore_errors import (  # noqa: F401  (re-exported)
    RestoreError,
    RestoreFormatError,
    RestoreSourceError,
)

RESTORE_DIR_NAME = "restore"
MAX_UPLOAD_BYTES = 4 * 1024 * 1024 * 1024  # 4 GiB — archives hold core data
RESTART_REQUEST = "panel-restart.request.json"
AGENT_CAPABILITIES = ".agent-capabilities"


# --------------------------------------------------------------------------- #
# staging
# --------------------------------------------------------------------------- #
def staging_root(data_dir: str | os.PathLike[str] | None = None) -> Path:
    base = Path(data_dir) if data_dir else Path(
        os.environ.get("ZAGROS_DATA_DIR") or "/var/lib/zagros")
    path = base / RESTORE_DIR_NAME
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:  # pragma: no cover
        pass
    return path


def save_upload(source_path: str | os.PathLike[str], name: str,
                data_dir: str | os.PathLike[str] | None = None) -> Path:
    """Move an uploaded archive into a private staging directory."""
    root = staging_root(data_dir)
    stamp = time.strftime("%Y%m%d-%H%M%SZ", time.gmtime())
    target_dir = root / f".staging-{stamp}-{os.getpid()}"
    if target_dir.exists():
        shutil.rmtree(target_dir)
    target_dir.mkdir(parents=True, mode=0o700)
    target = target_dir / _safe_filename(name)
    shutil.move(str(source_path), str(target))
    try:
        os.chmod(target, 0o600)
    except OSError:  # pragma: no cover
        pass
    return target


def save_uploads(items: "list[tuple[str | os.PathLike[str], str]]",
                 data_dir: str | os.PathLike[str] | None = None) -> list[Path]:
    """Move several uploaded files into ONE private staging directory.

    Parts of one archive, or the db+data bundles of one backup set, must end
    up side by side so they can be joined/merged before the restore. One
    request = one staging directory (``discard()`` on any one of the returned
    paths removes the whole upload).
    """
    root = staging_root(data_dir)
    stamp = time.strftime("%Y%m%d-%H%M%SZ", time.gmtime())
    target_dir = root / f".staging-{stamp}-{os.getpid()}"
    if target_dir.exists():
        shutil.rmtree(target_dir)
    target_dir.mkdir(parents=True, mode=0o700)
    staged: list[Path] = []
    for source_path, name in items:
        target = target_dir / _safe_filename(name)
        if target.exists():  # same file name uploaded twice — keep both
            stem, suffix = os.path.splitext(target.name)
            counter = 1
            while target.exists():
                target = target_dir / f"{stem}-{counter}{suffix}"
                counter += 1
        shutil.move(str(source_path), str(target))
        try:
            os.chmod(target, 0o600)
        except OSError:  # pragma: no cover
            pass
        staged.append(target)
    return staged


def _safe_filename(name: str) -> str:
    """Keep the uploaded name, extension included.

    The extension used to be forced to ``.tar.gz``, which is how a bare
    ``x-ui.db`` or a ``db_backup.sql`` lost the only clue to what it was.
    """
    base = os.path.basename(str(name or "upload.tar.gz"))
    cleaned = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in base)
    return cleaned.lstrip(".") or "upload.tar.gz"


def discard(staging_file: Path) -> None:
    """Remove the staging directory that holds *staging_file*."""
    parent = Path(staging_file).parent
    if parent.is_dir() and parent.name.startswith(".staging-"):
        shutil.rmtree(parent, ignore_errors=True)


# --------------------------------------------------------------------------- #
# multi-archive inputs
# --------------------------------------------------------------------------- #
def resolve_inputs(paths: "Path | str | list[Path | str] | tuple[Path | str, ...]",
                   *, source: str = "zagros") -> tuple[Path, list[str]]:
    """Turn what the operator uploaded into the ONE archive to restore.

    The backup service now delivers big archives as several Telegram files:
    a database bundle, a data bundle and/or ``.part-NNN`` slices of either.
    A restore must accept that upload exactly as it arrived, so:

    1. parts of one archive are joined (``backup_store.assemble_inputs`` —
       complete-set check + sha256 verification);
    2. database + data bundles are combined into one archive
       (``backup_store.merge_bundles``).

    A single plain archive passes through untouched (plus ``notes``).
    Raises :class:`RestoreError` when the upload is incomplete or corrupt.
    """
    if isinstance(paths, (str, os.PathLike)):
        items = [Path(paths)]
    else:
        items = [Path(p) for p in paths]
    items = [p for p in items if p.is_file()]
    if not items:
        raise RestoreError("no uploaded archive to restore")
    if len(items) == 1 and not backup_store.is_part_file(items[0]):
        return items[0], []

    notes: list[str] = []
    try:
        archives, join_notes = backup_store.assemble_inputs(items)
        notes.extend(join_notes)
    except backup_store.BackupError as exc:
        raise RestoreError(str(exc)) from exc

    if len(archives) == 1:
        return archives[0], notes

    if source == "zagros":
        try:
            merged, merge_notes = backup_store.merge_bundles(archives)
        except backup_store.BackupError as exc:
            raise RestoreError(str(exc)) from exc
        notes.extend(merge_notes)
        return merged, notes

    # Foreign sources: more than one complete archive is ambiguous — name
    # them and let the operator pick one.
    names = ", ".join(p.name for p in archives)
    raise RestoreError(
        f"several archives were uploaded ({names}) — upload the one to "
        f"import from {source}")


def _extract(archive: Path, dest: Path) -> list[str]:
    """Safe extraction — never writes outside *dest*, never follows links."""
    written, _skipped = restore_formats.extract(archive, dest)
    return written


def _extract_live(archive: Path, dest: Path) -> tuple[list[str], list[str]]:
    """Unpack ``data/panel-data.tar.gz`` into the **live** data directory.

    Some of those files are running right now: a core binary that is being
    executed cannot be replaced (``ETXTBSY``), and a restore that dies half way
    leaves the panel worse than before. So an in-use file is skipped and
    reported — cores are re-installable, a half-restored panel is not.
    """
    return restore_formats.extract(archive, dest, live=True)


# --------------------------------------------------------------------------- #
# reports
# --------------------------------------------------------------------------- #
@dataclass
class RestoreReport:
    source: str
    archive: str
    dry_run: bool = True
    ok: bool = True
    steps: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)
    credentials: dict[str, str] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    restart: dict[str, Any] = field(default_factory=dict)
    # hand-off to the async API layer (not serialized): the listeners the
    # source carried and the users this run created — the inbound
    # materialization is a studio transaction that cannot run from the
    # thread-bound row importer.
    pending_inbounds: list[dict[str, Any]] = field(default_factory=list, repr=False)
    pending_hosts: list[dict[str, Any]] = field(default_factory=list, repr=False)
    # a source that keeps its xray configuration OUTSIDE the database
    # (Marzban: marzban_data/xray_config.json) hands it over whole — the
    # listeners, outbounds and routing rules are restored as ONE document by
    # the API layer, together with the certificate material it references.
    pending_xray_document: dict[str, Any] | None = field(default=None, repr=False)
    pending_xray_certificates: list[dict[str, Any]] = field(
        default_factory=list, repr=False)
    imported_usernames: list[str] = field(default_factory=list, repr=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source, "archive": self.archive, "dry_run": self.dry_run,
            "ok": self.ok, "steps": self.steps, "warnings": self.warnings,
            "counts": self.counts,
            "credentials": self.credentials,  # shown once — never logged twice
            "notes": self.notes,
            "restart": self.restart,
        }


# --------------------------------------------------------------------------- #
# inspection (no writes)
# --------------------------------------------------------------------------- #
def inspect(archive: "Path | str | list[Path | str] | tuple[Path | str, ...]",
            source: str, *,
            session_factory=None, cipher=None, users_repo=None,
            legacy_session_factory=None) -> RestoreReport:
    """Report what a restore would do; writes nothing (except staging).

    *archive* may be several files: the part slices / the db+data bundles the
    Telegram delivery sent. They are joined and verified first (see
    :func:`resolve_inputs`); a refusal is reported as ``ok=False``.
    """
    try:
        resolved, notes = resolve_inputs(archive, source=source)
    except RestoreError as exc:
        report = RestoreReport(
            source=source,
            archive=", ".join(Path(p).name for p in (
                [archive] if isinstance(archive, (str, os.PathLike))
                else list(archive))),
            dry_run=True, ok=False)
        report.warnings.append(str(exc))
        report.steps.append("the upload was NOT accepted — nothing will be restored")
        report.restart = {"required": False, "reason": "the upload was not accepted"}
        return report
    report = RestoreReport(source=source, archive=resolved.name, dry_run=True)
    report.steps.extend(notes)
    if source == "zagros":
        # A Zagros *backup archive* goes through the swap/full path. Anything
        # else the operator realistically uploads — a bare platform sqlite
        # (zagros.db), a zip holding one, a .sql dump — is not an error: it
        # imports at row level like a foreign panel would (inspect previews it).
        try:
            backup_store.meta_of(resolved)
        except Exception:  # noqa: BLE001 — not our archive format
            try:
                return _inspect_foreign(resolved, "zagros", report,
                                        session_factory=session_factory,
                                        cipher=cipher, users_repo=users_repo,
                                        legacy_session_factory=legacy_session_factory,
                                        apply=False)
            except RestoreError:
                raise
            except Exception as exc:  # noqa: BLE001 — a refusal is an answer, not a 500
                raise RestoreError(f"this file cannot be imported as a Zagros "
                                   f"database: {exc}") from exc
        return _inspect_zagros(resolved, report)
    if source not in restore_sources.FOREIGN_SOURCES:
        raise RestoreError(f"unsupported restore source: {source}")
    return _inspect_foreign(resolved, source, report,
                            session_factory=session_factory, cipher=cipher,
                            users_repo=users_repo,
                            legacy_session_factory=legacy_session_factory,
                            apply=False)


def _inspect_zagros(archive: Path, report: RestoreReport) -> RestoreReport:
    try:
        meta = backup_store.meta_of(archive)
    except backup_store.BackupError as exc:
        report.ok = False
        report.warnings.append(str(exc))
        return report
    if meta.get("kind") != backup_store.BACKUP_KIND:
        report.warnings.append(
            f"archive declares kind={meta.get('kind')!r} — expected "
            f"{backup_store.BACKUP_KIND!r}; restore it as a foreign source instead.")
    try:
        verification = backup_store.verify(archive)
    except Exception as exc:  # noqa: BLE001 — unreadable archive: honest report, never a 500
        report.ok = False
        report.warnings.append(
            f"the file could not be read as a Zagros backup archive: {exc} — "
            "upload a panel backup (.tar.gz) or the database file itself")
        return report
    report.steps.append(f"archive verified ({verification['files']} files)")
    if not verification["ok"]:
        report.ok = False
        report.warnings.extend(verification["problems"][:10])
    names = backup_store.archive_names(archive)
    db_members = backup_store.db_member_map(names)
    if db_members["platform"] is None:
        report.warnings.append("no database member in the archive")
    for member, note in ((db_members["platform"], "platform database"),
                         ("data/panel-data.tar.gz", "panel data"),
                         ("config/.env", "deployment configuration")):
        report.steps.append(
            f"{member}: {'present' if member in names else 'absent'}"
            + ("" if member in names else f" — {note} not restored"))
        if member not in names:
            report.warnings.append(f"{member} missing from the archive")
    report.counts = {"files": verification["files"]}
    report.restart = {"required": True, "method": "host-agent"}
    return report


# --------------------------------------------------------------------------- #
# foreign restore / import
# --------------------------------------------------------------------------- #
def _resolve_database(archive: Path, source: str,
                      report: RestoreReport) -> Path:
    """Find (or build) the SQLite database an upload carries.

    Three very different uploads reach this function: a bare ``x-ui.db``, a
    Marzban backup whose database is a **MySQL dump**, and a proper archive
    that holds a database file. Each is turned into something readable.
    """
    kind = restore_formats.classify(archive)
    if kind == "database":
        report.steps.append(f"{archive.name}: SQLite database")
        return archive
    if kind == "sqldump":
        built = restore_formats.materialize_database(archive, archive.parent)
        report.steps.append(f"{archive.name}: SQL dump replayed into {built.name}")
        return built

    staging = archive.parent / ".extract"
    if staging.exists():
        shutil.rmtree(staging)
    _extract(archive, staging)
    report.steps.append(f"unpacked {archive.name} ({restore_formats.classify(archive)})")

    databases = restore_sources.find_databases(staging)
    if databases:
        chosen = restore_sources.pick_database(staging, source)
        report.steps.append(f"database: {chosen.name}")
        return chosen

    dumps = restore_sources.find_dumps(staging)
    if dumps:
        chosen_dump = max(dumps, key=lambda item: item.stat().st_size)
        built = restore_formats.materialize_database(chosen_dump, staging)
        report.steps.append(f"database: replayed SQL dump {chosen_dump.name}")
        return built

    names = sorted(item.name for item in staging.rglob("*") if item.is_file())[:10]
    raise RestoreSourceError(
        f"no database or SQL dump found in {archive.name}"
        + (f" (the archive holds: {', '.join(names)})" if names else "")
        + ". Accepted uploads: a Zagros/Marzban/3x-ui archive, an SQLite file, "
          "or a .sql dump.")


def _legacy_import(snapshot, legacy_session_factory, dry_run: bool):
    """Write the source's rows into the store the panel actually manages.

    Order is load-bearing: admins first (users carry ``admin_id``), then the
    users, then the ledgers that hang off them. Every step is idempotent, so a
    re-run converges instead of duplicating.
    """
    from app.persistence import legacy_import

    admins = legacy_import.import_admins(snapshot, legacy_session_factory,
                                         dry_run=dry_run)
    users = legacy_import.import_users(snapshot, legacy_session_factory,
                                       admin_ids=admins.get("admin_ids"),
                                       dry_run=dry_run)
    logs = legacy_import.import_usage_reset_logs(snapshot, legacy_session_factory,
                                                 dry_run=dry_run)
    nodes = legacy_import.import_nodes(snapshot, legacy_session_factory,
                                       dry_run=dry_run)
    tls = legacy_import.import_tls_row(snapshot, legacy_session_factory,
                                       dry_run=dry_run)
    users["warnings"] = (list(users.get("warnings") or [])
                         + list(admins["warnings"]) + list(logs["warnings"])
                         + list(nodes["warnings"]) + list(tls["warnings"]))
    users.update({
        "panel_admins_created": admins["created"],
        "panel_nodes_created": nodes["created"],
        "panel_usage_logs_imported": logs["imported"],
        "panel_usage_logs_without_user": logs["skipped_no_user"],
        "panel_usage_logs_unknown_user": logs["skipped_unknown_user"],
        "panel_usage_logs_duplicate": logs["skipped_duplicate"],
        "panel_tls_imported": tls["imported"],
    })
    return users


def _read_with_fallback(db_path: Path, source: str, report: RestoreReport):
    """Read *db_path* as *source*, retrying as the panel it looks like.

    Picking the wrong source in the UI is easy and the cost used to be silent:
    a 3x-ui database read as Marzban imports nothing and reports success. When
    our own reading of the selected source finds no users but the file clearly
    belongs to another panel, that panel wins and the report says so.
    """
    detected = restore_sources.identify_database(db_path)
    if (detected.get("source") and detected["source"] != source
            and detected.get("confidence", 0) >= 0.6):
        report.warnings.append(
            f"this database looks like {detected['source']}, not {source} "
            f"(evidence: {', '.join(detected['evidence'][:5])}). "
            "Continuing with the source you selected.")

    snapshot, notes = restore_sources.read_snapshot(source, db_path)
    if not snapshot.users and detected.get("source") and detected["source"] != source:
        other = detected["source"]
        retry, retry_notes = restore_sources.read_snapshot(other, db_path)
        if retry.users:
            report.warnings.append(
                f"reading it as {source} found no users — imported as {other} instead.")
            return retry, retry_notes, other
    return snapshot, notes, source


def _attach_xray_payload(archive: Path, snapshot, report: RestoreReport, *,
                         apply: bool) -> None:
    """Pick the source's whole xray document (and its certs) out of the upload."""
    staging = archive.parent / ".extract"
    if not staging.is_dir():
        return  # a bare database/dump upload carries no core configuration
    from app.platform import restore_xray

    try:
        payload = restore_xray.read_payload(staging)
    except Exception as exc:  # noqa: BLE001 — never fail the import on this
        report.warnings.append(f"the source's xray configuration could not be read: {exc}")
        return
    report.warnings.extend(payload.warnings)
    report.notes.extend(payload.notes)
    if not payload.document:
        return
    snapshot.xray_document = payload.document
    snapshot.xray_certificates = payload.certificates
    report.pending_xray_document = payload.document
    report.pending_xray_certificates = payload.certificates
    report.counts.update(payload.counts)
    report.steps.append(
        f"xray configuration found in the archive ({payload.origin}): "
        f"{report.counts['xray_inbounds']} inbound(s), "
        f"{report.counts['xray_outbounds']} outbound(s), "
        f"{report.counts['xray_routing_rules']} routing rule(s)"
        + (f", {report.counts['xray_certificates']} certificate pair(s)" if
           report.counts["xray_certificates"] else "")
        + (" — restored with their exact tags" if apply
           else " — applying restores them with their exact tags"))


def _inspect_foreign(archive: Path, source: str, report: RestoreReport, *,
                     session_factory=None, cipher=None, users_repo=None,
                     legacy_session_factory=None, apply: bool = False) -> RestoreReport:
    staging = archive.parent / ".extract"
    try:
        db_path = _resolve_database(archive, source, report)
        snapshot, notes, used_source = _read_with_fallback(db_path, source, report)
        report.source = used_source
        report.steps.append(f"read {db_path.name} as {used_source}")
        report.counts = {"users": len(snapshot.users), "hosts": len(snapshot.hosts),
                         "admins": len(snapshot.admins), "nodes": len(snapshot.nodes),
                         "inbounds": len(snapshot.inbounds)}
        # listeners carried by the source (3x-ui): created on the xray core
        # by the API layer after the rows are in — previewed here so the
        # operator sees them BEFORE applying, with what cannot be carried.
        report.pending_inbounds = [dict(item) for item in snapshot.inbounds]
        report.pending_hosts = [dict(item) for item in snapshot.hosts]
        # every user of the source that exists on the panel afterwards
        # (created by this run OR an earlier one) is converged onto the
        # imported inbounds by the API layer — unknown names are skipped there
        report.imported_usernames = [
            str(u.get("username")) for u in snapshot.users if u.get("username")]
        if snapshot.inbounds:
            summary = ", ".join(
                f"{item.get('tag')} ({item.get('protocol')}/"
                f"{(item.get('settings') or {}).get('transport', 'tcp')}:{item.get('port')})"
                for item in snapshot.inbounds[:12])
            more = len(snapshot.inbounds) - 12
            report.steps.append(
                f"{len(snapshot.inbounds)} inbound(s) found in the source: {summary}"
                + (f" (+{more} more)" if more > 0 else "")
                + (" — they will be created on the xray core" if apply
                   else " — applying creates them on the xray core"))
            for item in snapshot.inbounds:
                for note in item.get("notes") or []:
                    report.notes.append(f"inbound {item.get('tag')}: {note}")

        # A source that keeps its xray configuration OUTSIDE the database
        # (Marzban: marzban_data/xray_config.json) carries its listeners,
        # outbounds, routing rules and certificates right there. Reading the
        # database alone is why a restored Marzban panel used to come up with
        # users and zero inbounds.
        _attach_xray_payload(archive, snapshot, report, apply=apply)

        if session_factory is None or cipher is None or users_repo is None:
            report.warnings.append("preview only — the importer is not wired to a session")
            return report

        from app.persistence.migration import LegacyImportService

        service = LegacyImportService(session_factory, users_repo, cipher)
        migration = service.migrate(snapshot, dry_run=not apply)
        report.counts.update({k: v for k, v in migration.as_dict().items()
                              if isinstance(v, int)})
        report.warnings.extend(migration.warnings[:20])
        report.notes.extend(getattr(migration, "notes", [])[:10])

        # The platform side is not the panel's user list. Without this the
        # import reports hundreds of users and the operator sees none of them.
        if legacy_session_factory is None:
            report.warnings.append(
                "users were NOT written to the panel's user list — the legacy "
                "store is not reachable from here")
        else:
            panel = _legacy_import(snapshot, legacy_session_factory, not apply)
            report.counts.update({"panel_users": panel["created"],
                                  "panel_proxies": panel["proxies_created"],
                                  "panel_users_already_present": panel["skipped_existing"],
                                  "panel_admins": panel.get("panel_admins_created", 0),
                                  "panel_nodes": panel.get("panel_nodes_created", 0),
                                  "panel_usage_logs": panel.get(
                                      "panel_usage_logs_imported", 0)})
            if panel.get("panel_admins_created"):
                report.steps.append(
                    f"{panel['panel_admins_created']} admin(s) written to the panel's "
                    "own admin table (the users' owner and the login path)")
            if panel.get("panel_nodes_created"):
                report.steps.append(
                    f"{panel['panel_nodes_created']} node(s) written to the panel's "
                    "own node table — they re-connect their agent before serving")
            logs_imported = panel.get("panel_usage_logs_imported") or 0
            if logs_imported or panel.get("panel_usage_logs_without_user"):
                report.steps.append(
                    f"{logs_imported} usage-reset row(s) imported — imported users "
                    "keep their LIFETIME usage, not just the current cycle")
            if panel.get("panel_usage_logs_without_user"):
                report.warnings.append(
                    f"{panel['panel_usage_logs_without_user']} usage-reset row(s) in "
                    "the source have no user (deleted users' history) and cannot be "
                    "attributed — they were skipped, not guessed")
            if panel.get("panel_usage_logs_duplicate"):
                report.counts["panel_usage_logs_duplicate"] = panel[
                    "panel_usage_logs_duplicate"]
            restricted = panel.get("proxies_restricted") or 0
            if restricted:
                report.counts["panel_proxies_restricted"] = restricted
                report.steps.append(
                    f"{restricted} imported proxy(ies) bound to exactly the "
                    "inbounds the source assigned them — the other listeners "
                    "of those protocols are excluded for these users")
            report.warnings.extend(panel["warnings"])
            report.steps.append(
                f"{panel['created']} user(s) written to the panel's user list "
                f"({panel['proxies_created']} proxies)"
                if apply else
                f"{panel['created']} user(s) would appear in the user list "
                f"({panel['proxies_created']} proxies)")

        # f-import-links: users keep the subscription URLs they already have.
        source_secret = (notes or {}).get("source_jwt_secret")
        if source_secret and snapshot.users:
            if apply:
                try:
                    from app.utils.jwt import install_imported_sub_secret

                    added = install_imported_sub_secret(str(source_secret))
                    report.steps.append(
                        "old subscription links keep working: the source "
                        "panel's signing secret is accepted alongside ours "
                        + ("(installed now)" if added else "(already installed)"))
                except Exception as exc:  # noqa: BLE001 - never fail the import here
                    report.warnings.append(
                        f"could not install the source subscription secret: {exc}")
            else:
                report.steps.append(
                    "applying will also accept the source panel's signing "
                    "secret so existing subscription links keep working")
        if report.source == "3x-ui" and snapshot.users:
            report.warnings.append(
                "3x-ui subscription links point at the OLD panel's separate "
                "sub server (its own host:port, unsigned ids) — they cannot "
                "be served here. Imported users keep their proxy credentials; "
                "share their new Zagros subscription links.")
        report.steps.append("import applied" if apply else "import previewed (dry run)")
        if apply:
            report.credentials = dict(notes.get("generated_admin_passwords") or {})
            if report.credentials:
                report.warnings.append(
                    "These admins were imported with a NEW password (the source "
                    "hash could not be verified). Save it now — it is shown once.")
        report.dry_run = not apply
        return report
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def restore_foreign(archive: Path, source: str, *, session_factory, cipher,
                    users_repo, legacy_session_factory=None) -> RestoreReport:
    report = RestoreReport(source=source, archive=Path(archive).name, dry_run=False)
    try:
        result = _inspect_foreign(Path(archive), source, report, session_factory=session_factory,
                                  cipher=cipher, users_repo=users_repo,
                                  legacy_session_factory=legacy_session_factory, apply=True)
    except RestoreError:
        raise
    except Exception as exc:  # noqa: BLE001 - name the failing row, never a bare 500
        from sqlalchemy.exc import SQLAlchemyError

        if isinstance(exc, SQLAlchemyError):
            detail = str(getattr(exc, "orig", None) or exc).splitlines()[0]
            raise RestoreError(
                f"the {source} import stopped at the database: {detail} — "
                "nothing after that row was written; fix the offending record "
                "in the source and upload the archive again") from exc
        raise RestoreError(f"the {source} import failed: {exc}") from exc
    result.restart = {"required": False,
                      "reason": "an import changes rows, not the deployment"}
    return result


# --------------------------------------------------------------------------- #
# zagros restore
# --------------------------------------------------------------------------- #
def restore_zagros(archive: "Path | str | list[Path | str] | tuple[Path | str, ...]",
                   *, data_dir: str | os.PathLike[str],
                   database_url: str | None, legacy_database_url: str | None = None,
                   config_dir: str | os.PathLike[str] | None = None,
                   allow_config: bool = True,
                   session_factory=None, cipher=None, users_repo=None,
                   legacy_session_factory=None) -> RestoreReport:
    """Restore our own archive and request a restart to pick it up.

    *archive* may also be a list of uploaded files — the ``.part-NNN`` slices
    and/or the db+data bundles the backup service delivered. They are joined
    and verified before anything is touched (see :func:`resolve_inputs`).

    The fast path swaps the database files back. That only works when this
    panel runs the same engine the archive was taken from — a panel on MySQL
    cannot adopt a SQLite file, so there the rows are imported through the
    migration pipeline instead (and the report says which happened).
    """
    resolved, notes = resolve_inputs(archive, source="zagros")
    archive = Path(resolved)
    report = RestoreReport(source="zagros", archive=archive.name, dry_run=False)
    report.steps.extend(notes)
    # Not a Zagros backup archive (bare sqlite / zip holding one / sql dump)?
    # Apply as a row-level import instead of refusing — same contract inspect
    # previews.
    try:
        backup_store.meta_of(archive)
    except Exception:  # noqa: BLE001 — not our archive format
        return restore_foreign(archive, "zagros", session_factory=session_factory,
                               cipher=cipher, users_repo=users_repo,
                               legacy_session_factory=legacy_session_factory)
    data_root = Path(data_dir)
    staging = archive.parent / ".extract"
    if staging.exists():
        shutil.rmtree(staging)

    try:
        _extract(archive, staging)

        # 1. verify before touching anything
        verification = backup_store.verify(archive)
        if not verification["ok"]:
            report.warnings.extend(verification["problems"][:10])
        report.steps.append(f"verified {verification['files']} files")

        # 2. panel data (certificates, keys, core configs, templates, ...)
        inner = staging / "data" / "panel-data.tar.gz"
        if inner.is_file():
            written, skipped = _extract_live(inner, data_root)
            report.steps.append(f"restored {len(written)} panel-data paths")
            report.counts["data_paths"] = len(written)
            for item in skipped[:5]:
                report.warnings.append(f"skipped {item} — reinstall the core "
                                       "from Core Management if you need it")
        else:
            report.warnings.append("no data/panel-data.tar.gz — data not restored")

        # 3. databases
        engines_match = _engine_of(database_url) == "sqlite"
        if engines_match:
            present = {f"db/{entry.name}" for entry in (staging / "db").iterdir()} \
                if (staging / "db").is_dir() else set()
            db_members = backup_store.db_member_map(present)
            swapped = set()
            for member, url in ((db_members["platform"], database_url),
                                (db_members["legacy"], legacy_database_url)):
                if member is None:
                    continue
                dumped = staging / member
                if not dumped.is_file() or not url:
                    continue
                target = _target_of(url)
                if target is None:
                    report.warnings.append(f"{member}: non-SQLite database URL — not restored")
                    continue
                if target in swapped:
                    continue
                _swap_database(dumped, target)
                swapped.add(target)
                report.steps.append(f"restored database → {target}")
        else:
            imported = _import_rows(staging, report, session_factory=session_factory,
                                    cipher=cipher, users_repo=users_repo,
                                    legacy_session_factory=legacy_session_factory)
            if not imported:
                report.warnings.append(
                    f"this panel runs {_engine_of(database_url) or 'a non-SQLite engine'}, "
                    "so the archive's database file cannot be copied into place and the "
                    "row-level import was not available — the databases were left untouched.")

        # 4. deployment configuration (only when it came from this archive)
        if allow_config:
            env_src = staging / "config" / ".env"
            if env_src.is_file():
                target = _env_target(config_dir, data_root)
                if target:
                    shutil.copy2(env_src, target)
                    report.steps.append(f"restored {target}")
                else:
                    report.warnings.append(
                        "config/.env present in the archive but no deployment "
                        "directory is reachable from the container — copy it manually.")
            else:
                report.warnings.append("no config/.env in the archive — "
                                       "deployment settings left untouched")

        # 5. ask the host agent to restart us
        report.restart = request_restart(data_root)
        report.steps.append(report.restart.get("detail", "restart requested"))
        if not report.restart.get("accepted"):
            report.warnings.append(
                "Run `sudo zagros restart` on the host to finish the restore.")
        return report
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def _engine_of(url: str | None) -> str | None:
    """``sqlite`` / ``mysql`` / ``postgresql`` — or None when unknown."""
    if not url:
        return None
    lowered = url.lower()
    for engine in ("sqlite", "mysql", "mariadb", "postgresql", "postgres"):
        if lowered.startswith(engine):
            return "mysql" if engine == "mariadb" else (
                "postgresql" if engine == "postgres" else engine)
    return None


def _import_rows(staging: Path, report: RestoreReport, *, session_factory,
                 cipher, users_repo, legacy_session_factory=None) -> bool:
    """Import the archive's rows instead of copying its database file.

    This is the MySQL-panel path (and the safety net whenever a database file
    cannot be swapped in): users, their usage, admins and hosts are read from
    the archive and written through the repositories, so the engine on this
    side does not matter.
    """
    if session_factory is None or cipher is None or users_repo is None:
        return False

    from app.persistence.migration import LegacyImportService

    service = LegacyImportService(session_factory, users_repo, cipher)
    imported_any = False
    present = {f"db/{entry.name}" for entry in (staging / "db").iterdir()} \
        if (staging / "db").is_dir() else set()
    db_members = backup_store.db_member_map(present)
    for role, source in (("platform", "zagros"), ("legacy", "marzban")):
        member = db_members[role]
        if member is None:
            continue
        dumped = staging / member
        if not dumped.is_file():
            continue
        try:
            snapshot, notes = restore_sources.read_snapshot(source, dumped)
        except RestoreError as exc:
            report.warnings.append(f"{member}: {exc}")
            continue
        if not (snapshot.users or snapshot.admins):
            continue
        migration = service.migrate(snapshot, dry_run=False)
        report.counts.update({k: v for k, v in migration.as_dict().items()
                              if isinstance(v, int)})
        report.credentials.update(notes.get("generated_admin_passwords") or {})
        report.warnings.extend(migration.warnings[:10])
        if legacy_session_factory is not None and snapshot.users:
            panel = _legacy_import(snapshot, legacy_session_factory, False)
            report.counts.update({"panel_users": panel["created"],
                                  "panel_proxies": panel["proxies_created"]})
            report.warnings.extend(panel["warnings"])
        report.steps.append(
            f"imported rows from {member} into this panel's database "
            f"({len(snapshot.users)} users)")
        imported_any = True
    return imported_any


def _target_of(url: str) -> Path | None:
    return backup_store.sqlite_path(url)


def _swap_database(dumped: Path, target: Path) -> None:
    """Replace a live SQLite file (and drop stale WAL/SHM sidecars)."""
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(target.name + ".restore-tmp")
    shutil.copy2(dumped, tmp)
    os.replace(tmp, target)
    for suffix in ("-wal", "-shm"):
        sidecar = target.with_name(target.name + suffix)
        if sidecar.exists():
            try:
                sidecar.unlink()
            except OSError:  # pragma: no cover
                pass
    # sanity: the restored file must be a readable SQLite database
    con = sqlite3.connect(f"file:{target}?mode=ro", uri=True, timeout=10)
    try:
        con.execute("SELECT count(*) FROM sqlite_master").fetchone()
    finally:
        con.close()


def _env_target(config_dir: str | os.PathLike[str] | None, data_root: Path) -> Path | None:
    candidates: list[Path] = []
    if config_dir:
        candidates.append(Path(config_dir))
    env_home = os.environ.get("ZAGROS_HOME")
    if env_home:
        candidates.append(Path(env_home))
    candidates += [Path("/opt/zagros"), data_root.parent / "zagros"]
    for candidate in candidates:
        if (candidate / ".env").is_file() and os.access(candidate, os.W_OK):
            return candidate / ".env"
    return None


# --------------------------------------------------------------------------- #
# restart
# --------------------------------------------------------------------------- #
def agent_supports_restart(data_dir: str | os.PathLike[str]) -> bool:
    """True when the installed host agent understands restart requests."""
    root = Path(data_dir) / "host-actions"
    caps = root / AGENT_CAPABILITIES
    if not caps.is_file():
        return False  # agent predates the capability file → unknown/older
    try:
        payload = json.loads(caps.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    actions = payload.get("actions") or []
    return "restart-panel" in actions


def request_restart(data_dir: str | os.PathLike[str]) -> dict[str, Any]:
    """Ask the host agent to recreate the container.

    The panel cannot restart itself (it would be killing its own process), so
    the request is dropped where the privileged host agent watches for it.
    """
    root = Path(data_dir) / "host-actions"
    if not (root / ".agent-ready").is_file():
        return {"accepted": False, "reason": "host agent not installed",
                "detail": "run `sudo zagros advanced install-host-agent`, then restart",
                "required": True}
    if not agent_supports_restart(data_dir):
        return {"accepted": False, "reason": "host agent too old for restart requests",
                "detail": "update the agent: sudo zagros advanced install-host-agent",
                "required": True}
    root.mkdir(parents=True, exist_ok=True)
    payload = {"version": 1, "action": "restart-panel",
               "requested_at": int(time.time()),
               "reason": "restore completed"}
    path = root / RESTART_REQUEST
    part = path.with_suffix(".part")
    part.write_text(json.dumps(payload, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(part, 0o600)
    os.replace(part, path)
    return {"accepted": True, "status": "pending", "required": True,
            "detail": "restart requested — the host agent will recreate the container"}
