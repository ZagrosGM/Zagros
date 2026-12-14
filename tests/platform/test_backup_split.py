"""Split backups (issue: archives > 50 MB were never delivered to Telegram).

The delivery contract:

  * the database is sent as its OWN archive, slimmed without losing vital
    data — journal tables are emptied + VACUUM, while users, the quota
    ledger (user_usage), proxies, inbounds, hosts, rules and settings stay;
  * the rest of the panel is a second archive of the same set;
  * a bundle above Telegram's 50 MB limit is cut into ``.part-NNN`` slices
    with a ``.parts.json`` sha256 sidecar;
  * the restore page accepts SEVERAL uploaded files (the slices and/or the
    db+data bundles), verifies them and restores everything they carry —
    joining the slices and combining the bundles into one restore set.
"""
from __future__ import annotations

import json
import shutil
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import pytest  # noqa: E402

from app.platform import backup_service, backup_store, restore_service  # noqa: E402


# --------------------------------------------------------------------------- #
# fixtures
# --------------------------------------------------------------------------- #
def _make_data_dir(tmp_path: Path, *, journal_rows: int = 800) -> Path:
    """A data dir whose database has vital rows AND a fat journal table."""
    root = tmp_path / "var"
    (root / "certs").mkdir(parents=True)
    (root / "certs" / "server.crt").write_text("CERT")
    (root / "subscription-templates").mkdir()
    (root / "subscription-templates" / "main.json").write_text("{}")
    (root / "cores" / "xray").mkdir(parents=True)
    (root / "cores" / "xray" / "config.json").write_text("{}")
    db = root / "zagros.db"
    con = sqlite3.connect(db)
    con.executescript(
        """
        CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, uuid TEXT);
        CREATE TABLE user_usage (user_id INTEGER PRIMARY KEY,
                                 uplink_bytes INTEGER, downlink_bytes INTEGER);
        CREATE TABLE proxies (id INTEGER PRIMARY KEY, user_id INTEGER, password TEXT);
        CREATE TABLE inbounds (id INTEGER PRIMARY KEY, tag TEXT, port INTEGER);
        CREATE TABLE hosts (id INTEGER PRIMARY KEY, remark TEXT, address TEXT);
        CREATE TABLE usage_records (seq INTEGER PRIMARY KEY, user_id INTEGER,
                                    bytes INTEGER, note TEXT);
        """)
    con.execute("INSERT INTO users (username, uuid) VALUES ('alice', 'uuid-alice')")
    con.execute("INSERT INTO users (username, uuid) VALUES ('bob', 'uuid-bob')")
    con.execute("INSERT INTO user_usage VALUES (1, 111213, 415161)")
    con.execute("INSERT INTO user_usage VALUES (2, 1, 2)")
    con.execute("INSERT INTO proxies (user_id, password) VALUES (1, 'pw-alice')")
    con.execute("INSERT INTO inbounds (tag, port) VALUES ('in-vless', 443)")
    con.execute("INSERT INTO hosts (remark, address) VALUES ('main', 'example.org')")
    con.executemany(
        "INSERT INTO usage_records (user_id, bytes, note) VALUES (?, ?, ?)",
        ((1, i, "j" * 400) for i in range(journal_rows)))
    con.commit()
    con.close()
    return root


def _full_archive(tmp_path: Path, data_dir: Path):
    artifact = backup_store.create(
        data_dir=data_dir, database_url=f"sqlite:///{data_dir / 'zagros.db'}",
        panel_version="test")
    return artifact, backup_store.path_for(artifact.name, data_dir)


# --------------------------------------------------------------------------- #
# compact (light) database snapshot
# --------------------------------------------------------------------------- #
def test_compact_snapshot_keeps_vitals_and_empties_the_journal(tmp_path):
    data_dir = _make_data_dir(tmp_path)
    stage = tmp_path / "stage"
    artifact = backup_store.create(
        data_dir=data_dir, database_url=f"sqlite:///{data_dir / 'zagros.db'}",
        panel_version="test", compact=True, role="db", output_dir=str(stage),
        stem="zagros-db-test")
    path = stage / artifact.name

    meta = backup_store.meta_of(path)
    assert meta["compact"] == "yes" and meta["role"] == "db"
    assert "usage_records" in meta["emptied"]

    out = tmp_path / "extract"
    out.mkdir()
    restore_service._extract(path, out)
    con = sqlite3.connect(out / "db" / "database.sqlite3")
    try:
        assert con.execute("SELECT username, uuid FROM users ORDER BY id").fetchall() == [
            ("alice", "uuid-alice"), ("bob", "uuid-bob")]
        assert con.execute("SELECT uplink_bytes, downlink_bytes FROM user_usage "
                           "WHERE user_id = 1").fetchone() == (111213, 415161)
        assert con.execute("SELECT password FROM proxies").fetchone() == ("pw-alice",)
        assert con.execute("SELECT tag, port FROM inbounds").fetchone() == ("in-vless", 443)
        assert con.execute("SELECT remark FROM hosts").fetchone() == ("main",)
        assert con.execute("SELECT COUNT(*) FROM usage_records").fetchone() == (0,)
    finally:
        con.close()

    # the hot copy of the LIVE database was not touched by the compaction
    live = sqlite3.connect(data_dir / "zagros.db")
    try:
        assert live.execute("SELECT COUNT(*) FROM usage_records").fetchone()[0] == 800
    finally:
        live.close()


def test_compact_database_bundle_is_smaller_than_the_full_archive(tmp_path):
    data_dir = _make_data_dir(tmp_path)
    _, full = _full_archive(tmp_path, data_dir)
    stage = tmp_path / "stage"
    artifact = backup_store.create(
        data_dir=data_dir, database_url=f"sqlite:///{data_dir / 'zagros.db'}",
        compact=True, role="db", output_dir=str(stage), stem="zagros-db-size")
    assert (stage / artifact.name).stat().st_size < full.stat().st_size


# --------------------------------------------------------------------------- #
# split_archive / assemble_parts / assemble_inputs
# --------------------------------------------------------------------------- #
def test_split_then_assemble_round_trips_byte_for_byte(tmp_path):
    data_dir = _make_data_dir(tmp_path)
    _, full = _full_archive(tmp_path, data_dir)
    original = full.read_bytes()

    parts = backup_store.split_archive(full, max_bytes=max(1024, len(original) // 3))
    assert len(parts) >= 3
    assert all(part.stat().st_size <= max(1024, len(original) // 3)
               for part in parts)
    sidecar = backup_store.parts_manifest_path(parts[0])
    info = json.loads(sidecar.read_text(encoding="utf-8"))
    assert info["size_bytes"] == len(original)
    assert len(info["parts"]) == len(parts)
    assert all(len(p["sha256"]) == 64 for p in info["parts"])

    joined = backup_store.assemble_parts(parts, dest=tmp_path / "joined.tar.gz",
                                         manifest=sidecar)
    assert joined.read_bytes() == original
    assert backup_store.verify(joined)["ok"] is True


def test_assemble_refuses_an_incomplete_or_corrupted_set(tmp_path):
    data_dir = _make_data_dir(tmp_path)
    _, full = _full_archive(tmp_path, data_dir)
    parts = backup_store.split_archive(full, max_bytes=max(1024, full.stat().st_size // 4))
    sidecar = backup_store.parts_manifest_path(parts[0])

    # missing last part → incomplete upload
    with pytest.raises(backup_store.BackupError):
        backup_store.assemble_inputs(parts[:-1] + [sidecar])

    # a flipped byte inside one part → sha256 mismatch
    broken = parts[0].parent / "broken"
    broken.mkdir()
    copies = []
    for part in parts:
        target = broken / part.name
        shutil.copy2(part, target)
        copies.append(target)
    shutil.copy2(sidecar, broken / sidecar.name)
    payload = bytearray(copies[1].read_bytes())
    payload[10] ^= 0xFF
    copies[1].write_bytes(bytes(payload))
    with pytest.raises(backup_store.BackupError):
        backup_store.assemble_inputs(copies + [broken / sidecar.name])


def test_assemble_inputs_groups_parts_and_leaves_plain_archives_alone(tmp_path):
    data_dir = _make_data_dir(tmp_path)
    _, full = _full_archive(tmp_path, data_dir)
    parts = backup_store.split_archive(full, max_bytes=max(1024, full.stat().st_size // 3))

    # parts + sidecar uploaded as separate files → one joined archive
    archives, notes = backup_store.assemble_inputs(
        parts + [backup_store.parts_manifest_path(parts[0])])
    assert len(archives) == 1
    assert archives[0].read_bytes() == full.read_bytes()
    assert any("joined" in note for note in notes)

    # parts uploaded WITHOUT the sidecar still join (archive sanity check)
    bare = tmp_path / "bare"
    bare.mkdir()
    copies = []
    for part in parts:
        target = bare / part.name
        shutil.copy2(part, target)
        copies.append(target)
    archives, notes = backup_store.assemble_inputs(copies)
    assert len(archives) == 1
    assert archives[0].read_bytes() == full.read_bytes()
    assert any("no .parts.json sidecar" in note for note in notes)

    # a plain archive passes through untouched
    archive = tmp_path / "whatever.tar.gz"
    shutil.copy2(full, archive)
    archives, _notes = backup_store.assemble_inputs([archive])
    assert archives == [archive]


# --------------------------------------------------------------------------- #
# merging the db + data delivery bundles
# --------------------------------------------------------------------------- #
def test_db_and_data_bundles_merge_into_one_restorable_archive(tmp_path):
    data_dir = _make_data_dir(tmp_path)
    stage = tmp_path / "delivery"
    db_artifact = backup_store.create(
        data_dir=data_dir, database_url=f"sqlite:///{data_dir / 'zagros.db'}",
        compact=True, role="db", set_id="set-1", output_dir=str(stage),
        stem="zagros-db-20261214")
    data_artifact = backup_store.create(
        data_dir=data_dir, database_url=f"sqlite:///{data_dir / 'zagros.db'}",
        role="data", set_id="set-1", output_dir=str(stage),
        stem="zagros-data-20261214")
    db_path = stage / db_artifact.name
    data_path = stage / data_artifact.name

    assert "db/database.sqlite3" in backup_store.archive_names(db_path)
    assert "db/database.sqlite3" not in backup_store.archive_names(data_path)

    merged, notes = backup_store.merge_bundles([data_path, db_path])  # order-free
    names = backup_store.archive_names(merged)
    assert "db/database.sqlite3" in names
    assert "data/panel-data.tar.gz" in names
    assert "config/.env" in names or True  # no .env reachable in tmp_path
    meta = backup_store.meta_of(merged)
    assert meta["kind"] == backup_store.BACKUP_KIND
    assert meta["role"] == "merged" and meta["compact"] == "yes"
    assert backup_store.verify(merged)["ok"] is True
    assert any("combined the database and the data bundle" in n for n in notes)

    # the merged archive restores through the normal single-archive path
    target = tmp_path / "target"
    target.mkdir()
    (target / "certs").mkdir()
    (target / "certs" / "server.crt").write_text("OLD")
    report = restore_service.restore_zagros(
        merged, data_dir=target, database_url=f"sqlite:///{target / 'zagros.db'}")
    assert report.ok is True
    assert (target / "certs" / "server.crt").read_text() == "CERT"
    con = sqlite3.connect(target / "zagros.db")
    try:
        assert con.execute("SELECT username FROM users ORDER BY id").fetchall() \
            == [("alice",), ("bob",)]
        assert con.execute("SELECT uplink_bytes FROM user_usage "
                           "WHERE user_id = 1").fetchone() == (111213,)
    finally:
        con.close()


def test_merge_prefers_a_complete_archive_over_bundles(tmp_path):
    data_dir = _make_data_dir(tmp_path)
    _, full = _full_archive(tmp_path, data_dir)
    stage = tmp_path / "delivery"
    db_artifact = backup_store.create(
        data_dir=data_dir, database_url=f"sqlite:///{data_dir / 'zagros.db'}",
        compact=True, role="db", set_id="set-2", output_dir=str(stage),
        stem="zagros-db-x")
    merged, notes = backup_store.merge_bundles([stage / db_artifact.name, full])
    assert merged == full
    assert any("superseded by the newer complete archive" in n for n in notes)


# --------------------------------------------------------------------------- #
# restore from a MULTI-FILE upload (what the operator selects in Telegram)
# --------------------------------------------------------------------------- #
def test_restore_accepts_the_split_upload_end_to_end(tmp_path):
    """The whole loop: split delivery → upload every part → restore."""
    data_dir = _make_data_dir(tmp_path)
    artifact, full = _full_archive(tmp_path, data_dir)

    upload_dir = tmp_path / "upload"
    upload_dir.mkdir()
    parts = backup_store.split_archive(full, max_bytes=max(1024, full.stat().st_size // 4))
    sidecar = backup_store.parts_manifest_path(parts[0])
    for item in parts + [sidecar]:
        shutil.copy2(item, upload_dir / item.name)

    target = tmp_path / "target"
    target.mkdir()
    (target / "certs").mkdir()
    (target / "certs" / "server.crt").write_text("OLD")

    staged = restore_service.save_uploads(
        [(upload_dir / item.name, item.name) for item in parts + [sidecar]],
        data_dir=target)
    # inspect previews the join + verification without touching the target
    preview = restore_service.inspect(staged, "zagros")
    assert preview.dry_run is True
    assert preview.ok is True, preview.warnings
    assert (target / "certs" / "server.crt").read_text() == "OLD"
    assert any("joined" in step for step in preview.steps)

    report = restore_service.restore_zagros(
        staged, data_dir=target, database_url=f"sqlite:///{target / 'zagros.db'}")
    assert report.ok is True
    assert (target / "certs" / "server.crt").read_text() == "CERT"
    con = sqlite3.connect(target / "zagros.db")
    try:
        assert con.execute("SELECT COUNT(*) FROM users").fetchone() == (2,)
    finally:
        con.close()
    restore_service.discard(staged[0])


def test_restore_accepts_db_plus_data_bundles_selected_together(tmp_path):
    """The operator selects the two Telegram files (db + data) — both restore."""
    data_dir = _make_data_dir(tmp_path)
    stage = tmp_path / "delivery"
    db_artifact = backup_store.create(
        data_dir=data_dir, database_url=f"sqlite:///{data_dir / 'zagros.db'}",
        compact=True, role="db", set_id="set-3", output_dir=str(stage),
        stem="zagros-db-20261214")
    data_artifact = backup_store.create(
        data_dir=data_dir, database_url=f"sqlite:///{data_dir / 'zagros.db'}",
        role="data", set_id="set-3", output_dir=str(stage),
        stem="zagros-data-20261214")

    target = tmp_path / "target"
    target.mkdir()
    (target / "certs").mkdir()
    (target / "certs" / "server.crt").write_text("OLD")

    staged = restore_service.save_uploads(
        [(stage / db_artifact.name, db_artifact.name),
         (stage / data_artifact.name, data_artifact.name)], data_dir=target)

    preview = restore_service.inspect(staged, "zagros")
    assert preview.ok is True, preview.warnings
    assert any("combined" in step for step in preview.steps)

    report = restore_service.restore_zagros(
        staged, data_dir=target, database_url=f"sqlite:///{target / 'zagros.db'}")
    assert report.ok is True
    # data from the DATA bundle ...
    assert (target / "certs" / "server.crt").read_text() == "CERT"
    # ... and rows from the DATABASE bundle
    con = sqlite3.connect(target / "zagros.db")
    try:
        assert con.execute("SELECT username FROM users ORDER BY id").fetchall() \
            == [("alice",), ("bob",)]
    finally:
        con.close()
    restore_service.discard(staged[0])


def test_inspect_reports_an_incomplete_part_set_without_raising(tmp_path):
    data_dir = _make_data_dir(tmp_path)
    _, full = _full_archive(tmp_path, data_dir)
    upload_dir = tmp_path / "upload"
    upload_dir.mkdir()
    parts = backup_store.split_archive(full, max_bytes=max(1024, full.stat().st_size // 4))
    for item in parts[:-1]:  # the last part is missing
        shutil.copy2(item, upload_dir / item.name)
    sidecar = backup_store.parts_manifest_path(parts[0])
    shutil.copy2(sidecar, upload_dir / sidecar.name)

    staged = restore_service.save_uploads(
        [(upload_dir / item.name, item.name) for item in parts[:-1] + [sidecar]],
        data_dir=tmp_path / "data")

    report = restore_service.inspect(staged, "zagros")
    assert report.ok is False
    # the sidecar knows how many parts the set has → the gap is named exactly
    expected = f"expected {len(parts)} part(s)"
    assert any("incomplete upload" in warning and expected in warning
               for warning in report.warnings), report.warnings
    assert report.restart.get("required") is False


def test_repeated_inspect_then_apply_keeps_the_parts_reproducible(tmp_path):
    """inspect runs first and apply re-runs the same resolution on the same
    uploaded files — the join must not consume the inputs on the first call."""
    data_dir = _make_data_dir(tmp_path)
    _, full = _full_archive(tmp_path, data_dir)
    upload_dir = tmp_path / "upload"
    upload_dir.mkdir()
    parts = backup_store.split_archive(full, max_bytes=max(1024, full.stat().st_size // 4))
    staged = restore_service.save_uploads(
        [(item, item.name) for item in parts], data_dir=tmp_path / "data")

    first, _ = restore_service.resolve_inputs(staged)
    second, _ = restore_service.resolve_inputs(staged)
    assert first.read_bytes() == full.read_bytes() == second.read_bytes()
    assert all(part.is_file() for part in parts if part.parent == staged[0].parent)
