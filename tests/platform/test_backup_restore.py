"""Backup & Restore (Settings → Backup & Restore).

The three things that must never break:

  * an archive is **byte-compatible with the host CLI** and excludes what must
    not be in it (core binaries, the backup folder itself, live DB files);
  * a restore from *another panel* is preview-first — ``inspect`` writes
    nothing, and only ``apply`` touches rows;
  * credentials that arrive from a panel whose hashing we cannot verify are
    re-issued, never imported blindly — an unusable admin is a lockout.

Run: pytest tests/platform/test_backup_restore.py -q
"""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import sys
import zipfile
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import pytest  # noqa: E402

from app.persistence.base import create_schema, create_session_factory  # noqa: E402
from app.persistence.cipher import SecretsCipher  # noqa: E402
from app.persistence.migration import LegacyImportService  # noqa: E402
from app.persistence.models import AdminModel, UserModel  # noqa: E402
from app.persistence import repositories as repos  # noqa: E402
from app.platform import backup_service, backup_store, restore_service  # noqa: E402
from app.platform import restore_formats, restore_sources  # noqa: E402
from app.platform.restore_errors import (  # noqa: E402
    RestoreError,
    RestoreFormatError,
)
from app.utils.passwords import verify_password  # noqa: E402


# --------------------------------------------------------------------------- #
# fixtures
# --------------------------------------------------------------------------- #
@pytest.fixture()
def data_dir(tmp_path):
    """A data directory that looks like a real deployment."""
    root = tmp_path / "var"
    (root / "certs").mkdir(parents=True)
    (root / "cores" / "xray" / "bin").mkdir(parents=True)
    (root / "cache").mkdir()
    (root / "subscription-templates").mkdir()
    (root / "certs" / "server.crt").write_text("CERT")
    (root / "cores" / "xray" / "bin" / "xray").write_bytes(b"binary")
    (root / "cores" / "xray" / "config.json").write_text("{}")
    (root / "cache" / "junk").write_bytes(b"x" * 4096)
    db = root / "zagros.db"
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT)")
    con.execute("INSERT INTO users (username) VALUES ('alice')")
    con.commit()
    con.close()
    return root


@pytest.fixture()
def session_factory(tmp_path):
    factory = create_session_factory(f"sqlite:///{tmp_path / 'platform.db'}")
    create_schema(factory)
    return factory


@pytest.fixture()
def importer(session_factory):
    cipher = SecretsCipher.from_master_secret("s" * 32)
    return LegacyImportService(session_factory, repos.UserRepository(session_factory, cipher),
                               cipher), cipher


@pytest.fixture()
def xui_db(tmp_path):
    """A 3x-ui ``x-ui.db`` with two clients, traffic and a panel admin."""
    import json

    db = tmp_path / "x-ui.db"
    con = sqlite3.connect(db)
    con.executescript(
        """
        CREATE TABLE users (id integer PRIMARY KEY AUTOINCREMENT, username text,
                            password text, login_secret text);
        CREATE TABLE inbounds (id integer PRIMARY KEY AUTOINCREMENT, user_id integer,
            up integer, down integer, total integer, remark text, enable numeric,
            expiry_time integer, listen text, port integer, protocol text, settings text,
            stream_settings text, sniffing text, tag text);
        CREATE TABLE client_traffics (id integer PRIMARY KEY AUTOINCREMENT,
            inbound_id integer, enable numeric, email text, up integer, down integer,
            expiry_time integer, total integer, reset integer DEFAULT 0);
        """)
    con.execute(
        "INSERT INTO inbounds (id,remark,enable,listen,port,protocol,settings,"
        "stream_settings,tag) VALUES (?,?,?,?,?,?,?,?,?)",
        (1, "Main-VLESS", 1, "0.0.0.0", 443, "vless",
         json.dumps({"clients": [
             {"id": "cid-1", "email": "Ali@Mail.com", "limitIp": 4, "flow": "xtls-rprx-vision"},
             {"id": "cid-2", "email": "sara", "limitIp": 0}]}),
         json.dumps({"security": "reality",
                     "realitySettings": {"serverNames": ["sni.test"]},
                     "wsSettings": {"path": "/p", "headers": {"Host": "h"}}}),
         "in-1"))
    con.execute("INSERT INTO client_traffics (inbound_id,enable,email,up,down,expiry_time,total)"
                " VALUES (?,?,?,?,?,?,?)", (1, 1, "Ali@Mail.com", 1000, 2000, 0, 0))
    con.execute("INSERT INTO client_traffics (inbound_id,enable,email,up,down,expiry_time,total)"
                " VALUES (?,?,?,?,?,?,?)", (1, 0, "sara", 5, 5, 1789000000000, 107374182400))
    con.execute("INSERT INTO users (username,password) VALUES (?,?)", ("boss", "nothash"))
    con.commit()
    con.close()
    return db


# --------------------------------------------------------------------------- #
# backup archive
# --------------------------------------------------------------------------- #
def test_archive_layout_and_exclusions(data_dir):
    artifact = backup_store.create(data_dir=data_dir,
                                   database_url=f"sqlite:///{data_dir / 'zagros.db'}",
                                   panel_version="1.0.0-alpha.9.4")
    path = backup_store.path_for(artifact.name, data_dir)

    with tarfile.open(path) as tar:
        names = set(tar.getnames())
    # f-backup-single: ONE database member for both layers
    assert {"manifest.json", "manifest.meta", "db/database.sqlite3",
            "data/panel-data.tar.gz"} <= names

    with tarfile.open(path) as tar:
        inner = tar.extractfile("data/panel-data.tar.gz").read()
    inner_path = data_dir.parent / "inner.tar.gz"
    inner_path.write_bytes(inner)
    with tarfile.open(inner_path) as tar:
        inner_names = tar.getnames()

    assert any("certs/server.crt" in n for n in inner_names)
    assert any("cores/xray/config.json" in n for n in inner_names)
    assert not any("/bin/xray" in n for n in inner_names), "core binaries must be excluded"
    assert not any(n.startswith("cache") for n in inner_names), "cache must be excluded"
    assert not any("zagros.db" in n for n in inner_names), "databases are dumped separately"


def test_hot_copy_is_readable_and_verify_passes(data_dir):
    artifact = backup_store.create(data_dir=data_dir,
                                   database_url=f"sqlite:///{data_dir / 'zagros.db'}")
    path = backup_store.path_for(artifact.name, data_dir)
    assert backup_store.verify(path)["ok"] is True

    with tarfile.open(path) as tar:
        payload = tar.extractfile("db/database.sqlite3").read()
    copy = data_dir.parent / "copy.db"
    copy.write_bytes(payload)
    assert sqlite3.connect(copy).execute("SELECT username FROM users").fetchone() == ("alice",)


def test_prune_keeps_newest(data_dir):
    for _ in range(3):
        backup_store.create(data_dir=data_dir,
                            database_url=f"sqlite:///{data_dir / 'zagros.db'}")
    assert len(backup_store.list_artifacts(data_dir)) == 3
    removed = backup_store.prune(1, data_dir)
    assert len(removed) == 2
    assert len(backup_store.list_artifacts(data_dir)) == 1


def test_archive_name_cannot_escape(tmp_path):
    """A hostile name is either rejected or flattened — never followed."""
    with pytest.raises(backup_store.BackupError):
        backup_store.safe_name("my backup.tar.gz")          # illegal characters
    # traversal is stripped to a basename, so the result stays inside the dir
    resolved = backup_store.path_for("../../etc/passwd.tar.gz", tmp_path)
    assert resolved.parent.resolve() == backup_store.directory(tmp_path).resolve()
    assert resolved.name == "passwd.tar.gz"


# --------------------------------------------------------------------------- #
# scheduled service
# --------------------------------------------------------------------------- #
def test_token_is_sealed_masked_and_preserved(session_factory):
    store = backup_service.SQLBackupServiceStore(
        session_factory, SecretsCipher.from_master_secret("t" * 32))
    saved = store.save(backup_service.BackupServiceSettings(
        enabled=True, chat_id="-100123", bot_token="999:SECRET"))

    assert "SECRET" not in str(saved.public_dict())
    assert saved.public_dict()["has_token"] is True
    assert store.load()[0].bot_token == "999:SECRET"

    # the UI never sees the token, so it cannot echo it back — keep ours
    again = store.save(backup_service.BackupServiceSettings(
        enabled=True, chat_id="-100123", bot_token="", keep=5))
    assert again.bot_token == "999:SECRET"
    assert again.keep == 5


def test_presets_become_cron():
    settings = backup_service.BackupServiceSettings(schedule="weekly", weekday=2,
                                                    at_hour=4, at_minute=30)
    assert settings.cron_expression() == "30 4 * * 2"
    assert backup_service.BackupServiceSettings(schedule="hourly", at_minute=15).cron_expression() \
        == "15 * * * *"


def test_validation_rejects_bad_configuration():
    settings = backup_service.BackupServiceSettings(enabled=True, chat_id="abc", bot_token="")
    assert any("numeric" in problem for problem in settings.validate())
    assert any("cron" in problem
               for problem in backup_service.BackupServiceSettings(
                   schedule="cron", cron="not a cron").validate())


# --------------------------------------------------------------------------- #
# foreign panels
# --------------------------------------------------------------------------- #
def test_3x_ui_mapping(xui_db):
    assert restore_sources.identify_database(xui_db)["source"] == "3x-ui"
    snapshot, notes = restore_sources.read_3x_ui(xui_db)

    by_name = {u["username"]: u for u in snapshot.users}
    assert set(by_name) == {"ali_mail_com", "sara"}
    assert by_name["ali_mail_com"]["ip_limit"] == 4              # limitIp
    assert by_name["ali_mail_com"]["device_limit"] is None        # HWID starts clear
    assert by_name["ali_mail_com"]["used_traffic"] == 3000       # up + down
    assert by_name["sara"]["status"] == "disabled"               # enable = 0
    assert by_name["sara"]["expire"] == 1789000000               # ms → s
    assert by_name["sara"]["data_limit"] == 107374182400
    assert snapshot.hosts[0]["port"] == 443
    assert snapshot.hosts[0]["sni"] == "sni.test"
    assert {a["username"] for a in snapshot.admins} == {"boss"}
    assert notes["generated_admin_passwords"]["boss"]


def test_username_sanitisation_is_unique():
    taken: set[str] = set()
    first, note = restore_sources.sanitize_username("Ali@Mail.com", taken)
    assert first == "ali_mail_com" and note
    second, _ = restore_sources.sanitize_username("ali mail com", taken)
    assert second != first


def test_import_is_preview_first_then_idempotent(xui_db, session_factory, importer, tmp_path):
    from sqlalchemy import select

    service, cipher = importer
    archive = tmp_path / "3xui.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(xui_db, arcname="x-ui.db")

    data = tmp_path / "data"
    data.mkdir()
    staged = restore_service.save_upload(archive, "3xui.tar.gz", data_dir=data)

    preview = restore_service.inspect(staged, "3x-ui", session_factory=session_factory,
                                      cipher=cipher,
                                      users_repo=repos.UserRepository(session_factory, cipher))
    assert preview.dry_run is True
    with session_factory() as session:
        assert session.scalars(select(UserModel)).all() == []

    report = restore_service.restore_foreign(
        staged, "3x-ui", session_factory=session_factory, cipher=cipher,
        users_repo=repos.UserRepository(session_factory, cipher))
    assert report.dry_run is False
    with session_factory() as session:
        users = {(u.username, u.ip_limit, u.device_limit)
                 for u in session.scalars(select(UserModel)).all()}
        admin_hashes = {a.username: a.password_hash
                        for a in session.scalars(select(AdminModel)).all()}
    assert ("ali_mail_com", 4, None) in users
    assert verify_password(report.credentials["boss"], admin_hashes["boss"])

    # running again must not duplicate anything
    restore_sources_snapshot, _ = restore_sources.read_3x_ui(xui_db)
    service.migrate(restore_sources_snapshot, dry_run=False)
    with session_factory() as session:
        assert len(session.scalars(select(UserModel)).all()) == len(users)
        assert len(session.scalars(select(AdminModel)).all()) == len(admin_hashes)


# --------------------------------------------------------------------------- #
# zagros restore
# --------------------------------------------------------------------------- #
def test_zagros_restore_round_trip(data_dir, tmp_path):
    artifact = backup_store.create(data_dir=data_dir,
                                   database_url=f"sqlite:///{data_dir / 'zagros.db'}",
                                   panel_version="1.0.0-alpha.9.4")
    archive = backup_store.path_for(artifact.name, data_dir)

    target = tmp_path / "restored"
    target.mkdir()
    (target / "certs").mkdir(parents=True)
    (target / "certs" / "server.crt").write_text("OLD")
    staged = restore_service.save_upload(archive, "upload.tar.gz", data_dir=target)

    report = restore_service.restore_zagros(
        staged, data_dir=target, database_url=f"sqlite:///{target / 'zagros.db'}")
    assert report.ok is True
    assert (target / "certs" / "server.crt").read_text() == "CERT"
    assert sqlite3.connect(target / "zagros.db").execute(
        "SELECT username FROM users").fetchone() == ("alice",)
    # no host agent in a test environment: the panel must say so, not pretend
    assert report.restart["accepted"] is False
    assert "install-host-agent" in (report.restart.get("detail") or "")
    restore_service.discard(staged)


def test_restart_requires_a_capable_agent(tmp_path):
    root = tmp_path / "data"
    (root / "host-actions").mkdir(parents=True)
    assert restore_service.request_restart(root)["reason"] == "host agent not installed"

    (root / "host-actions" / ".agent-ready").write_text("")
    assert restore_service.request_restart(root)["reason"] == "host agent too old for restart requests"

    (root / "host-actions" / ".agent-capabilities").write_text(
        '{"version":2,"actions":["apply-network","restart-panel"]}')
    assert restore_service.request_restart(root)["accepted"] is True
    assert (root / "host-actions" / "panel-restart.request.json").is_file()


# --------------------------------------------------------------------------- #
# upload formats (what operators actually hand us)
# --------------------------------------------------------------------------- #
class TestFormats:
    """A backup arrives in whatever shape the other panel happened to write."""

    def test_classify_by_content_not_extension(self, tmp_path):
        """The bytes decide: people rename archives, and Marzban writes zips."""
        bare = tmp_path / "backup.dat"
        bare.write_bytes(b"SQLite format 3\x00" + b"\x00" * 60)
        assert restore_formats.classify(bare) == "database"

        zipped = tmp_path / "backup.tar.gz"          # named .tar.gz, is a zip
        with zipfile.ZipFile(zipped, "w") as zf:
            zf.writestr("x-ui.db", b"SQLite format 3\x00")
        assert restore_formats.classify(zipped) == "archive"

        dump = tmp_path / "db_backup.sql"
        dump.write_text("-- MySQL dump 10.13\nCREATE TABLE `t` (`i` int);\n")
        assert restore_formats.classify(dump) == "sqldump"

        mystery = tmp_path / "notes.bin"
        mystery.write_bytes(b"\x00\x01\x02\x03")
        with pytest.raises(RestoreFormatError):
            restore_formats.classify(mystery)

    def test_mysql_dump_becomes_a_readable_database(self, tmp_path):
        """Marzban backs up as a mysqldump, not a database file.

        The dialect has to survive the trip: backslash escapes (or every value
        containing a quote is corrupted), ``ENUM('a','b')`` (a syntax error in
        SQLite, which only accepts numbers in a type name) and the ENGINE/KEY
        clauses.
        """
        dump = tmp_path / "db_backup.sql"
        dump.write_text(
            "-- MySQL dump 10.13  Distrib 8.4.10\n"
            "/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;\n"
            "DROP TABLE IF EXISTS `users`;\n"
            "CREATE TABLE `users` (\n"
            "  `id` int NOT NULL AUTO_INCREMENT,\n"
            "  `username` varchar(34) DEFAULT NULL,\n"
            "  `status` enum('active','disabled') NOT NULL DEFAULT 'active',\n"
            "  `used_traffic` bigint DEFAULT NULL,\n"
            "  PRIMARY KEY (`id`),\n"
            "  KEY `ix_users_username` (`username`)\n"
            ") ENGINE=InnoDB AUTO_INCREMENT=3 DEFAULT CHARSET=utf8mb4;\n"
            "LOCK TABLES `users` WRITE;\n"
            "INSERT INTO `users` VALUES (1,'Ali\\'s','active',42),(2,'bob','disabled',0);\n"
            "UNLOCK TABLES;\n",
            encoding="utf-8")
        built = restore_formats.materialize_database(dump, tmp_path)
        con = sqlite3.connect(built)
        try:
            rows = con.execute(
                "SELECT username, status, used_traffic FROM users ORDER BY id").fetchall()
        finally:
            con.close()
        # the backslash escape was decoded, not stored literally
        assert rows == [("Ali's", "active", 42), ("bob", "disabled", 0)]

    def test_a_dump_without_data_is_refused_loudly(self, tmp_path):
        dump = tmp_path / "empty.sql"
        dump.write_text("CREATE TABLE `t` (`i` int);\n", encoding="utf-8")
        with pytest.raises(RestoreFormatError):
            restore_formats.materialize_database(dump, tmp_path)

    def test_bare_database_upload(self, tmp_path, session_factory):
        """3x-ui exports are often just the database file, zipped or not."""
        from app.persistence.cipher import SecretsCipher

        db = tmp_path / "x-ui.db"
        con = sqlite3.connect(db)
        con.executescript(
            "CREATE TABLE inbounds (id integer PRIMARY KEY, remark text, enable numeric,"
            " listen text, port integer, protocol text, settings text, stream_settings text,"
            " tag text);"
            "CREATE TABLE client_traffics (id integer PRIMARY KEY, inbound_id integer,"
            " enable numeric, email text, up integer, down integer, expiry_time integer,"
            " total integer, reset integer);"
            "CREATE TABLE users (id integer PRIMARY KEY, username text, password text);")
        con.execute("INSERT INTO inbounds VALUES (1,'Main',1,'0.0.0.0',443,'vless',?,?,?)",
                    ('{"clients":[{"id":"c1","email":"zoe@example.com","limitIp":2}]}',
                     '{"security":"tls"}', 'in-1'))
        con.execute("INSERT INTO client_traffics VALUES (1,1,1,'zoe@example.com',10,20,0,0,0)")
        con.execute("INSERT INTO users VALUES (1,'root','x')")
        con.commit(); con.close()

        cipher = SecretsCipher.from_master_secret("f" * 32)
        users_repo = repos.UserRepository(session_factory, cipher)
        report = restore_service.restore_foreign(
            db, "3x-ui", session_factory=session_factory, cipher=cipher,
            users_repo=users_repo)
        assert report.counts["users_migrated"] == 1
        # the email becomes a legal, unique username; the IP limit survives
        imported = _usernames(session_factory)
        assert [u.username for u in imported] == ["zoe_example_com"]
        assert imported[0].ip_limit == 2
        assert imported[0].device_limit is None
        # the imported admin got a password we can actually verify
        assert report.credentials, "3x-ui hashes are unusable — a password must be issued"

    def test_in_use_file_is_skipped_not_fatal(self, tmp_path):
        """A restore unpacks over running cores; overwriting one fails.

        The restore must carry on and report the file, instead of dying half
        way through (which is what left the panel worse than before).
        """
        data = tmp_path / "data"
        (data / "cores" / "x").mkdir(parents=True)
        protected = data / "cores" / "x" / "binary"
        protected.write_bytes(b"old")
        protected.chmod(0o444)          # unwritable, like a busy executable

        payload = tmp_path / "payload"
        (payload / "cores" / "x").mkdir(parents=True)
        (payload / "cores" / "x" / "binary").write_bytes(b"new")
        (payload / "config.json").write_text("{}")
        archive = tmp_path / "panel-data.tar.gz"
        with tarfile.open(archive, "w:gz") as tar:
            tar.add(payload / "cores", arcname="cores")
            tar.add(payload / "config.json", arcname="config.json")

        written, skipped = restore_formats.extract(archive, data, live=True)
        assert "config.json" in written
        assert any("binary" in item for item in skipped)
        assert (data / "config.json").read_text() == "{}"
        protected.chmod(0o644)

    def test_a_refusal_is_an_error_the_api_can_explain(self):
        """The endpoint catches RestoreError — every refusal must be one."""
        assert issubclass(restore_sources.RestoreSourceError, RestoreError)
        assert issubclass(RestoreFormatError, RestoreError)


def _usernames(session_factory):
    from sqlalchemy import select

    from app.persistence.models import UserModel

    with session_factory() as session:
        return list(session.scalars(select(UserModel)).all())


# --------------------------------------------------------------------------- #
# 3x-ui: the client → inbound link
# --------------------------------------------------------------------------- #
class Test3xUiInboundLink:
    """Newer 3x-ui exports link clients to inbounds in ``client_inbounds``.

    Reading the link from a column ``clients.inbound_id`` (which those builds
    do not have) left every client without a protocol, so the users imported
    with no proxy at all — "the users did not import".
    """

    @staticmethod
    def _db(tmp_path: Path) -> Path:
        con = sqlite3.connect(tmp_path / "x-ui.db")
        con.executescript(
            "CREATE TABLE inbounds (id integer PRIMARY KEY, remark text, enable numeric,"
            " listen text, port integer, protocol text, settings text,"
            " stream_settings text, tag text);"
            "CREATE TABLE clients (id integer PRIMARY KEY, email text, uuid text,"
            " password text, flow text, security text, limit_ip integer, total_gb real,"
            " expiry_time integer, enable numeric, sub_id text);"
            "CREATE TABLE client_inbounds (client_id integer, inbound_id integer,"
            " flow_override text, created_at integer);"
            "CREATE TABLE client_traffics (id integer PRIMARY KEY, inbound_id integer,"
            " enable numeric, email text, up integer, down integer, expiry_time integer,"
            " total integer, reset integer);"
            "CREATE TABLE users (id integer PRIMARY KEY, username text, password text);")
        con.execute("INSERT INTO inbounds VALUES (1,'DE',1,'0.0.0.0',443,'vless',?,?,?)",
                    ('{"clients":[]}', '{"security":"tls"}', 'in-1'))
        con.execute("INSERT INTO clients VALUES (1,'zoe@example.com','uuid-zoe','',"
                    "'xtls-rprx-vision','tls',2,0,0,1,'sub1')")
        con.execute("INSERT INTO client_inbounds VALUES (1,1,'',1788187804492)")
        con.execute("INSERT INTO client_traffics VALUES (1,1,1,'zoe@example.com',"
                    "10485760,20971520,0,0,0)")
        con.execute("INSERT INTO users VALUES (1,'root','x')")
        con.commit(); con.close()
        return tmp_path / "x-ui.db"

    def test_protocol_comes_from_the_inbound(self, tmp_path):
        snapshot, _notes = restore_sources.read_3x_ui(self._db(tmp_path))
        assert [p["type"] for p in snapshot.proxies] == ["vless"]
        # the credential is rebuilt for the protocol, not copied blindly
        assert snapshot.proxies[0]["settings"]["id"] == "uuid-zoe"
        assert snapshot.proxies[0]["settings"]["flow"] == "xtls-rprx-vision"

    def test_one_proxy_per_protocol_not_per_inbound(self, tmp_path):
        """Three inbounds do not mean three identical configurations."""
        path = self._db(tmp_path)
        con = sqlite3.connect(path)
        con.execute("INSERT INTO inbounds VALUES (2,'FI',1,'0.0.0.0',444,'vless',?,?,?)",
                    ('{"clients":[]}', '{}', 'in-2'))
        con.execute("INSERT INTO inbounds VALUES (3,'US',1,'0.0.0.0',445,'vless',?,?,?)",
                    ('{"clients":[]}', '{}', 'in-3'))
        con.execute("INSERT INTO client_inbounds VALUES (1,2,'',1788187804492)")
        con.execute("INSERT INTO client_inbounds VALUES (1,3,'',1788187804492)")
        con.commit(); con.close()
        snapshot, _notes = restore_sources.read_3x_ui(path)
        mine = [p for p in snapshot.proxies if p["user_id"] == 1]
        assert len(mine) == 1, f"one vless configuration, not three: {mine}"
        assert len(snapshot.hosts) == 3

    def test_client_is_bound_to_its_own_inbounds(self, tmp_path):
        """Linked to ONE of three listeners: the other two are excluded, so
        the imported sub links no longer serve inbounds that were never the
        client's (the "assigned inbounds" 3x-ui import bug)."""
        path = self._db(tmp_path)
        con = sqlite3.connect(path)
        con.execute("INSERT INTO inbounds VALUES (2,'FI',1,'0.0.0.0',444,'vless',?,?,?)",
                    ('{"clients":[]}', '{}', 'in-2'))
        con.execute("INSERT INTO inbounds VALUES (3,'US',1,'0.0.0.0',445,'vless',?,?,?)",
                    ('{"clients":[]}', '{}', 'in-3'))
        # zoe stays linked ONLY to in-1 — no extra client_inbounds rows
        con.commit(); con.close()
        snapshot, notes = restore_sources.read_3x_ui(path)
        mine = [p for p in snapshot.proxies if p["user_id"] == 1]
        assert mine[0]["excluded_inbounds"] == ["in-2", "in-3"], mine
        assert notes.get("restricted"), "the reader should report the binding"

    def test_full_assignment_keeps_the_marzban_semantics(self, tmp_path):
        """Linked to EVERY listener of the protocol → nothing excluded."""
        path = self._db(tmp_path)
        con = sqlite3.connect(path)
        con.execute("INSERT INTO inbounds VALUES (2,'FI',1,'0.0.0.0',444,'vless',?,?,?)",
                    ('{"clients":[]}', '{}', 'in-2'))
        con.execute("INSERT INTO client_inbounds VALUES (1,2,'',0)")
        con.commit(); con.close()
        snapshot, notes = restore_sources.read_3x_ui(path)
        mine = [p for p in snapshot.proxies if p["user_id"] == 1]
        assert "excluded_inbounds" not in mine[0]
        assert not notes.get("restricted")

    def test_traffic_and_ip_limit_survive(self, tmp_path):
        snapshot, _notes = restore_sources.read_3x_ui(self._db(tmp_path))
        user = snapshot.users[0]
        assert user["used_traffic"] == 10485760 + 20971520
        assert user["ip_limit"] == 2
        assert user["device_limit"] is None

    def test_shadowsocks_security_aliases_become_canonical(self, tmp_path):
        """3x-ui spells the ss cipher ``chacha20-poly1305`` (or leaves
        security blank/auto). The panel's settings enum only accepts
        ``chacha20-ietf-poly1305`` and one raw alias made ``/api/users``
        answer 500 after a restore — the reader must canonicalise."""
        path = self._db(tmp_path)
        con = sqlite3.connect(path)
        con.execute(
            "INSERT INTO inbounds VALUES (2,'SS',1,'0.0.0.0',1400,'shadowsocks',?,?,?)",
            ('{"clients":[]}', '{"security":"none"}', 'in-ss'))
        con.execute(
            "INSERT INTO clients VALUES (2,'ss-alias@example.com','','pw-alias','',"
            "'chacha20-poly1305',2,0,0,1,'sub2')")
        con.execute(
            "INSERT INTO clients VALUES (3,'ss-auto@example.com','','pw-auto','',"
            "'auto',2,0,0,1,'sub3')")
        con.execute("INSERT INTO client_inbounds VALUES (2,2,'',0)")
        con.execute("INSERT INTO client_inbounds VALUES (3,2,'',0)")
        con.commit()
        con.close()
        snapshot, _notes = restore_sources.read_3x_ui(path)
        ss = [p for p in snapshot.proxies if p["type"] == "shadowsocks"]
        methods = sorted(p["settings"].get("method") for p in ss)
        assert methods == ["chacha20-ietf-poly1305", "chacha20-ietf-poly1305"], methods
        assert {p["user_id"] for p in ss} == {2, 3}  # BOTH clients got the cipher

    def test_seen_ip_history_is_summarised_and_the_note_fits_the_column(self, tmp_path):
        """Modern 3x-ui keeps ``inbound_client_ips.ips`` as a JSON array of
        ``{"ip", "timestamp"}`` objects — one per address ever seen. Dumping
        that blob into the note produced >500 characters for a busy client;
        MySQL refused the row (1406 "Data too long") and the whole import
        surfaced as ``request failed (500)`` in Settings → Backup & restore."""
        import json

        path = self._db(tmp_path)
        con = sqlite3.connect(path)
        # a second client whose e-mail is already a valid username (no rename
        # note), exactly like the bot-created ``<telegram id>_<hash>`` clients
        con.execute("INSERT INTO clients VALUES (2,'122954902_d81f','uuid-busy','',"
                    "'','',0,0,0,1,'sub2')")
        con.execute("INSERT INTO client_inbounds VALUES (2,1,'',1788187804492)")
        con.execute("INSERT INTO client_traffics VALUES (2,1,1,'122954902_d81f',"
                    "1024288170,17549674368,1787803963017,0,0)")
        con.execute("CREATE TABLE inbound_client_ips (id integer PRIMARY KEY,"
                    " client_email text, ips text)")
        seen = [{"ip": f"31.171.{i // 250}.{i % 250}", "timestamp": 1787785650 + i}
                for i in range(60)]
        con.execute("INSERT INTO inbound_client_ips VALUES (1, '122954902_d81f', ?)",
                    (json.dumps(seen),))
        con.commit(); con.close()
        snapshot, _notes = restore_sources.read_3x_ui(path)
        note = next(u for u in snapshot.users if u["username"] == "122954902_d81f")["note"]
        assert len(note) <= restore_sources.NOTE_MAX_LEN
        assert "last IPs: 31.171.0.0, 31.171.0.1" in note and "(+55 more)" in note
        assert "timestamp" not in note and "{" not in note

    def test_ip_summary_accepts_every_historical_shape(self):
        import json

        summarize = restore_sources._summarize_client_ips
        assert summarize(None) == "" and summarize("") == "" and summarize("[]") == ""
        assert summarize('[{"ip":"1.2.3.4","timestamp":1}]') == "1.2.3.4"
        assert summarize('["1.2.3.4","5.6.7.8"]') == "1.2.3.4, 5.6.7.8"
        assert summarize("1.2.3.4,5.6.7.8") == "1.2.3.4, 5.6.7.8"
        assert summarize(b'[{"ip":"9.9.9.9"}]') == "9.9.9.9"
        # duplicates collapse, the tail is counted not listed
        assert summarize(json.dumps([{"ip": "1.1.1.1"}] * 3 + [{"ip": f"2.2.2.{i}"} for i in range(6)])) \
            == "1.1.1.1, 2.2.2.0, 2.2.2.1, 2.2.2.2, 2.2.2.3 (+2 more)"

    def test_oversized_note_never_reaches_the_database(self):
        assert restore_sources._fit_note(None) is None
        assert restore_sources._fit_note("short") == "short"
        long = "x" * 900
        fitted = restore_sources._fit_note(long)
        assert len(fitted) == restore_sources.NOTE_MAX_LEN and fitted.endswith("…")


# --------------------------------------------------------------------------- #
# f-backprune-1 — retention must not depend on Telegram delivery succeeding
# --------------------------------------------------------------------------- #

def _service_runtime(tmp_path, settings, state, data_dir=None):
    """A minimal runtime + store for driving backup_service.run_once."""
    import types

    store = types.SimpleNamespace(
        load=lambda: (settings, state), save_state=lambda s: None)
    return types.SimpleNamespace(
        backup_service=store, version="test",
        database_url=f"sqlite:///{tmp_path}/zagros.db",
        legacy_database_url=None), data_dir or str(tmp_path)


def test_backup_service_prunes_first_even_when_delivery_is_impossible(tmp_path, monkeypatch):
    """The archive-size gate must never skip retention.

    The old code returned BEFORE the prune step once the archive passed
    50 MB, so every subsequent backup was kept forever and the disk filled.
    Pruning is an invariant of the run — delivery outcome second. (The over-
    50 MB archive is no longer dropped either: with the default `auto`
    delivery it is split and sent — see the tests below — but when the
    upload itself is impossible or fails, the prune must still have run.)
    """
    import types

    from app.platform import backup_service, backup_store

    keep = 2
    settings = types.SimpleNamespace(
        schedule="", cron="0 3 * * *", include_logs=False, delivery="full",
        bot_token="", chat_id="", keep=keep)
    state = types.SimpleNamespace(
        last_run_at=None, last_status="", last_size_bytes=0,
        last_archive="", last_error="", delivered=False,
        delivery_mode="", delivered_parts=0)
    runtime, data_dir = _service_runtime(tmp_path, settings, state)

    # pre-existing archives beyond keep, so prune has real work to do
    for i in range(5):
        Path(backup_store.path_for(f"zagros-backup-2026-10-0{i}-old.tar.gz",
                                   data_dir)).write_bytes(b"x" * 64)

    big_name = "zagros-backup-big.tar.gz"
    # sparse 51 MB file: the archive really is above Telegram's 50 MB limit
    with open(Path(data_dir) / big_name, "wb") as fh:
        fh.truncate(51 * 1024 * 1024)
    big_archive = types.SimpleNamespace(
        name=big_name, size_bytes=51 * 1024 * 1024,
        created_utc=__import__("datetime").datetime.now(
            __import__("datetime").timezone.utc))
    monkeypatch.setattr(backup_store, "create",
                        lambda **kw: big_archive)
    monkeypatch.setattr(backup_store, "path_for",
                        lambda name, d: Path(d) / name)
    monkeypatch.setattr(backup_service, "backup_store", backup_store)
    monkeypatch.setattr(backup_service, "send_to_telegram",
                        lambda *a, **k: (_ for _ in ()).throw(
                            RuntimeError("telegram down")))

    result = backup_service.run_once(runtime)
    assert result["delivered"] is False
    assert "50 MB" in (result.get("reason") or state.last_error)
    remaining = sorted(p.name for p in Path(data_dir).glob("*.tar.gz"))
    # prune ran BEFORE the delivery outcome: keep newest `keep` (incl. the big one)
    assert len(remaining) <= keep, remaining
    assert big_name in remaining


def test_backup_service_full_delivery_mode_refuses_to_split(tmp_path, monkeypatch):
    """delivery=full keeps the legacy single-archive contract: never split."""
    import types

    from app.platform import backup_service, backup_store

    settings = types.SimpleNamespace(
        schedule="", cron="0 3 * * *", include_logs=False, delivery="full",
        bot_token="", chat_id="", keep=0, caption="", description="")
    state = types.SimpleNamespace(
        last_run_at=None, last_status="", last_size_bytes=0,
        last_archive="", last_error="", delivered=False,
        delivery_mode="", delivered_parts=0)
    runtime, data_dir = _service_runtime(tmp_path, settings, state)

    big_name = "zagros-backup-big.tar.gz"
    with open(Path(data_dir) / big_name, "wb") as fh:
        fh.truncate(51 * 1024 * 1024)
    big_archive = types.SimpleNamespace(
        name=big_name, size_bytes=51 * 1024 * 1024,
        created_utc=__import__("datetime").datetime.now(
            __import__("datetime").timezone.utc))
    monkeypatch.setattr(backup_store, "create", lambda **kw: big_archive)
    monkeypatch.setattr(backup_store, "path_for",
                        lambda name, d: Path(d) / name)
    monkeypatch.setattr(backup_service, "backup_store", backup_store)
    monkeypatch.setattr(backup_service, "send_to_telegram",
                        lambda *a, **k: (_ for _ in ()).throw(
                            AssertionError("delivery=full must not upload")))

    result = backup_service.run_once(runtime)
    assert result["delivered"] is False
    assert "50 MB" in (result.get("reason") or state.last_error)


# --------------------------------------------------------------------------- #
# the split / light delivery (issue: >50 MB archives were never delivered)
# --------------------------------------------------------------------------- #
def _light_delivery_fixture(tmp_path, monkeypatch, *, part_bytes=None):
    """A real data_dir + runtime for driving backup_service.deliver()."""
    import types

    from app.platform import backup_store

    data_dir = tmp_path / "var"
    (data_dir / "certs").mkdir(parents=True)
    (data_dir / "certs" / "server.crt").write_text("CERT")
    # incompressible payload so the DATA bundle is realistically big
    (data_dir / "certs" / "big.bin").write_bytes(os.urandom(120_000))
    db = data_dir / "zagros.db"
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT)")
    con.execute("INSERT INTO users (username) VALUES ('alice')")
    con.execute("CREATE TABLE user_usage (user_id INTEGER, uplink_bytes INT, downlink_bytes INT)")
    con.execute("INSERT INTO user_usage VALUES (1, 12345, 67890)")
    # the big journal table the light archive slims out
    con.execute("CREATE TABLE usage_records (seq INTEGER PRIMARY KEY, user_id INT, bytes INT, note TEXT)")
    con.executemany(
        "INSERT INTO usage_records (user_id, bytes, note) VALUES (?, ?, ?)",
        ((1, i, "x" * 300) for i in range(1500)))
    con.commit()
    con.close()

    if part_bytes is not None:
        monkeypatch.setattr(backup_store, "TELEGRAM_PART_BYTES", part_bytes)

    settings = types.SimpleNamespace(
        schedule="", cron="0 3 * * *", include_logs=False, delivery="auto",
        bot_token="tok", chat_id="-100", keep=0, caption="P1", description="")
    runtime = types.SimpleNamespace(version="test",
                                    database_url=f"sqlite:///{db}",
                                    legacy_database_url=None)
    return data_dir, settings, runtime


def _capture(sent_dir: Path):
    """A fake send_to_telegram that KEEPS each uploaded file (the delivery
    staging is deleted after the run, so the test captures it in-flight)."""
    seen: list[tuple[str, str, Path]] = []

    def fake_send(token, chat_id, file_path, *, caption=""):
        src = Path(file_path)
        dst = sent_dir / src.name
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        seen.append((src.name, caption, dst))
        return {"ok": True}

    return seen, fake_send


def test_light_delivery_sends_the_slim_database_as_its_own_archive(tmp_path, monkeypatch):
    """Default delivery: the database is its own archive, slimmed without
    losing vitals (users + the user_usage quota ledger survive; the journal
    is emptied); everything else goes in a second archive of the same set."""
    from app.platform import backup_service, backup_store

    data_dir, settings, runtime = _light_delivery_fixture(tmp_path, monkeypatch)
    artifact = backup_store.create(data_dir=data_dir,
                                   database_url=f"sqlite:///{data_dir / 'zagros.db'}",
                                   panel_version="test")
    path = backup_store.path_for(artifact.name, data_dir)

    sent_dir = tmp_path / "captured"
    seen, fake_send = _capture(sent_dir)
    monkeypatch.setattr(backup_service, "send_to_telegram", fake_send)

    result = backup_service.deliver(settings, path, artifact, runtime=runtime,
                                    data_dir=str(data_dir))
    assert result["delivered"] is True, result
    assert result["mode"] == "bundles"
    assert result["parts"] == 2

    names = [name for name, _c, _p in seen]
    db_doc = next(n for n in names if "-db-" in n)
    data_doc = next(n for n in names if "-data-" in n)
    assert db_doc != data_doc
    captions = {name: caption for name, caption, _p in seen}
    assert "database bundle" in captions[db_doc]
    assert "data bundle" in captions[data_doc]

    # the database bundle: vitals kept, journal emptied, VACUUM really shrank it
    db_path = sent_dir / db_doc
    members = backup_store.archive_names(db_path)
    assert "db/database.sqlite3" in members
    assert "data/panel-data.tar.gz" not in members
    extracted = tmp_path / "db-extract"
    extracted.mkdir()
    restore_service._extract(db_path, extracted)
    snap = tmp_path / "slim.db"
    snap.write_bytes((extracted / "db" / "database.sqlite3").read_bytes())
    con = sqlite3.connect(snap)
    assert con.execute("SELECT username FROM users").fetchall() == [("alice",)]
    assert con.execute("SELECT uplink_bytes, downlink_bytes FROM user_usage").fetchall() \
        == [(12345, 67890)]
    assert con.execute("SELECT COUNT(*) FROM usage_records").fetchone() == (0,)
    con.close()
    # the slim DB is a fraction of the full one (1500 journal rows of 300 B)
    full_size = (data_dir / "backups" / artifact.name).stat().st_size
    assert db_path.stat().st_size < full_size

    # the meta says how to interpret the bundle
    meta = backup_store.meta_of(db_path)
    assert meta["role"] == "db" and meta["compact"] == "yes"
    assert "usage_records" in meta.get("emptied", "")
    data_meta = backup_store.meta_of(sent_dir / data_doc)
    assert data_meta["role"] == "data"
    assert data_meta["set_id"] == meta["set_id"] != ""

    # the data bundle holds the panel data, not the database
    data_members = backup_store.archive_names(sent_dir / data_doc)
    assert "data/panel-data.tar.gz" in data_members
    assert not any(m.startswith("db/") for m in data_members)

    # the delivery staging is gone; the ONE full archive stays
    assert not any(p.name.startswith(".delivery-") for p in (data_dir / "backups").iterdir())
    assert (data_dir / "backups" / artifact.name).is_file()


def test_oversized_bundle_is_split_into_parts_each_uploaded(tmp_path, monkeypatch):
    """When a bundle is still above the Telegram limit it is cut into
    .part-NNN slices — every slice uploaded, plus the sha256 sidecar."""
    from app.platform import backup_service, backup_store

    data_dir, settings, runtime = _light_delivery_fixture(tmp_path, monkeypatch)
    artifact = backup_store.create(data_dir=data_dir,
                                   database_url=f"sqlite:///{data_dir / 'zagros.db'}",
                                   panel_version="test")
    path = backup_store.path_for(artifact.name, data_dir)

    # Force a split of the ~120 KB data bundle: lower the "limit" (the gate
    # that decides to split) and the part size.
    monkeypatch.setattr(backup_service, "TELEGRAM_MAX_BYTES", 50_000)
    monkeypatch.setattr(backup_store, "TELEGRAM_PART_BYTES", 40_000)
    sent_dir = tmp_path / "captured"
    seen, fake_send = _capture(sent_dir)
    monkeypatch.setattr(backup_service, "send_to_telegram", fake_send)

    result = backup_service.deliver(settings, path, artifact, runtime=runtime,
                                    data_dir=str(data_dir))
    assert result["delivered"] is True, result
    assert result["mode"] == "bundles-split"
    names = [name for name, _c, _p in seen]
    parts = [n for n in names if ".part-" in n]
    sidecars = [n for n in names if n.endswith(backup_store.PARTS_MANIFEST_SUFFIX)]
    assert parts and sidecars
    captions = {name: caption for name, caption, _p in seen}
    assert any("part 1/" in c for c in captions.values())
    # every part is at most the cap and the set is complete per bundle
    for bundle_base in {n.rsplit(".part-", 1)[0] for n in parts}:
        indices = sorted(n.rsplit(".part-", 1)[1] for n in parts
                         if n.startswith(bundle_base + ".part-"))
        assert indices == [f"{i:03d}" for i in range(len(indices))]
        for idx in indices:
            assert (sent_dir / f"{bundle_base}.part-{idx}").stat().st_size <= 40_000
        # the sidecar lists every part with its sha256
        sidecar = json.loads((sent_dir / f"{bundle_base}.parts.json")
                             .read_text(encoding="utf-8"))
        assert len(sidecar["parts"]) == len(indices)
        assert all(len(entry["sha256"]) == 64 for entry in sidecar["parts"])
    assert result["parts"] == len(names)
