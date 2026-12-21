"""An import has to land where the panel actually keeps users.

The bug this file exists for: a Marzban restore reported ``users_migrated:
338`` and the operator's user list did not change. Both were true — the rows
went into the platform database, while ``/api/users`` (and everything the UI
does with a user: edit it, hand out its subscription, build its config) reads
the **legacy** store. A migration that only writes half the pair produces a
user nobody can manage: a success that yields nothing.

Nothing here may import ``app.db`` at module scope. Its engine is a
process-wide singleton built from ``SQLALCHEMY_DATABASE_URL`` at import time,
and importing it here would freeze that engine on our path before suites that
configure their own database get a chance — which broke 37 of their tests.
These tests therefore build a private engine at fixture time.
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))



@pytest.fixture()
def panel_db(tmp_path):
    """A private legacy store, leaving every other suite's database alone.

    ``app.db`` builds ONE engine, from ``SQLALCHEMY_DATABASE_URL``, the first
    time it is imported — and nothing can rebind it afterwards. Importing it
    here therefore has to leave no trace: the modules are evicted again on the
    way out so whichever suite configures the environment next still gets to
    build its own engine. (Without this, 37 tests in
    ``tests/platform/test_admin_api.py`` lost their schema.)
    """
    def _ours(name):
        return name == "config" or name == "app" or name.startswith("app.")

    # ``config`` reads SQLALCHEMY_DATABASE_URL once, at import time: evicting
    # only app.* would rebuild the engine from the *old* URL.
    saved = {name: mod for name, mod in sys.modules.items() if _ours(name)}
    os.environ.setdefault("SQLALCHEMY_DATABASE_URL",
                          f"sqlite:///{tempfile.mkdtemp(prefix='zagros-legacy-')}/panel.db")
    try:
        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker

        from app.db.base import Base
        import app.db.models  # noqa: F401  - registers the legacy tables
        from app.persistence.legacy_import import import_users, protocol_supported

        engine = create_engine(f"sqlite:///{tmp_path / 'legacy.db'}",
                               connect_args={"check_same_thread": False})
        Base.metadata.create_all(engine)
        factory = sessionmaker(autocommit=False, autoflush=False, bind=engine)
        yield factory, import_users, protocol_supported
        engine.dispose()
    finally:
        for name in [n for n in sys.modules if _ours(n)]:
            if name not in saved:
                del sys.modules[name]
        sys.modules.update(saved)


def _snapshot(users, proxies=()):
    from app.persistence.legacy_reader import LegacySnapshot

    snap = LegacySnapshot()
    snap.users = list(users)
    snap.proxies = list(proxies)
    return snap


def _user(**overrides):
    base = {"id": 1, "username": "someone", "status": "active", "data_limit": None,
            "used_traffic": 0, "expire": None, "note": "", "device_limit": None,
            "data_limit_reset_strategy": "no_reset"}
    base.update(overrides)
    return base


def test_users_become_panel_users_with_their_data(panel_db):
    panel_db, import_users, _ = panel_db
    """The report said 338 imported; the user list must actually show them."""
    snap = _snapshot(
        [_user(username="abbas", data_limit=53687091200, used_traffic=34294574339,
               device_limit=3, note="from marzban")],
        [{"id": 1, "user_id": 1, "type": "vless", "settings": {"id": "uuid-1"}},
         {"id": 2, "user_id": 1, "type": "vmess", "settings": {"id": "uuid-2"}}],
    )
    report = import_users(snap, panel_db)

    assert report["created"] == 1
    assert report["proxies_created"] == 2
    with panel_db() as session:
        from app.db.models import User

        user = session.query(User).filter(User.username == "abbas").one()
        assert user.data_limit == 53687091200          # 50 GiB survived
        assert user.used_traffic == 34294574339        # so did the usage
        assert user.ip_limit == 3
        assert user.device_limit is None
        assert {p.type.value for p in user.proxies} == {"vless", "vmess"}


def test_importing_twice_does_not_duplicate(panel_db):
    panel_db, import_users, _ = panel_db
    snap = _snapshot([_user(username="behnam")])
    assert import_users(snap, panel_db)["created"] == 1
    second = import_users(snap, panel_db)
    assert second["created"] == 0
    assert second["skipped_existing"] == 1
    with panel_db() as session:
        from app.db.models import User

        assert session.query(User).count() == 1


def test_a_protocol_we_cannot_store_is_reported_not_swallowed(panel_db):
    panel_db, import_users, protocol_supported = panel_db
    """The panel stores vmess/vless/trojan/shadowsocks. Anything else must be
    named in the report, or the operator is left guessing."""
    assert protocol_supported("vless")
    assert not protocol_supported("hysteria2")

    snap = _snapshot(
        [_user(username="modern")],
        [{"id": 1, "user_id": 1, "type": "hysteria2", "settings": {"password": "x"}}],
    )
    report = import_users(snap, panel_db)
    # the user still arrives — just without a proxy we cannot represent
    assert report["created"] == 1
    assert report["proxies_created"] == 0
    assert report["proxies_unsupported"] == 1
    assert "hysteria2" in report["unsupported_protocols"]
    assert any("hysteria2" in w for w in report["warnings"])


def test_dry_run_writes_nothing(panel_db):
    panel_db, import_users, _ = panel_db
    snap = _snapshot([_user(username="preview")],
                     [{"id": 1, "user_id": 1, "type": "vless", "settings": {}}])
    report = import_users(snap, panel_db, dry_run=True)
    assert report["created"] == 1
    with panel_db() as session:
        from app.db.models import Proxy, User

        assert session.query(User).count() == 0
        assert session.query(Proxy).count() == 0


def test_settings_stored_as_json_text_still_import(panel_db):
    """A text column hands back a string; storing it as one breaks /api/users.

    Marzban keeps proxy settings in a JSON *text* column, so the reader yields
    '{"id": ...}' with quotes. Written through unchanged, the response model
    rejects the row and the whole user list answers 500.
    """
    panel_db, import_users, _ = panel_db
    snap = _snapshot(
        [_user(username="textual")],
        [{"id": 1, "user_id": 1, "type": "vless",
          "settings": '{"id": "uuid-1", "flow": "xtls-rprx-vision"}'}],
    )
    assert import_users(snap, panel_db)["proxies_created"] == 1
    with panel_db() as session:
        from app.db.models import User

        proxy = session.query(User).filter_by(username="textual").one().proxies[0]
        assert isinstance(proxy.settings, dict), type(proxy.settings)
        assert proxy.settings["id"] == "uuid-1"


def test_a_username_that_differs_only_in_case_is_not_duplicated(panel_db):
    """The username column is NOCASE-unique; the check has to be too.

    A Marzban 'Admin' followed by a 3x-ui 'admin' is the same user. Inserting
    the second raised UNIQUE and aborted the entire import with a 500 — so
    338 imported users were lost over one name.
    """
    panel_db, import_users, _ = panel_db
    import_users(_snapshot([_user(username="Admin")]), panel_db)
    second = import_users(_snapshot([_user(username="admin")]), panel_db)
    assert second["created"] == 0
    assert second["skipped_existing"] == 1
    with panel_db() as session:
        from app.db.models import User

        assert session.query(User).count() == 1


def test_one_rejected_user_does_not_abort_the_rest(panel_db):
    """A conflict costs that user, not the whole import."""
    panel_db, import_users, _ = panel_db
    import_users(_snapshot([_user(username="twin")]), panel_db)
    report = import_users(
        _snapshot([_user(id=1, username="twin"), _user(id=2, username="second"),
                   _user(id=3, username="third")]), panel_db)
    assert report["created"] == 2
    assert report["skipped_existing"] == 1
    with panel_db() as session:
        from app.db.models import User

        assert {u.username for u in session.query(User).all()} == {
            "twin", "second", "third"}


def test_imported_proxy_carries_its_inbound_exclusions(panel_db):
    """A 3x-ui client linked to ONE of three listeners must not inherit the
    other two: the proxy rows the import writes exclude them (Marzban
    semantics), so the subscription and the xray config end up serving
    exactly the inbounds the source assigned — the import sub-link bug."""
    factory, import_users, _ = panel_db
    snap = _snapshot(
        [_user(id=1, username="bound")],
        [{
            "id": 1, "user_id": 1, "type": "vless",
            "settings": {"id": "u-1", "flow": ""},
            "excluded_inbounds": ["in-2", "in-3"],
        }],
    )
    report = import_users(snap, factory)
    assert report["proxies_restricted"] == 1, report
    with factory() as session:
        from app.db.models import Proxy, User

        user = session.query(User).filter(User.username == "bound").one()
        proxy = user.proxies[0]
        assert sorted(i.tag for i in proxy.excluded_inbounds) == ["in-2", "in-3"]


def test_proxy_without_exclusions_keeps_the_marzban_semantics(panel_db):
    factory, import_users, _ = panel_db
    snap = _snapshot(
        [_user(id=1, username="all")],
        [{"id": 1, "user_id": 1, "type": "vless",
          "settings": {"id": "u-1", "flow": ""}}],
    )
    report = import_users(snap, factory)
    assert report["proxies_restricted"] == 0, report
    with factory() as session:
        from app.db.models import User

        user = session.query(User).filter(User.username == "all").one()
        assert user.proxies[0].excluded_inbounds == []


# --------------------------------------------------------------------------- #
# Shadowsocks cipher aliases (chacha20-poly1305 → chacha20-ietf-poly1305)
# --------------------------------------------------------------------------- #
def test_shadowsocks_method_aliases_are_normalised_on_import(panel_db):
    """Legacy archives (and 3x-ui restores) spell the cipher
    ``chacha20-poly1305`` or leave it blank/auto. Stored raw, ONE such row
    made ``/api/users`` answer 500 — the import keeps the alias, the response
    model rejects it, the whole user list is unreachable. The import must
    canonicalise every variant instead.
    """
    factory, import_users, _ = panel_db
    snap = _snapshot(
        [_user(id=1, username="ssalias")],
        [{"id": 1, "user_id": 1, "type": "shadowsocks",
          "settings": {"password": "pw-a", "method": "chacha20-poly1305"}},
         {"id": 2, "user_id": 1, "type": "shadowsocks",
          "settings": {"password": "pw-b", "method": ""}},
         {"id": 3, "user_id": 1, "type": "shadowsocks",
          "settings": {"password": "pw-c", "method": "auto"}}],
    )
    report = import_users(snap, factory)
    assert report["proxies_created"] == 3, report
    with factory() as session:
        from app.db.models import Proxy

        methods = sorted(
            r.settings.get("method")
            for r in session.query(Proxy).filter(Proxy.type == "shadowsocks"))
        assert methods == ["chacha20-ietf-poly1305"] * 3, methods


def test_alias_cipher_passes_the_response_model(panel_db):
    """The exact call the 500 came from: response serialization builds
    ``ShadowsocksSettings`` from the stored row via ``from_dict`` — an alias
    (or an unset marker) must validate into the canonical cipher."""
    panel_db  # fixture keeps the app import isolation contract
    from app.models.proxy import ProxySettings, ProxyTypes

    for raw, expected in [
        ("chacha20-poly1305", "chacha20-ietf-poly1305"),
        ("chacha20", "chacha20-ietf-poly1305"),
        ("aes-256-gcm", "aes-256-gcm"),
        ("", "chacha20-ietf-poly1305"),
        ("auto", "chacha20-ietf-poly1305"),
    ]:
        settings = ProxySettings.from_dict(
            ProxyTypes.Shadowsocks, {"password": "pw", "method": raw})
        assert settings.method == expected, raw


# --------------------------------------------------------------------- #
# the rest of the legacy store: admins, ledgers, nodes, the TLS pair
# --------------------------------------------------------------------- #
def test_admins_own_the_imported_users(panel_db):
    """Marzban users carry ``admin_id``; without the admin row they have no
    owner and the login path has no account."""
    panel_db, import_users, _ = panel_db
    from app.persistence.legacy_import import import_admins

    from app.persistence.legacy_reader import LegacySnapshot

    snap = _snapshot([_user(id=7, username="owned", admin_id=1)])
    snap.admins = [{"id": 1, "username": "Abolfazl88", "is_sudo": True,
                    "hashed_password": "$2b$12$abcdefghijklmnopqrstuv"}]

    admins = import_admins(snap, panel_db)
    assert admins["created"] == 1
    report = import_users(snap, panel_db, admin_ids=admins["admin_ids"])
    assert report["created"] == 1

    with panel_db() as session:
        from app.db.models import Admin, User

        admin = session.query(Admin).filter(Admin.username == "Abolfazl88").one()
        assert admin.is_sudo is True
        assert admin.hashed_password.startswith("$2b$")   # login still works
        user = session.query(User).filter(User.username == "owned").one()
        assert user.admin_id == admin.id


def test_the_usage_ledger_carries_lifetime_usage(panel_db):
    """``used_traffic`` is only the current cycle: lifetime is the ledger too."""
    panel_db, import_users, _ = panel_db
    from app.persistence.legacy_import import import_usage_reset_logs

    from app.persistence.legacy_reader import LegacySnapshot

    snap = _snapshot([_user(id=2, username="abbas", used_traffic=53693503394)])
    snap.usage_reset_logs = [
        {"id": 1, "user_id": 2, "used_traffic_at_reset": 10738643119,
         "reset_at": "2025-07-23 18:06:35"},
        {"id": 2, "user_id": None, "used_traffic_at_reset": 23793648005,
         "reset_at": "2025-07-25 19:31:37"},
        {"id": 3, "user_id": 999, "used_traffic_at_reset": 1,
         "reset_at": "2025-07-25 19:31:37"},
    ]
    import_users(snap, panel_db)
    report = import_usage_reset_logs(snap, panel_db)

    assert report["imported"] == 1
    assert report["skipped_no_user"] == 1        # deleted user's history
    assert report["skipped_unknown_user"] == 1   # user is not in the panel
    with panel_db() as session:
        from app.db.models import User

        user = session.query(User).filter(User.username == "abbas").one()
        assert user.lifetime_used_traffic == 53693503394 + 10738643119

    # re-running must not double the ledger
    again = import_usage_reset_logs(snap, panel_db)
    assert again["imported"] == 0 and again["skipped_duplicate"] == 1


def test_nodes_and_the_tls_pair_come_across(panel_db):
    panel_db, _import_users, _ = panel_db
    from app.persistence.legacy_import import import_nodes, import_tls_row
    from app.persistence.legacy_reader import LegacySnapshot

    snap = LegacySnapshot()
    snap.nodes = [{"id": 22, "name": "Master", "address": "46.8.102.238",
                   "port": 62050, "api_port": 62051, "status": "error",
                   "usage_coefficient": 1.0, "uplink": 0, "downlink": 0}]
    snap.tls = [{"id": 1, "key": "-----BEGIN PRIVATE KEY-----\nk\n",
                 "certificate": "-----BEGIN CERTIFICATE-----\nc\n"}]

    assert import_nodes(snap, panel_db)["created"] == 1
    assert import_tls_row(snap, panel_db)["imported"] == 1
    with panel_db() as session:
        from app.db.models import Node, TLS

        node = session.query(Node).filter(Node.name == "Master").one()
        assert (node.address, node.port, node.api_port) == ("46.8.102.238", 62050, 62051)
        assert node.status.value == "error"
        assert session.query(TLS).count() == 1

    # idempotent, and an existing panel TLS pair is never replaced
    assert import_nodes(snap, panel_db)["skipped_existing"] == 1
    assert import_tls_row(snap, panel_db)["skipped"] == 1
