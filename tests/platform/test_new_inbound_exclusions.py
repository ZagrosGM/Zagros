"""Issue #13 — a new inbound must not silently join every user of its protocol.

Xray access is stored as EXCLUSIONS, so an inbound created later is in
nobody's exclusion list and EVERY user of that protocol holds it — including
users of admins not permitted that inbound and users created with an explicit
inbound list. The panel then refuses the admin's next edit with 422 because
the inbounds it just read include a tag outside its permission list.

The fix: when a NEW xray inbound tag appears (studio apply / boot), the
exclusion sweep appends the tag to the exclusions of users whose owning
admin may not grant it and of users with an explicit selection.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))


@pytest.fixture()
def legacy_store(tmp_path, monkeypatch):
    """Private LEGACY + PLATFORM sqlite stores wired to a fake runtime.

    * the legacy store is the app.db engine (SQLALCHEMY_DATABASE_URL) — the
      sweep's ``GetDB()`` reads users/proxies/exclusions from it;
    * the platform store carries the ``settings`` KV table that holds the
      seen-tags snapshot (``runtime.session_factory``).

    Same isolation pattern as tests/persistence/test_inbound_row_removal.py:
    app.db builds ONE engine from SQLALCHEMY_DATABASE_URL at first import.
    """
    def _ours(name):
        return name == "config" or name == "app" or name.startswith("app.")

    saved = {name: mod for name, mod in sys.modules.items() if _ours(name)}
    monkeypatch.setenv("SQLALCHEMY_DATABASE_URL",
                       f"sqlite:///{tmp_path / 'legacy.db'}")
    monkeypatch.setenv("ZAGROS_DATABASE_URL",
                       f"sqlite:///{tmp_path / 'platform.db'}")
    # Earlier suites in the same process may have warmed app.db.base and
    # friends against the repo's db.sqlite3; evict them so the legacy engine
    # is built fresh from THIS test's SQLALCHEMY_DATABASE_URL.
    for name in saved:
        del sys.modules[name]
    engine = None
    try:
        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker

        import app.db.models  # noqa: F401 - registers the legacy tables
        from app.db.base import Base

        engine = create_engine(f"sqlite:///{tmp_path / 'legacy.db'}",
                               connect_args={"check_same_thread": False})
        Base.metadata.create_all(engine)
        assert str(engine.url) == str(__import__("app.db.base", fromlist=["engine"]).engine.url), \
            "the legacy app.db engine must point at this test's legacy store"

        from app.persistence.base import create_schema, create_session_factory

        platform_factory = create_session_factory(
            f"sqlite:///{tmp_path / 'platform.db'}")
        create_schema(platform_factory)

        class _Stores:
            legacy = sessionmaker(autocommit=False, autoflush=False, bind=engine)
            platform = platform_factory

        yield _Stores
    finally:
        if engine is not None:
            engine.dispose()
        for name in [n for n in sys.modules if _ours(n)]:
            if name not in saved:
                del sys.modules[name]
        sys.modules.update(saved)


class _FakeRuntime:
    """The sweep touches only the settings KV (session_factory) + the catalog
    (patched at the provisioning module level by _run_sweep)."""

    def __init__(self, session_factory):
        self.session_factory = session_factory


def _seed_users(stores):
    """alice (restricted admin r1), bob (sudo) + explicit-selector carol."""
    from app.db.models import Admin, Proxy, ProxyInbound, ProxyTypes, User

    with stores.legacy() as db:
        r1 = Admin(username="r1", hashed_password="x", is_sudo=False,
                   permissions=json.dumps({"v": 1, "sections": {},
                                           "inbounds": ["VLESS TCP"]}))
        sudo = Admin(username="root", hashed_password="x", is_sudo=True,
                     permissions=None)
        db.add_all([r1, sudo])
        db.flush()

        inb_vless_1 = ProxyInbound(tag="VLESS TCP")
        db.add(inb_vless_1)
        db.flush()

        # alice: r1's user, wildcard selection (no exclusion rows)
        alice = User(username="alice", admin=r1)
        alice.proxies.append(Proxy(type=ProxyTypes.VLESS,
                                   settings={"id": "11111111-1111-1111-1111-111111111111",
                                             "flow": ""}))
        # bob: sudo's user, wildcard selection
        bob = User(username="bob", admin=sudo)
        bob.proxies.append(Proxy(type=ProxyTypes.VLESS,
                                 settings={"id": "22222222-2222-2222-2222-222222222222",
                                           "flow": ""}))
        # carol: sudo's user, EXPLICIT selection — she excluded ``in-other``
        # (so her proxy carries an exclusion row: the marker of an explicit
        # pick; the wildcard stores none).
        other = ProxyInbound(tag="in-other")
        db.add(other)
        db.flush()
        carol = User(username="carol", admin=sudo)
        carol_proxy = Proxy(type=ProxyTypes.VLESS,
                            settings={"id": "33333333-3333-3333-3333-333333333333",
                                      "flow": ""})
        carol_proxy.excluded_inbounds.append(other)
        carol.proxies.append(carol_proxy)
        db.add_all([alice, bob, carol])
        db.commit()
        ids = (r1.id, sudo.id)
    return ids


def _excluded_tags(stores, username):
    from app.db.models import User

    with stores.legacy() as db:
        user = db.query(User).filter(User.username == username).one()
        return {row.tag for proxy in user.proxies for row in proxy.excluded_inbounds}


def _run_sweep(factory, protocols):
    """Run the sweep with the catalog faked from ``{protocol: [tags]}``."""
    import asyncio

    from app.platform import inbounds as inbounds_mod
    from app.platform import provisioning

    from app.platform.inbounds import CatalogGroup, CatalogInbound

    async def _fake_catalog(_runtime):
        found = []
        for protocol, tags in protocols.items():
            for tag in tags:
                found.append(CatalogInbound(tag=tag, protocol=protocol, port=443))
        return [CatalogGroup(core_id="xray", name="Xray (built-in)",
                             enabled=True, inbounds=found)]

    rt = _FakeRuntime(factory.platform)
    original = provisioning.build_inbound_catalog
    provisioning.build_inbound_catalog = _fake_catalog
    try:
        return asyncio.run(provisioning.apply_new_inbound_exclusions(rt, "xray"))
    finally:
        provisioning.build_inbound_catalog = original


def test_first_observation_seeds_and_never_touches_users(legacy_store):
    """An upgraded panel's first boot only records the baseline — no user is
    modified by the upgrade itself."""
    _seed_users(legacy_store)
    report = _run_sweep(legacy_store, {"vless": ["VLESS TCP", "in-other"]})
    assert report == {"seeded": 2}
    assert _excluded_tags(legacy_store, "alice") == set()
    assert _excluded_tags(legacy_store, "bob") == set()
    assert _excluded_tags(legacy_store, "carol") == {"in-other"}


def test_new_inbound_excluded_from_restricted_admins_users(legacy_store):
    """The reported repro: r1 may grant only ``VLESS TCP``; a second VLESS
    inbound appears — r1's user must NOT receive it, sudo's wildcard user
    keeps the historical auto-grant."""
    _seed_users(legacy_store)
    _run_sweep(legacy_store, {"vless": ["VLESS TCP", "in-other"]})  # seed

    report = _run_sweep(legacy_store, {"vless": ["VLESS TCP", "in-other", "VLESS TCP 2"]})
    assert report["new"] == 1
    assert report["users"] == 2  # alice (restricted) + carol (explicit list)
    # alice (r1's user): the new tag is excluded → not in her user.inbounds
    assert "VLESS TCP 2" in _excluded_tags(legacy_store, "alice")
    # bob (sudo, wildcard): untouched → the new inbound applies to him
    assert "VLESS TCP 2" not in _excluded_tags(legacy_store, "bob")
    # carol (explicit selection): the new tag must not join her selection
    assert {"in-other", "VLESS TCP 2"} <= _excluded_tags(legacy_store, "carol")

    # idempotent: a second sweep for the same catalog changes nothing
    again = _run_sweep(legacy_store, {"vless": ["VLESS TCP", "in-other", "VLESS TCP 2"]})
    assert again == {"new": 0}


def test_user_inbounds_property_hides_the_new_tag_from_restricted_user(legacy_store):
    """The contract as the API reads it: ``User.inbounds`` is derived from
    the exclusion rows — the sweep is what keeps the 422 away."""
    _seed_users(legacy_store)
    _run_sweep(legacy_store, {"vless": ["VLESS TCP", "in-other"]})

    from app import xray
    from app.db.models import User

    original = xray.config.inbounds_by_protocol
    xray.config.inbounds_by_protocol = {
        "vless": [{"tag": "VLESS TCP", "protocol": "vless"},
                  {"tag": "in-other", "protocol": "vless"},
                  {"tag": "VLESS TCP 2", "protocol": "vless"}]}
    try:
        _run_sweep(legacy_store, {"vless": ["VLESS TCP", "in-other", "VLESS TCP 2"]})
        with legacy_store.legacy() as db:
            alice = db.query(User).filter(User.username == "alice").one()
            bob = db.query(User).filter(User.username == "bob").one()
            alice_tags = alice.inbounds["vless"]
            bob_tags = bob.inbounds["vless"]
        # alice: r1 may grant only "VLESS TCP" → the NEW tag never joins her
        # (pre-existing tags are untouched by contract: only a newly-created
        # inbound is swept, never a user's established access)
        assert "VLESS TCP 2" not in alice_tags
        assert "VLESS TCP" in alice_tags
        # bob: wildcard — the historical auto-grant still applies
        assert "VLESS TCP 2" in bob_tags
    finally:
        xray.config.inbounds_by_protocol = original


def test_protocol_scoped_exclusions_never_touch_other_protocols(legacy_store):
    """A new VLESS inbound must not add exclusion rows to a VMess proxy."""
    from app.db.models import Admin, Proxy, ProxyTypes, User

    with legacy_store.legacy() as db:
        admin = Admin(username="r2", hashed_password="x", is_sudo=False,
                      permissions=json.dumps({"v": 1, "sections": {},
                                              "inbounds": ["VLESS TCP"]}))
        db.add(admin)
        db.flush()
        user = User(username="dave", admin=admin)
        user.proxies.append(Proxy(type=ProxyTypes.VMess,
                                  settings={"id": "44444444-4444-4444-4444-444444444444"}))
        db.add(user)
        db.commit()

    _run_sweep(legacy_store, {"vless": ["VLESS TCP"], "vmess": ["VMess TCP"]})
    report = _run_sweep(legacy_store, {"vless": ["VLESS TCP", "VLESS TCP 2"],
                                       "vmess": ["VMess TCP"]})
    # dave holds a VMess proxy: the new VLESS tag is not his protocol
    assert report.get("new") == 1
    assert _excluded_tags(legacy_store, "dave") == set()
