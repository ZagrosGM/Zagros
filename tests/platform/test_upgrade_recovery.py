"""Upgrade/restart recovery regressions for persisted core desired state.

These tests reproduce the architecture defect: SQL retained users,
credentials, Studio documents and core settings, but a recreated panel process
constructed empty driver account maps. No operator action had changed, yet
OpenVPN auth failed and config-render cores omitted old users/listeners.
"""
from __future__ import annotations

import asyncio
import copy
import json
from types import SimpleNamespace

from app.cores.delivery import ArtifactKind, DeliveryContext
from app.cores.drivers.openvpn import OpenVPNDriver
from app.cores.drivers.singbox import SingBoxDriver
from app.cores.drivers.wireguard import WireGuardDriver
from app.cores.drivers.xray import XrayDriver
from app.cores.manager import CoreManager
from app.cores.types import CoreState, CoreStatus, HealthStatus
from app.platform.runtime import PlatformRuntime
from tests.cores.fakes import (
    FakeOpenVPNBackend,
    FakeSingBoxBackend,
    FakeV2RayStats,
    FakeWireGuardBackend,
    FakeXrayBackend,
)


class _Store:
    async def load(self): return {}
    async def save_state(self, core_id, *, state, enabled, settings=None): pass
    async def remove(self, core_id): pass


class _Users:
    def __init__(self, rows: list[dict], *, username: str = "upgrade-user"):
        self.rows = copy.deepcopy(rows)
        self.owner = SimpleNamespace(id=1, username=username, status="active")
        self.upserts: list[dict] = []

    def accounts_of_core(self, core_id: str, *, decrypt: bool = True):
        return [copy.deepcopy(r) for r in self.rows if r["core_id"] == core_id]

    def get_user(self, user_id: int):
        return self.owner if user_id == self.owner.id else None

    def upsert_core_account(self, **kwargs):
        self.upserts.append(copy.deepcopy(kwargs))
        for row in self.rows:
            if (row["core_id"], row["account_id"]) == (
                    kwargs["core_id"], kwargs["account_id"]):
                row["settings"] = copy.deepcopy(kwargs["settings"])


def _runtime(driver, core_id: str, rows: list[dict]):
    manager = CoreManager(_Store())
    manager.attach(core_id, driver, enabled=True, state=CoreState.STOPPED)
    runtime = SimpleNamespace(core_manager=manager, users=_Users(rows))
    restore = PlatformRuntime._restore_core_accounts.__get__(runtime, type(runtime))
    return runtime, restore


def _links(profile) -> list[str]:
    return [
        artifact.content
        for section in profile.sections
        for artifact in section.artifacts
        if artifact.kind is ArtifactKind.LINK and artifact.content
    ]


def test_singbox_subscription_is_byte_identical_after_process_upgrade(tmp_path) -> None:
    async def run() -> None:
        settings = {
            "work_dir": str(tmp_path),
            "cert_dir": str(tmp_path / "certs"),
            "advertise_host": "vpn.example.test",
            "stats_enabled": False,
        }
        document = {"inbounds": [{
            "tag": "hy-old", "protocol": "hysteria2",
            "listen": "0.0.0.0", "port": 38473,
            "transport": "quic", "security": "tls",
        }]}
        row = {
            "user_id": 1, "core_id": "sing-box",
            "account_id": "1.upgrade.hy", "protocol": "hysteria2",
            "enabled": True,
            "settings": {
                "password": "persisted-hy-password",
                "inbound_tags": ["hy-old"],
            },
        }
        context = DeliveryContext(public_host="vpn.example.test")

        old = SingBoxDriver(settings, backend=FakeSingBoxBackend(running=False),
                            stats=FakeV2RayStats())
        await old.apply_studio_document(document)
        from app.cores.types import UserAccount
        account = UserAccount(
            user_id=1, username="upgrade-user", account_id=row["account_id"],
            protocol=row["protocol"], enabled=True,
            settings=copy.deepcopy(row["settings"]),
        )
        await old.create_account(account)
        before = _links(await old.describe_delivery(account, context))

        # What an image upgrade does: a new driver object with the same SQL
        # and mounted files, but no in-memory accounts.
        new_backend = FakeSingBoxBackend(running=False)
        new = SingBoxDriver(settings, backend=new_backend, stats=FakeV2RayStats())
        await new.apply_studio_document(document)
        runtime, restore = _runtime(new, "sing-box", [row])
        assert await restore() == set()
        restored = new._accounts[row["account_id"]]
        after = _links(await new.describe_delivery(restored, context))

        assert after == before
        inbound = next(i for i in new_backend.configs[-1]["inbounds"]
                       if i["tag"] == "hy-old")
        assert inbound["listen"] == "0.0.0.0"
        assert inbound["listen_port"] == 38473
        assert inbound["users"] == [{
            "name": row["account_id"], "password": "persisted-hy-password",
        }]
        assert inbound["tls"]["enabled"] is True
        assert runtime.users.upserts == []  # byte-identical credentials: no churn

    asyncio.run(run())


def test_real_encrypted_sql_account_rehydrates_after_upgrade(tmp_path) -> None:
    from sqlalchemy import select

    from app.persistence.base import Base, create_session_factory
    from app.persistence.models import UserCoreAccountModel
    from app.persistence.repositories import SecretsCipher, UserRepository

    database = f"sqlite:///{tmp_path / 'upgrade.db'}"
    sf = create_session_factory(database)
    Base.metadata.create_all(sf.kw["bind"])
    users = UserRepository(
        sf, SecretsCipher.from_master_secret("upgrade-secret-0123456789"))
    user_id = users.upsert_user(username="sql-upgrade", status="active")
    password = "sql-persisted-openvpn-password"
    users.upsert_core_account(
        user_id=user_id, core_id="openvpn", account_id="71.sql.ovpn",
        protocol="ovpn", enabled=True,
        settings={"password": password, "inbound_tags": ["openvpn"]},
    )
    with sf() as session:
        encrypted = session.execute(
            select(UserCoreAccountModel.credentials_enc)
        ).scalar_one()
    assert password not in str(encrypted)

    backend = FakeOpenVPNBackend()
    backend.running = False
    driver = OpenVPNDriver(backend=backend)
    manager = CoreManager(_Store())
    manager.attach("openvpn", driver, enabled=True, state=CoreState.STOPPED)
    runtime = SimpleNamespace(core_manager=manager, users=users)
    restore = PlatformRuntime._restore_core_accounts.__get__(runtime, type(runtime))
    assert asyncio.run(restore()) == set()
    assert driver._authorize("71.sql.ovpn", password, {})


class _SSXrayBackend(FakeXrayBackend):
    """Fake xray backend that also exposes a shadowsocks listener."""

    INBOUND = {
        **FakeXrayBackend.INBOUND,
        "SS_TCP": {"protocol": "shadowsocks", "network": "tcp",
                   "tls": "none", "header_type": "", "port": 8388},
    }


def test_ss_legacy_alias_is_repaired_on_hydration() -> None:
    """A 3x-ui-imported xray account storing 'chacha20-poly1305' used to
    defer hydration forever (enum error retried 30×). Replay must normalise
    the cipher AND write the canonical value back to the store."""
    async def run() -> None:
        backend = _SSXrayBackend()
        driver = XrayDriver(backend=backend)
        row = {
            "user_id": 1, "core_id": "xray",
            "account_id": "1.xray.ss", "protocol": "shadowsocks",
            "enabled": True,
            "settings": {"password": "persisted-ss-password",
                         "method": "chacha20-poly1305"},
        }
        runtime, restore = _runtime(driver, "xray", [row])
        assert await restore() == set()  # reconciled, not deferred
        tag, protocol, _email, settings = backend.added[0]
        assert protocol == "shadowsocks"
        assert settings["method"] == "chacha20-ietf-poly1305"
        repaired = [u for u in runtime.users.upserts
                    if u.get("account_id") == "1.xray.ss"]
        assert repaired and \
            repaired[-1]["settings"]["method"] == "chacha20-ietf-poly1305"

    asyncio.run(run())


def test_normalize_legacy_cipher_maps_only_ss_aliases() -> None:
    from app.platform.runtime import _normalize_legacy_cipher

    assert _normalize_legacy_cipher(
        "shadowsocks", {"method": "chacha20-poly1305"})["method"] == \
        "chacha20-ietf-poly1305"
    assert _normalize_legacy_cipher(
        "shadowsocks", {"method": "aes-256-gcm"})["method"] == "aes-256-gcm"
    # a non-ss protocol must never be touched (vless carries no cipher)
    untouched = {"method": "chacha20-poly1305"}
    assert _normalize_legacy_cipher("vless", untouched) is untouched
    # no method → no change
    assert _normalize_legacy_cipher("shadowsocks", {"password": "p"}) == \
        {"password": "p"}


def test_openvpn_persisted_account_is_authorizable_before_listener_start() -> None:
    async def run() -> None:
        backend = FakeOpenVPNBackend()
        backend.running = False
        driver = OpenVPNDriver(backend=backend)
        row = {
            "user_id": 1, "core_id": "openvpn",
            "account_id": "1.upgrade.ovpn", "protocol": "ovpn",
            "enabled": True,
            "settings": {"password": "persisted-ovpn-password",
                         "inbound_tags": ["openvpn"]},
        }
        _runtime_obj, restore = _runtime(driver, "openvpn", [row])
        assert await restore() == set()
        assert driver._authorize("1.upgrade.ovpn", "persisted-ovpn-password", {})
        assert not driver._authorize("1.upgrade.ovpn", "wrong", {})

    asyncio.run(run())


def test_openvpn_upgrade_repairs_and_persists_old_missing_password() -> None:
    async def run() -> None:
        backend = FakeOpenVPNBackend()
        backend.running = False
        driver = OpenVPNDriver(backend=backend)
        row = {
            "user_id": 1, "core_id": "openvpn",
            "account_id": "1.upgrade.ovpn", "protocol": "ovpn",
            "enabled": True, "settings": {"inbound_tags": ["openvpn"]},
        }
        runtime, restore = _runtime(driver, "openvpn", [row])
        assert await restore() == set()
        assert len(runtime.users.upserts) == 1
        repaired = runtime.users.upserts[0]["settings"]["password"]
        assert repaired and driver._authorize("1.upgrade.ovpn", repaired, {})

    asyncio.run(run())


def test_live_boot_report_is_atomic_and_names_incomplete_reconciliation(
        tmp_path, monkeypatch) -> None:
    async def run() -> None:
        async def statuses():
            return [
                CoreStatus(
                    core_id="sing-box", state=CoreState.RUNNING,
                    health=HealthStatus.HEALTHY, enabled=True,
                    core_version="1.12.4",
                ),
                CoreStatus(
                    core_id="wireguard", state=CoreState.ERROR,
                    health=HealthStatus.UNHEALTHY, enabled=True,
                    message="listener mismatch",
                ),
            ]

        report = tmp_path / "runtime-boot-report.json"
        monkeypatch.setenv("ZAGROS_BOOT_REPORT", str(report))
        runtime = SimpleNamespace(
            core_manager=SimpleNamespace(status_all=statuses))
        write = PlatformRuntime._write_boot_report.__get__(runtime, type(runtime))
        await write({"softether"}, {"openvpn"})
        payload = json.loads(report.read_text())
        assert payload["studio_deferred"] == ["softether"]
        assert payload["account_deferred"] == ["openvpn"]
        assert payload["cores"][0]["state"] == "running"
        assert payload["cores"][1]["state"] == "error"
        assert report.stat().st_mode & 0o777 == 0o600
        assert not (tmp_path / "runtime-boot-report.json.part").exists()

    asyncio.run(run())


def test_studio_hydration_persists_driver_normalization() -> None:
    async def run() -> None:
        document = {"inbounds": [{
            "tag": "l2tp-old", "protocol": "l2tp", "port": 19592,
        }]}
        saved = []

        class Driver:
            def normalize_studio_document(self, doc):
                doc["inbounds"][0]["port"] = 1701
                return doc

            async def apply_studio_document(self, doc):
                return None

        class Studio:
            async def get_document(self, core_id):
                return copy.deepcopy(document)

            async def save_document(self, core_id, doc):
                saved.append((core_id, copy.deepcopy(doc)))

        class Manager:
            def list_cores(self): return ["softether"]
            def get(self, core_id): return Driver()
            async def apply_studio_document(self, core_id, doc):
                assert doc["inbounds"][0]["port"] == 1701

        runtime = SimpleNamespace(core_manager=Manager(), studio_store=Studio())
        hydrate = PlatformRuntime._hydrate_studio_documents.__get__(
            runtime, type(runtime))
        assert await hydrate() == set()
        assert saved == [("softether", {"inbounds": [{
            "tag": "l2tp-old", "protocol": "l2tp", "port": 1701,
        }]})]

    asyncio.run(run())


def test_deferred_live_core_retries_through_daemon_warmup() -> None:
    async def run() -> None:
        calls = 0

        async def reconcile(pending: set[str]) -> set[str]:
            nonlocal calls
            calls += 1
            return {"softether"} if calls < 4 else set()

        runtime = SimpleNamespace()
        retry = PlatformRuntime._retry_deferred_boot_work.__get__(
            runtime, type(runtime))
        remaining = await retry(
            reconcile, {"softether"}, label="account",
            attempts=6, delay_seconds=0,
        )
        assert remaining == set()
        assert calls == 4

    asyncio.run(run())


def test_upgrade_runtime_persistence_test(tmp_path) -> None:
    async def run() -> None:
        backend = FakeWireGuardBackend()
        backend.running = False
        driver = WireGuardDriver({
            "work_dir": str(tmp_path), "enable_nat": False,
            "advertise_host": "vpn.example.test",
        }, backend=backend)
        row = {
            "user_id": 1, "core_id": "wireguard",
            "account_id": "1.upgrade.wg", "protocol": "wireguard",
            "enabled": True,
            "settings": {
                "private_key": "client-private",
                "public_key": "A" * 43 + "=",
                "preshared_key": "B" * 43 + "=",
                "address": "10.66.66.2/32",
                "inbound_tags": ["wireguard"],
            },
        }
        _runtime_obj, restore = _runtime(driver, "wireguard", [row])
        assert await restore() == set()
        assert backend.synced == []  # offline restore must not fake liveness
        await driver.start()
        config = backend.synced[-1]
        assert "ListenPort = 51820" in config
        assert f"PublicKey = {'A' * 43}=" in config
        assert "AllowedIPs = 10.66.66.2/32" in config

    asyncio.run(run())


# --------------------------------------------------------------------- #
# issue #5 smaller item 2 — boot hydration must not fire a vpncmd login
# burst at a SoftEther daemon that is not up yet (that burst tripped
# SoftEther's login rate limit on every start, and the retry left no
# success log line).
# --------------------------------------------------------------------- #

def test_account_hydration_defers_without_commands_when_daemon_is_down() -> None:
    async def run() -> None:
        synced: list[list] = []

        class Driver:
            async def daemon_ready_for_commands(self):
                return False

            async def sync_accounts(self, accounts, **_kwargs):
                synced.append(list(accounts))

        manager = CoreManager(_Store())
        manager.attach("softether", Driver(), enabled=True, state=CoreState.STOPPED)
        row = {"user_id": 1, "core_id": "softether", "account_id": "1.alice.l2tp",
               "protocol": "l2tp", "enabled": True,
               "settings": {"password": "pw", "inbound_tags": ["l2tp"]}}
        runtime = SimpleNamespace(core_manager=manager, users=_Users([row]))
        restore = PlatformRuntime._restore_core_accounts.__get__(runtime, type(runtime))
        assert await restore({"softether"}) == {"softether"}
        assert synced == [], "no vpncmd login may be issued to a stopped daemon"

    asyncio.run(run())


def test_studio_hydration_defers_without_commands_when_daemon_is_down() -> None:
    async def run() -> None:
        applied: list = []

        class Driver:
            async def daemon_ready_for_commands(self):
                return False

            async def apply_studio_document(self, doc):
                applied.append(doc)

        class Studio:
            async def get_document(self, core_id):
                return {"inbounds": [{"tag": "l2tp", "protocol": "l2tp"}]}

            async def save_document(self, core_id, doc):  # pragma: no cover
                raise AssertionError("must not persist on a deferred hydration")

        class Manager:
            def list_cores(self): return ["softether"]
            def get(self, core_id): return Driver()

        runtime = SimpleNamespace(core_manager=Manager(), studio_store=Studio())
        hydrate = PlatformRuntime._hydrate_studio_documents.__get__(
            runtime, type(runtime))
        assert await hydrate() == {"softether"}
        assert applied == []

    asyncio.run(run())


def test_warmup_retry_logs_when_it_completes(caplog) -> None:
    async def run() -> None:
        calls = 0

        async def reconcile(pending: set[str]) -> set[str]:
            nonlocal calls
            calls += 1
            return {"softether"} if calls < 3 else set()

        runtime = SimpleNamespace()
        retry = PlatformRuntime._retry_deferred_boot_work.__get__(
            runtime, type(runtime))
        with caplog.at_level("INFO", logger="app.platform.runtime"):
            remaining = await retry(
                reconcile, {"softether"}, label="account",
                attempts=5, delay_seconds=0,
            )
        assert remaining == set()
        messages = [r.getMessage() for r in caplog.records]
        assert any("account reconciliation completed on warm-up attempt 3/5" in m
                   for m in messages), messages
        assert not any("still deferred" in m and "attempt 3/5" in m
                       for m in messages), messages

    asyncio.run(run())


def test_softether_daemon_ready_gate_only_probes_local_servers() -> None:
    from app.cores.drivers.softether.driver import SoftEtherDriver

    class Backend:
        server = "localhost"

        def __init__(self, running: bool):
            self.running = running
            self.probes = 0

        def server_running(self):
            self.probes += 1
            return self.running

    up = Backend(True)
    driver = SoftEtherDriver({"admin_password": "pw"}, backend=up)
    assert asyncio.run(driver.daemon_ready_for_commands()) is True
    assert up.probes == 1

    down = Backend(False)
    driver = SoftEtherDriver({"admin_password": "pw"}, backend=down)
    assert asyncio.run(driver.daemon_ready_for_commands()) is False

    remote = Backend(False)
    remote.server = "vpn.example.test"
    driver = SoftEtherDriver({"admin_password": "pw"}, backend=remote)
    assert asyncio.run(driver.daemon_ready_for_commands()) is True
    assert remote.probes == 0, "a remote server has no local process to inspect"
