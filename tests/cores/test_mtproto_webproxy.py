from __future__ import annotations

import asyncio
import copy
from datetime import datetime, timezone

import pytest

from app.cores.drivers.mtproto.driver import MTProtoProxyDriver
from app.cores.types import UserAccount
from tests.cores import fakes


class FakeMtgBackend:
    def __init__(self, settings, inbound, accounts=None):
        self.settings = settings
        self.inbound = copy.deepcopy(inbound)
        self.accounts = copy.deepcopy(accounts or [])
        self.tag = str(inbound.get("tag") or "web")
        self.running = False
        self.counters = {}
        self.stats_rows = {}
        self.config_writes = 0
        self.reloads = 0

    def is_running(self):
        return self.running

    def start(self):
        self.running = True

    def stop(self):
        self.running = False

    def restart(self):
        self.running = True

    def write_config(self):
        self.config_writes += 1
        return "fake.toml"

    def reload(self):
        self.reloads += 1

    def accounting(self):
        return {"accounts": [
            {
                "name": name,
                "bytes_in": values[0],
                "bytes_out": values[1],
                "active_connections": values[2] if len(values) > 2 else 0,
                "last_seen": "2026-01-02T03:04:05Z",
            }
            for name, values in self.counters.items()
        ]}

    def persisted_accounting(self):
        return {"accounts": [
            {"name": name, "bytes_in": values[0], "bytes_out": values[1],
             "active_connections": 0}
            for name, values in self.counters.items()
        ]}

    def stats(self):
        return {"users": self.stats_rows}

    def logs(self, tail=200):
        return []


def _settings(tmp_path, *, two=False):
    inbounds = [
        {"tag": "mtproto", "protocol": "mtproto", "listen": "0.0.0.0", "port": 8585},
        {
            "tag": "web-a", "protocol": "webproxy", "listen": "0.0.0.0", "port": 443,
            "host": "web.example.com", "frontend": "cdn", "origin_port": 18080,
            "cover_dir": str(tmp_path / "cover"), "cdn": "custom",
            "trusted_proxies": ["127.0.0.0/8"],
        },
    ]
    if two:
        inbounds.append({
            "tag": "web-b", "protocol": "webproxy", "listen": "0.0.0.0", "port": 443,
            "host": "web2.example.com", "frontend": "cdn", "origin_port": 18081,
            "cover_dir": str(tmp_path / "cover2"), "cdn": "custom",
            "trusted_proxies": ["127.0.0.0/8"],
        })
    return {
        "work_dir": str(tmp_path), "advertise_host": "proxy.example.test",
        "inbounds": inbounds,
    }


def _driver(tmp_path, *, two=False):
    return MTProtoProxyDriver(
        settings=_settings(tmp_path, two=two),
        backend=fakes.FakeMtprotoBackend(str(tmp_path)),
        mtg_backend_factory=FakeMtgBackend,
    )


def _account(account_id="1.alice.webproxy", protocol="webproxy", **settings):
    return UserAccount(
        user_id=1, username="alice", account_id=account_id, protocol=protocol,
        enabled=True, settings=settings,
    )


def test_account_stores_and_policy_are_independent(tmp_path):
    driver = _driver(tmp_path)
    legacy = _account("1.alice.mtproto", "mtproto")
    # UserAccount has no policy kwargs; set the DTO fields as the platform does.
    web = _account(ip_limit=2, device_limit=3, download_limit_mbps=10, upload_limit_mbps=5)
    web.expire_at = datetime(2027, 1, 1, tzinfo=timezone.utc)

    asyncio.run(driver.create_account(legacy))
    asyncio.run(driver.create_account(web))
    assert set(driver._backend.accounts_on_disk()) == {"1.alice.mtproto"}
    assert set(driver._web_accounts) == {"1.alice.webproxy"}
    row = driver._web_accounts["1.alice.webproxy"]
    assert row["ip_limit"] == 2
    assert row["device_limit"] == 3
    assert row["download_limit_mbps"] == 10
    assert row["upload_limit_mbps"] == 5

    # Exercise the real renderer independently of the fake runtime.
    from app.cores.drivers.mtproto.mtg_backend import MtgProxyBackend
    real = MtgProxyBackend(driver.settings, driver._web_inbounds()[0], [row])
    text = real.render_config()
    assert 'carrier = "https-lanes"' in text
    assert 'speed-up = "625000B/s"' in text
    assert 'speed-down = "1250000B/s"' in text
    assert "ip-limit = 2" in text
    assert "max-connections = 3" in text
    assert "expires = \"2027-01-01T00:00:00Z\"" in text

    # A scoped WEB sync must not erase the other protocol's stored account.
    asyncio.run(driver.sync_accounts([web], prune=[]))
    assert set(driver._backend.accounts_on_disk()) == {"1.alice.mtproto"}

    asyncio.run(driver.suspend_account(web.account_id))
    assert driver._web_accounts[web.account_id]["enabled"] is False
    secret = driver._web_accounts[web.account_id]["secret"]
    asyncio.run(driver.resume_account(_account(web.account_id)))
    assert driver._web_accounts[web.account_id]["enabled"] is True
    assert driver._web_accounts[web.account_id]["secret"] == secret


def test_full_sync_replaces_both_protocol_stores_and_scoped_prune_is_stable(tmp_path):
    driver = _driver(tmp_path)
    legacy = _account("1.alice.mtproto", "mtproto")
    web = _account()
    asyncio.run(driver.create_account(legacy))
    asyncio.run(driver.create_account(web))

    # CoreManager's default is a complete desired replay, not a partial update.
    asyncio.run(driver.sync_accounts([web]))
    assert driver._backend.accounts_on_disk() == {}
    assert set(driver._web_accounts) == {web.account_id}

    # A scoped prune removes only the named legacy row and retains WEB state.
    asyncio.run(driver.create_account(legacy))
    asyncio.run(driver.sync_accounts([web], prune=[legacy.account_id]))
    assert driver._backend.accounts_on_disk() == {}
    assert set(driver._web_accounts) == {web.account_id}

    # The converse full replay must not leave revoked WEB credentials alive.
    asyncio.run(driver.sync_accounts([legacy]))
    assert set(driver._backend.accounts_on_disk()) == {legacy.account_id}
    assert driver._web_accounts == {}


def test_imported_dd_secret_is_canonicalized_not_rotated(tmp_path):
    driver = _driver(tmp_path)
    raw = "0123456789abcdef0123456789abcdef"
    account = _account(secret="dd" + raw)
    asyncio.run(driver.create_account(account))
    assert driver._web_accounts[account.account_id]["secret"] == raw
    assert account.settings["secret"] == raw
    config = asyncio.run(driver.build_client_config(account))
    assert config.payload["secret"] == "dd" + raw


def test_web_delivery_uses_dd_hostname_and_telegram_link(tmp_path):
    driver = _driver(tmp_path)
    account = _account()
    asyncio.run(driver.create_account(account))
    config = asyncio.run(driver.build_client_config(account))
    assert config.protocol == "webproxy"
    assert config.payload["hostname"] == "web.example.com"
    assert config.payload["secret"].startswith("dd")
    assert config.payload["tg_url"] == (
        f"tg://webproxy?secret={config.payload['secret']}&server=web.example.com"
    )
    assert "ss://" not in config.payload["tg_url"]
    profile = asyncio.run(driver.describe_delivery(account))
    profile.validate_shape()
    artifacts = profile.sections[0].artifacts
    assert artifacts[0].fields[0].value == "web.example.com"
    assert artifacts[0].fields[1].value == config.payload["secret"]
    assert artifacts[1].content == config.payload["tg_url"]


def test_delivery_context_reaches_web_and_legacy_configs(tmp_path):
    from app.cores.delivery import DeliveryContext

    driver = _driver(tmp_path)
    web = _account()
    asyncio.run(driver.create_account(web))
    forced = DeliveryContext(public_host="node.example.net", force_public_host=True)

    # WEB previously dropped `node` in client_config_items, which made an
    # Application lease advertise the listener's static host instead of the
    # node selected by the lease.
    config = asyncio.run(driver.build_client_config(web, forced))
    assert config.payload["hostname"] == "node.example.net"
    assert config.payload["server"] == "node.example.net"
    items = asyncio.run(driver.client_config_items(web, forced))
    assert [item.payload["hostname"] for item in items] == ["node.example.net"]
    profile = asyncio.run(driver.describe_delivery(web, forced))
    assert profile.sections[0].artifacts[0].fields[0].value == "node.example.net"

    legacy = _account("1.alice.mtproto", "mtproto")
    asyncio.run(driver.create_account(legacy))
    legacy_config = asyncio.run(driver.build_client_config(legacy, forced))
    assert legacy_config.payload["server"] == "node.example.net"


def test_accounting_aggregates_listeners_and_restart_baseline(tmp_path):
    driver = _driver(tmp_path, two=True)
    account = _account()
    asyncio.run(driver.create_account(account))
    for tag, up, down in (("web-a", 100, 200), ("web-b", 30, 40)):
        backend = driver._mtg_backends[tag]
        backend.running = True
        backend.counters[account.account_id] = (up, down, 1)
        backend.stats_rows[account.account_id] = {
            "connected_ips": ["203.0.113.10"], "connections": 1,
        }
    first = asyncio.run(driver.get_usage([account.account_id]))[0]
    assert (first.uplink_bytes, first.downlink_bytes) == (130, 240)
    for backend in driver._mtg_backends.values():
        up, down, connections = backend.counters[account.account_id]
        backend.counters[account.account_id] = (up + 5, down + 7, connections)
    second = asyncio.run(driver.get_usage([account.account_id]))[0]
    assert (second.uplink_bytes, second.downlink_bytes) == (10, 14)
    snapshot = driver.usage_tracker_snapshot([account.account_id])

    # A fresh driver with the same cumulative counters must not bill them again.
    restarted = _driver(tmp_path, two=True)
    for tag, (up, down) in (("web-a", (105, 207)), ("web-b", (35, 47))):
        backend = restarted._mtg_backends[tag]
        backend.running = True
        backend.counters[account.account_id] = (up, down, 1)
    restarted.restore_usage_baselines(snapshot)
    third = asyncio.run(restarted.get_usage([account.account_id]))[0]
    assert (third.uplink_bytes, third.downlink_bytes) == (0, 0)

    sessions = asyncio.run(driver.get_online_devices([account.account_id]))
    assert len(sessions) == 1
    assert sessions[0].ip == "203.0.113.10"
    assert sessions[0].metadata["identity"] == "source_ip"


def test_offline_relay_uses_persisted_counters_without_zero_reset(tmp_path):
    driver = _driver(tmp_path)
    account = _account()
    asyncio.run(driver.create_account(account))
    backend = driver._mtg_backends["web-a"]
    backend.running = True
    backend.counters[account.account_id] = (100, 200, 0)
    first = asyncio.run(driver.get_usage([account.account_id]))[0]
    assert (first.uplink_bytes, first.downlink_bytes) == (100, 200)
    backend.running = False
    second = asyncio.run(driver.get_usage([account.account_id]))[0]
    assert (second.uplink_bytes, second.downlink_bytes) == (0, 0)
    backend.counters[account.account_id] = (110, 220, 0)
    third = asyncio.run(driver.get_usage([account.account_id]))[0]
    assert (third.uplink_bytes, third.downlink_bytes) == (10, 20)


def test_online_connection_fallback_does_not_invent_a_fingerprint(tmp_path):
    driver = _driver(tmp_path)
    account = _account()
    asyncio.run(driver.create_account(account))
    backend = driver._mtg_backends["web-a"]
    backend.running = True
    backend.counters[account.account_id] = (0, 0, 4)
    backend.stats_rows[account.account_id] = {"connections": 4, "connected_ips": []}
    sessions = asyncio.run(driver.get_online_devices([account.account_id]))
    assert len(sessions) == 1
    assert sessions[0].ip is None
    assert sessions[0].metadata["connections"] == 4
    assert sessions[0].metadata["identity"] == "connection_count"
    assert "stable_id" not in sessions[0].metadata


def test_legacy_missing_protocol_is_preserved_but_unknown_protocol_is_refused(tmp_path):
    legacy = {"tag": "old-mtproto", "listen": "0.0.0.0", "port": 8585}
    driver = MTProtoProxyDriver(
        settings={"work_dir": str(tmp_path), "inbounds": [legacy]},
        backend=fakes.FakeMtprotoBackend(str(tmp_path / "legacy")),
        mtg_backend_factory=FakeMtgBackend,
    )
    assert driver._inbounds() == [legacy]
    assert driver.validate_studio_document({"inbounds": [legacy]}) == []

    unknown = dict(legacy, protocol="shadowsocks")
    errors = driver.validate_studio_document({"inbounds": [unknown]})
    assert any("unsupported protocol" in error for error in errors)


def test_web_studio_validation_is_fail_closed(tmp_path):
    driver = _driver(tmp_path)
    base = {
        "tag": "web", "protocol": "webproxy", "listen": "0.0.0.0", "port": 443,
        "host": "web.example.com", "frontend": "cdn", "origin_port": 18080,
        "cover_dir": str(tmp_path / "cover"), "cdn": "custom",
        "trusted_proxies": ["127.0.0.0/8"],
    }
    errors = driver.validate_studio_document({
        "inbounds": [dict(base, trusted_proxies=[])]})
    assert any("trusted" in error for error in errors)
    direct = dict(base, frontend="direct", origin_port=443)
    errors = driver.validate_studio_document({"inbounds": [direct]})
    assert any("certificate" in error for error in errors)

    # mtg-proxy 2.6.0 requires exactly one cover source and deliberately
    # ships no starter/default cover page.
    missing_cover = dict(base, cover_dir=None)
    errors = driver.validate_studio_document({"inbounds": [missing_cover]})
    assert any("exactly one cover" in error for error in errors)
    conflicting_cover = dict(
        base, cover_upstream="http://127.0.0.1:8080")
    errors = driver.validate_studio_document({"inbounds": [conflicting_cover]})
    assert any("exactly one cover" in error for error in errors)
    upstream_only = dict(base, cover_dir=None,
                         cover_upstream="http://127.0.0.1:8080")
    assert driver.validate_studio_document({"inbounds": [upstream_only]}) == []
    assert driver.validate_studio_document({"inbounds": [base]}) == []

    custom_public = dict(base, port=8443)
    # The public WEB port is operator-editable; 443 is the default, not a
    # driver-enforced restriction.  The CDN origin remains independent.
    assert driver.validate_studio_document({"inbounds": [custom_public]}) == []
    # A stale CDN-only origin value is irrelevant to direct integrated TLS.
    direct = dict(base, frontend="direct", origin_port="not-a-port")
    errors = driver.validate_studio_document({"inbounds": [direct]})
    assert any("certificate" in error for error in errors)
    assert not any("invalid public port" in error or "invalid origin port" in error
                   for error in errors)
    normalized = driver.normalize_studio_document({"inbounds": [dict(direct)]})
    assert normalized["inbounds"][0]["origin_port"] == 443


def test_web_wizard_defaults_to_443_and_accepts_custom_public_port(tmp_path):
    from app.studio.service import ConfigStudioService, InboundSpec, InMemoryStudioStore
    from app.studio.wizard import blueprint_for

    driver = _driver(tmp_path)
    blueprint = blueprint_for("mtproto")
    web = next(item for item in blueprint["protocols"] if item["id"] == "webproxy")
    assert web["fixed_port"] is False

    store = InMemoryStudioStore()
    asyncio.run(store.save_document("mtproto", {"inbounds": []}))
    service = ConfigStudioService(store)
    settings = {
        "transport": "https", "security": "cdn", "host": "web.example.com",
        "origin_port": 18080, "cdn": "cloudflare", "lanes": 4,
        "cover_dir": str(tmp_path / "wizard-cover"),
    }
    spec = InboundSpec(
        tag="web-default", protocol="webproxy", listen="0.0.0.0", port=443,
        settings=settings,
    )
    result = asyncio.run(service.wizard_create(driver, spec))
    assert result.valid, result.errors
    stored = asyncio.run(store.get_document("mtproto"))["inbounds"]
    assert len(stored) == 1 and stored[0]["port"] == 443
    assert stored[0]["origin_port"] == 18080

    custom = spec.model_copy(update={
        "tag": "web-custom", "port": 8443,
        "settings": {**settings, "origin_port": 18081},
    })
    created = asyncio.run(service.wizard_create(driver, custom))
    assert created.valid, created.errors
    stored = asyncio.run(store.get_document("mtproto"))["inbounds"]
    assert len(stored) == 2
    assert {item["port"] for item in stored} == {443, 8443}

    no_cover = spec.model_copy(update={"tag": "web-no-cover", "settings": {
        key: value for key, value in settings.items() if key != "cover_dir"
    }})
    refused = asyncio.run(service.wizard_create(driver, no_cover))
    assert not refused.valid
    assert any("exactly one cover" in error for error in refused.errors)
    assert len(asyncio.run(store.get_document("mtproto"))["inbounds"]) == 2


def test_zero_web_listener_values_are_not_silently_defaulted(tmp_path):
    driver = _driver(tmp_path)
    base = {
        "tag": "web", "protocol": "webproxy", "listen": "0.0.0.0", "port": 443,
        "host": "web.example.com", "frontend": "cdn", "origin_port": 18080,
        "cover_dir": str(tmp_path / "cover"), "cdn": "custom",
        "trusted_proxies": ["127.0.0.0/8"], "lanes": 4,
    }
    document = driver.normalize_studio_document({"inbounds": [
        dict(base, port=0, origin_port=0, lanes=0),
    ]})
    inbound = document["inbounds"][0]
    assert (inbound["port"], inbound["origin_port"], inbound["lanes"]) == (0, 0, 0)
    errors = driver.validate_studio_document(document)
    assert any("invalid public port" in error for error in errors)
    assert any("invalid origin port" in error for error in errors)
    assert any("lanes must be in 1..8" in error for error in errors)


def test_web_only_status_does_not_scrape_an_offline_legacy_daemon(tmp_path):
    settings = _settings(tmp_path)
    settings["inbounds"] = [settings["inbounds"][1]]
    driver = MTProtoProxyDriver(
        settings=settings, backend=fakes.FakeMtprotoBackend(str(tmp_path)),
        mtg_backend_factory=FakeMtgBackend,
    )
    backend = driver._mtg_backends["web-a"]
    backend.running = True
    backend.counters["1.alice.webproxy"] = (0, 0, 2)

    def legacy_offline():
        from app.cores.exceptions import CoreError
        raise CoreError("legacy exporter must not be queried")

    driver._backend.fetch_prometheus_metrics = legacy_offline
    status = asyncio.run(driver.status())
    assert status.state.value == "running"
    assert status.health.value == "healthy"
