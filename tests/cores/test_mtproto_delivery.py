from __future__ import annotations

import asyncio
import contextlib
import io
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

from app.cores.delivery import ArtifactKind
from app.cores.drivers.mtproto.driver import MTProtoProxyDriver
from app.cores.types import UserAccount
from app.platform.admin_api import _core_account_view
from tests.cores import fakes


RAW_SECRET = "0123456789abcdef0123456789abcdef"


def _driver(tmp_path, *, modes=None, second_inbound=False):
    inbounds = [{
        "tag": "mtproto", "protocol": "mtproto", "listen": "0.0.0.0", "port": 8585,
    }]
    if second_inbound:
        inbounds.append({
            "tag": "mtproto-second", "protocol": "mtproto", "listen": "0.0.0.0", "port": 8586,
        })
    backend = fakes.FakeMtprotoBackend(str(tmp_path))
    if modes is not None:
        backend._client_modes = lambda _inbounds: (modes, "fake.example.com")
    return MTProtoProxyDriver(
        settings={
            "work_dir": str(tmp_path), "advertise_host": "proxy.example.test",
            "inbounds": inbounds,
        },
        backend=backend,
    )


def _account(**settings):
    values = {"secret": RAW_SECRET, "ad_tag": "a" * 32}
    values.update(settings)
    return UserAccount(
        user_id=1, username="alice", account_id="1.alice", protocol="mtproto",
        enabled=True, settings=values,
    )


def _links(profile):
    return [
        artifact
        for section in profile.sections
        for artifact in section.artifacts
        if artifact.kind is ArtifactKind.LINK
    ]


def test_legacy_delivery_contains_mode_correct_telegram_links(tmp_path):
    driver = _driver(
        tmp_path,
        modes={"classic": True, "secure": True, "tls": True},
    )
    account = _account()
    asyncio.run(driver.create_account(account))

    config = asyncio.run(driver.build_client_config(account))
    assert config.inbound_tag == "mtproto"
    assert config.payload["tg_url"].startswith("tg://proxy?")
    assert [item["mode"] for item in config.payload["tg_links"]] == [
        "classic", "secure", "fake-TLS",
    ]
    by_mode = {item["mode"]: item["url"] for item in config.payload["tg_links"]}
    assert parse_qs(urlsplit(by_mode["classic"]).query)["secret"] == [RAW_SECRET]
    assert parse_qs(urlsplit(by_mode["secure"]).query)["secret"] == ["dd" + RAW_SECRET]
    assert parse_qs(urlsplit(by_mode["fake-TLS"]).query)["secret"] == [
        "ee" + RAW_SECRET + b"fake.example.com".hex(),
    ]
    for url in by_mode.values():
        query = parse_qs(urlsplit(url).query)
        assert query["server"] == ["proxy.example.test"]
        assert query["port"] == ["8585"]

    profile = asyncio.run(driver.describe_delivery(account))
    profile.validate_shape()
    links = _links(profile)
    assert [item.content for item in links] == list(by_mode.values())
    fields = profile.sections[0].artifacts[0].fields
    assert "tg_url" not in {field.key for field in fields}
    assert "tg_links" not in {field.key for field in fields}


def test_legacy_delivery_honors_secure_and_fake_tls_only_modes(tmp_path):
    secure_driver = _driver(
        tmp_path / "secure",
        modes={"classic": False, "secure": True, "tls": False},
    )
    secure_account = _account()
    asyncio.run(secure_driver.create_account(secure_account))
    secure_config = asyncio.run(secure_driver.build_client_config(secure_account))
    assert [item["mode"] for item in secure_config.payload["tg_links"]] == ["secure"]
    assert parse_qs(urlsplit(secure_config.payload["tg_url"]).query)["secret"] == [
        "dd" + RAW_SECRET,
    ]

    tls_driver = _driver(
        tmp_path / "tls",
        modes={"classic": False, "secure": False, "tls": True},
    )
    tls_account = _account()
    asyncio.run(tls_driver.create_account(tls_account))
    tls_config = asyncio.run(tls_driver.build_client_config(tls_account))
    assert [item["mode"] for item in tls_config.payload["tg_links"]] == ["fake-TLS"]
    assert parse_qs(urlsplit(tls_config.payload["tg_url"]).query)["secret"] == [
        "ee" + RAW_SECRET + b"fake.example.com".hex(),
    ]


def test_legacy_link_uses_selected_inbound_and_forced_public_host(tmp_path):
    from app.cores.delivery import DeliveryContext

    driver = _driver(tmp_path, second_inbound=True)
    account = _account(inbound_tags=["mtproto-second"])
    asyncio.run(driver.create_account(account))
    context = DeliveryContext(public_host="node.example.net", force_public_host=True)
    config = asyncio.run(driver.build_client_config(account, context))
    assert config.inbound_tag == "mtproto-second"
    assert config.payload["port"] == 8586
    query = parse_qs(urlsplit(config.payload["tg_url"]).query)
    assert query["server"] == ["node.example.net"]
    assert query["port"] == ["8586"]


def test_admin_legacy_credentials_use_the_same_telegram_link(tmp_path):
    driver = _driver(
        tmp_path,
        modes={"classic": False, "secure": True, "tls": False},
    )
    entry = {
        "core_id": "mtproto", "account_id": "1.alice", "protocol": "mtproto",
        "enabled": True, "settings": {"secret": RAW_SECRET, "ad_tag": "a" * 32},
    }
    runtime = SimpleNamespace(
        core_manager=SimpleNamespace(get=lambda _core_id: driver),
    )
    view = _core_account_view(entry, runtime)
    assert view["credentials"]["tg_url"].startswith("tg://proxy?")
    assert parse_qs(urlsplit(view["credentials"]["tg_url"]).query)["secret"] == [
        "dd" + RAW_SECRET,
    ]
    assert view["credentials"]["tg_links"][0]["mode"] == "secure"


def test_vendored_info_prints_no_secret_or_telegram_link(tmp_path):
    from app.cores.drivers.mtproto.vendor import mtprotoproxy as daemon

    values = {
        "PORT": 8585,
        "USERS": {"alice": RAW_SECRET},
        "MY_DOMAIN": "proxy.example.test",
        "MODES": {"classic": True, "secure": True, "tls": True},
        "TLS_DOMAIN": "fake.example.com",
    }
    daemon.config = type("Config", (dict,), values)(values)
    daemon.my_ip_info = {"ipv4": None, "ipv6": None}
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        daemon.print_tg_info()
    output = stdout.getvalue() + stderr.getvalue()
    assert RAW_SECRET not in output
    assert "tg://proxy" not in output
    # Link construction for the optional metrics contract is retained even
    # though the credential-bearing links are no longer written to logs.
    assert len(daemon.proxy_links) == 3


def test_vendored_default_secret_warning_does_not_echo_secret(tmp_path):
    from app.cores.drivers.mtproto.vendor import mtprotoproxy as daemon

    default_secret = "0" * 32
    values = {
        "PORT": 8585,
        "USERS": {"alice": default_secret},
        "MY_DOMAIN": "proxy.example.test",
        "MODES": {"classic": True, "secure": False, "tls": False},
        "TLS_DOMAIN": "fake.example.com",
    }
    daemon.config = type("Config", (dict,), values)(values)
    daemon.my_ip_info = {"ipv4": None, "ipv6": None}
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        daemon.print_tg_info()
    output = stdout.getvalue() + stderr.getvalue()
    assert default_secret not in output
    assert "random secret" not in output
