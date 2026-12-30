from __future__ import annotations

import base64
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi import HTTPException

from app.cores.drivers.mtproto.mtg_backend import (
    MtgProxyBackend,
    dd_secret,
    ee_secret,
    raw_secret_key,
)
from app.cores.exceptions import CoreError
from app.cores.types import UserAccount
from app.platform.admin_api import (
    CoreAdTagBody,
    _core_account_view,
    user_core_credential_adtag,
)
from app.studio.certs import certificate_covers_hostname
from app.platform.provisioning import _apply_mtproto_web_policy


KEY = bytes([0xFB, 0xFF, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
             0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D])
KEY_HEX = KEY.hex()
HOST = "web.example.com"


def _b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


@pytest.mark.parametrize("form", [
    KEY_HEX,
    "dd" + KEY_HEX,
    "ee" + KEY_HEX + HOST.encode("ascii").hex(),
    _b64(KEY),
    _b64(b"\xdd" + KEY),
    _b64(b"\xee" + KEY + HOST.encode("ascii")),
])
def test_every_mtg_secret_form_canonicalizes_to_the_same_key(form):
    assert raw_secret_key(form) == KEY_HEX


def test_secret_encoding_and_invalid_keys_are_fail_closed():
    assert dd_secret(KEY_HEX) == "dd" + KEY_HEX
    assert ee_secret(KEY_HEX, HOST) == "ee" + KEY_HEX + HOST.encode().hex()
    with pytest.raises(CoreError):
        raw_secret_key("00" * 16)
    with pytest.raises(CoreError):
        raw_secret_key("not-a-valid-secret")
    with pytest.raises(CoreError):
        raw_secret_key("!!!!" + _b64(KEY))
    with pytest.raises(CoreError):
        raw_secret_key(_b64(KEY) + "!!!!")


def _backend(tmp_path: Path, **overrides):
    inbound = {
        "tag": "web", "protocol": "webproxy", "listen": "127.0.0.1",
        "port": 443, "host": HOST, "frontend": "cdn", "origin_port": 18080,
        "cover_dir": str(tmp_path / "cover"), "cdn": "custom",
        "trusted_proxies": ["127.0.0.0/8"],
    }
    inbound.update(overrides)
    return MtgProxyBackend({"work_dir": str(tmp_path), "mtg_binary": "/does/not/matter"},
                           inbound, [])


def test_cdn_origin_defaults_to_http_8080_not_public_443(tmp_path):
    backend = _backend(tmp_path, origin_port=None)
    assert backend.origin_port == 8080
    text = backend.render_config()
    assert 'bind-to = "127.0.0.1:8080"' in text
    assert 'bind-to = "127.0.0.1:443"' not in text


def test_frozen_binary_uses_panel_bundle_without_path_or_system_install(
    tmp_path, monkeypatch,
):
    import app.cores.drivers.mtproto.mtg_backend as mtg_module

    backend = _backend(tmp_path)
    backend.settings.pop("mtg_binary")
    backend.settings.pop("executable_path", None)
    bundle = tmp_path / "native-bin"
    bundle.mkdir()
    bundled = bundle / "mtg-proxy"
    bundled.write_text("#!/bin/sh\n", encoding="utf-8")
    bundled.chmod(0o755)
    monkeypatch.setattr(
        mtg_module, "sys",
        SimpleNamespace(frozen=True, executable=str(bundle / "zagros")),
    )
    monkeypatch.setattr(mtg_module.shutil, "which", lambda _: None)
    assert backend.binary() == str(bundled)


def test_frozen_process_env_uses_original_host_libraries(tmp_path, monkeypatch):
    import app.cores.drivers.mtproto.mtg_backend as mtg_module

    backend = _backend(tmp_path)
    monkeypatch.setattr(mtg_module.sys, "frozen", True, raising=False)
    monkeypatch.setenv("LD_LIBRARY_PATH", "/frozen/lib")
    monkeypatch.setenv("LD_LIBRARY_PATH_ORIG", "/host/lib")
    env = backend._process_env()
    assert env["LD_LIBRARY_PATH"] == "/host/lib"
    assert "LD_LIBRARY_PATH_ORIG" not in env
    # Building the child environment must not mutate the panel's environment.
    assert mtg_module.os.environ["LD_LIBRARY_PATH"] == "/frozen/lib"

    monkeypatch.delenv("LD_LIBRARY_PATH_ORIG")
    assert "LD_LIBRARY_PATH" not in backend._process_env()


def test_check_and_version_use_the_sanitized_process_env(tmp_path, monkeypatch):
    import app.cores.drivers.mtproto.mtg_backend as mtg_module

    backend = _backend(tmp_path)
    monkeypatch.setattr(backend, "write_config", lambda: None)
    monkeypatch.setattr(backend, "binary", lambda: "/mtg-proxy")
    monkeypatch.setattr(mtg_module.sys, "frozen", True, raising=False)
    monkeypatch.setenv("LD_LIBRARY_PATH", "/frozen/lib")
    monkeypatch.setenv("LD_LIBRARY_PATH_ORIG", "/host/lib")
    calls = []

    def fake_run(argv, **kwargs):
        calls.append((argv, kwargs))
        return SimpleNamespace(returncode=0, stdout="mtg-proxy 2.6.0\n", stderr="")

    monkeypatch.setattr(mtg_module.subprocess, "run", fake_run)
    backend.check()
    assert backend.version() == "mtg-proxy 2.6.0"
    assert len(calls) == 2
    for _, kwargs in calls:
        assert kwargs["env"]["LD_LIBRARY_PATH"] == "/host/lib"
        assert "LD_LIBRARY_PATH_ORIG" not in kwargs["env"]


def test_start_passes_the_sanitized_environment_to_managed_process(tmp_path, monkeypatch):
    import app.cores.drivers.mtproto.mtg_backend as mtg_module

    backend = _backend(tmp_path)
    monkeypatch.setattr(backend, "is_running", lambda: False)
    monkeypatch.setattr(backend, "binary", lambda: "/mtg-proxy")
    monkeypatch.setattr(backend, "api_get", lambda _: {"ok": True})

    def fake_check():
        Path(backend.work_dir).mkdir(parents=True, exist_ok=True)

    monkeypatch.setattr(backend, "check", fake_check)
    monkeypatch.setattr(mtg_module.sys, "frozen", True, raising=False)
    monkeypatch.setenv("LD_LIBRARY_PATH", "/frozen/lib")
    monkeypatch.setenv("LD_LIBRARY_PATH_ORIG", "/host/lib")
    captured = {}

    class FakeProcess:
        pid = 4242
        is_running = True

        def start(self):
            pass

        def logs(self, tail):
            return []

    def fake_managed(argv, **kwargs):
        captured["argv"] = argv
        captured.update(kwargs)
        return FakeProcess()

    monkeypatch.setattr(mtg_module, "ManagedProcess", fake_managed)
    backend.start()
    assert captured["argv"] == ["/mtg-proxy", "run", backend.config_path]
    assert captured["cwd"] == backend.work_dir
    assert captured["env"]["LD_LIBRARY_PATH"] == "/host/lib"
    assert "LD_LIBRARY_PATH_ORIG" not in captured["env"]


def test_explicit_zero_ports_and_lanes_fail_closed(tmp_path):
    backend = _backend(tmp_path, port=0)
    with pytest.raises(CoreError, match="public port"):
        _ = backend.public_port
    with pytest.raises(CoreError, match="origin port"):
        _ = _backend(tmp_path / "origin", origin_port=0).origin_port
    with pytest.raises(CoreError, match="lanes"):
        _backend(tmp_path / "lanes", lanes=0).render_config()


def test_cover_requires_exactly_one_source_and_never_invents_a_default(tmp_path):
    with pytest.raises(CoreError, match="exactly one cover"):
        _backend(tmp_path / "missing", cover_dir=None).render_config()
    with pytest.raises(CoreError, match="exactly one cover"):
        _backend(tmp_path / "both", cover_upstream="http://127.0.0.1:8080").render_config()

    upstream = _backend(tmp_path / "upstream", cover_dir=None,
                        cover_upstream="http://127.0.0.1:8080")
    text = upstream.render_config()
    assert 'cover-upstream = "http://127.0.0.1:8080"' in text
    assert "cover-dir" not in text
    assert not (Path(upstream.work_dir) / "cover" / "index.html").exists()


def test_direct_renderer_uses_public_port_and_ignores_stale_cdn_origin(tmp_path):
    _, cert_pem, key_pem = _certificate()
    backend = _backend(
        tmp_path, frontend="direct", port=8443, origin_port=18080,
        certificate=cert_pem, certificate_key=key_pem,
    )
    # The low-level renderer and Studio validator both permit an operator-
    # selected public port; 443 is the default, while origin_port stays separate.
    assert backend.origin_port == 8443
    text = backend.render_config()
    assert 'bind-to = "127.0.0.1:8443"' in text
    assert "18080" not in text


def test_adopted_start_validates_before_hot_reload(tmp_path, monkeypatch):
    backend = _backend(tmp_path)
    events = []
    monkeypatch.setattr(backend, "is_running", lambda: True)
    monkeypatch.setattr(backend, "check", lambda: events.append("check"))
    monkeypatch.setattr(backend, "reload", lambda: events.append("reload"))
    monkeypatch.setattr(backend, "stop", lambda: events.append("stop"))
    backend.start()
    assert events == ["check", "reload"]


def test_adopted_validation_failure_preserves_the_existing_process(tmp_path, monkeypatch):
    backend = _backend(tmp_path)
    events = []
    monkeypatch.setattr(backend, "is_running", lambda: True)

    def reject_config():
        events.append("check")
        raise CoreError("invalid adopted config")

    monkeypatch.setattr(backend, "check", reject_config)
    monkeypatch.setattr(backend, "reload", lambda: events.append("reload"))
    monkeypatch.setattr(backend, "stop", lambda: events.append("stop"))
    with pytest.raises(CoreError, match="invalid adopted config"):
        backend.start()
    assert events == ["check"]


def test_normal_data_quota_does_not_create_a_competing_native_quota(tmp_path):
    backend = _backend(tmp_path)
    row = {"account_id": "1.alice.webproxy", "secret": KEY_HEX,
           "enabled": True, "data_limit_bytes": 1024 * 1024 * 1024}
    # Render with the policy-bearing row, not the empty-listener placeholder.
    backend.accounts = [row]
    text = backend.render_config()
    assert "quota =" not in text
    row["quota_bytes"] = 2048
    row["quota_reset"] = "daily"
    text = backend.render_config()
    assert 'quota = "2048"' in text
    assert 'quota-reset = "daily"' in text


def test_native_usage_file_is_read_without_inventing_live_identity(tmp_path):
    backend = _backend(tmp_path)
    work = Path(backend.work_dir)
    work.mkdir(parents=True)
    (work / "usage.json").write_text(json.dumps({
        "1.alice.webproxy": {
            "quota_used": 0, "period_start": 0,
            "bytes_in": 123, "bytes_out": 456,
            "total_connections": 9, "quota_cutoffs": 2,
            "last_seen_unix": 1_760_000_000,
        },
        "__global__": {"quota_used": 999, "period_start": 0},
        "broken": {"bytes_in": "not-a-number"},
    }))
    result = backend.persisted_accounting()
    row = next(item for item in result["accounts"] if item["name"] == "1.alice.webproxy")
    assert (row["bytes_in"], row["bytes_out"]) == (123, 456)
    assert row["active_connections"] == 0
    assert "ip" not in row and "connected_ips" not in row
    assert row["last_seen"].startswith("2025-10-09T")
    assert all(item["name"] != "__global__" for item in result["accounts"])


def _certificate(*, san: bool = True):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "cn.example.net")])
    now = datetime.now(timezone.utc)
    builder = (x509.CertificateBuilder()
               .subject_name(name).issuer_name(name)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(minutes=1))
               .not_valid_after(now + timedelta(days=30)))
    if san:
        builder = builder.add_extension(x509.SubjectAlternativeName([
            x509.DNSName("web.example.com"),
            x509.DNSName("*.example.org"),
            x509.IPAddress(__import__("ipaddress").ip_address("192.0.2.10")),
        ]), critical=False)
    cert = builder.sign(key, hashes.SHA256())
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    key_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()).decode()
    return cert, cert_pem, key_pem


def test_certificate_hostname_uses_san_wildcards_and_ip_rules():
    cert, _, _ = _certificate()
    assert certificate_covers_hostname(cert, "web.example.com")
    assert not certificate_covers_hostname(cert, "deep.web.example.com")
    assert certificate_covers_hostname(cert, "a.example.org")
    assert not certificate_covers_hostname(cert, "a.b.example.org")
    assert certificate_covers_hostname(cert, "192.0.2.10")
    assert not certificate_covers_hostname(cert, "cn.example.net")


def test_direct_web_rejects_a_certificate_for_another_hostname(tmp_path):
    _, cert_pem, key_pem = _certificate()
    matching = _backend(tmp_path, frontend="direct", origin_port=443,
                        certificate=cert_pem, certificate_key=key_pem)
    assert "tls-cert" in matching.render_config()
    mismatch = _backend(tmp_path / "mismatch", frontend="direct", origin_port=443,
                        host="other.example.com", certificate=cert_pem,
                        certificate_key=key_pem)
    with pytest.raises(CoreError, match="does not cover"):
        mismatch.render_config()


def _runtime(entry):
    driver = SimpleNamespace(settings={"inbounds": [{
        "tag": "web", "protocol": "webproxy", "host": HOST,
    }], "advertise_host": "fallback.example.com"})
    users = SimpleNamespace(
        get_user_by_username=lambda username: SimpleNamespace(id=1),
        accounts_of=lambda user_id: [entry],
    )
    return SimpleNamespace(core_manager=SimpleNamespace(get=lambda core_id: driver),
                           users=users)


def test_admin_web_credentials_use_dd_hostname_and_telegram_link():
    entry = {
        "core_id": "mtproto", "account_id": "1.alice.webproxy",
        "protocol": "webproxy", "enabled": True,
        "settings": {"secret": KEY_HEX, "inbound_tags": ["web"]},
    }
    view = _core_account_view(entry, _runtime(entry))
    assert view["credentials"]["secret"] == "dd" + KEY_HEX
    assert view["credentials"]["hostname"] == HOST
    assert view["credentials"]["tg_url"] == (
        f"tg://webproxy?secret=dd{KEY_HEX}&server={HOST}")


def test_admin_never_falls_back_to_a_bare_invalid_web_secret():
    entry = {
        "core_id": "mtproto", "account_id": "1.alice.webproxy",
        "protocol": "webproxy", "enabled": True, "settings": {"secret": "invalid"},
    }
    view = _core_account_view(entry, _runtime(entry))
    assert "secret" not in view["credentials"]
    assert "tg_url" not in view["credentials"]


@pytest.mark.parametrize("protocol", ["web-proxy", "web_proxy"])
def test_admin_alias_web_accounts_use_the_same_fail_closed_contract(protocol):
    entry = {
        "core_id": "mtproto", "account_id": "1.alice.webproxy",
        "protocol": protocol, "enabled": True,
        "settings": {"secret": KEY_HEX, "ad_tag": "a" * 32},
    }
    view = _core_account_view(entry, _runtime(entry))
    assert view["credentials"]["secret"] == "dd" + KEY_HEX
    assert "ad_tag" not in view["credentials"]
    assert view["credentials"]["hostname"] == HOST


@pytest.mark.parametrize("protocol", ["web-proxy", "web_proxy"])
def test_policy_hydration_recognizes_legacy_web_aliases(protocol):
    account = UserAccount(
        user_id=1, username="alice", account_id="1.alice.webproxy",
        protocol=protocol, settings={},
    )
    owner = SimpleNamespace(
        expire_at=datetime(2027, 1, 1, tzinfo=timezone.utc),
        data_limit_bytes=1024, ip_limit=2, device_limit=3,
        download_limit_mbps=10, upload_limit_mbps=5,
    )
    _apply_mtproto_web_policy(owner, account)
    assert account.settings["ip_limit"] == 2
    assert account.settings["download_limit_mbps"] == 10
    assert account.data_limit_bytes == 1024


@pytest.mark.parametrize("protocol", ["webproxy", "web-proxy", "web_proxy"])
def test_admin_rejects_ad_tag_changes_for_web_accounts(protocol):
    entry = {
        "core_id": "mtproto", "account_id": "1.alice.webproxy",
        "protocol": protocol, "enabled": True, "settings": {"secret": KEY_HEX},
    }
    body = CoreAdTagBody(core_id="mtproto", account_id=entry["account_id"],
                         ad_tag="a" * 32)
    with pytest.raises(HTTPException) as caught:
        import asyncio
        asyncio.run(user_core_credential_adtag("alice", body, _runtime(entry)))
    assert caught.value.status_code == 422


def test_cover_directory_is_provisioned_without_inventing_site_content(tmp_path):
    backend = _backend(tmp_path / "provisioned")
    backend.render_config()
    cover = Path(backend.inbound["cover_dir"])
    assert cover.is_dir()
    # Provisioning is not a default website: an operator supplies the content.
    assert not (cover / "index.html").exists()


def test_cover_directory_rejects_a_file_instead_of_replacing_it(tmp_path):
    cover = tmp_path / "not-a-directory"
    cover.write_text("do not replace", encoding="utf-8")
    backend = _backend(tmp_path, cover_dir=str(cover))
    with pytest.raises(CoreError, match="not a directory"):
        backend.render_config()
    assert cover.read_text(encoding="utf-8") == "do not replace"


def test_check_uses_web_relay_integrated_material_validation(tmp_path, monkeypatch):
    import app.cores.drivers.mtproto.mtg_backend as mtg_module

    backend = _backend(tmp_path)
    monkeypatch.setattr(backend, "write_config", lambda: None)
    monkeypatch.setattr(backend, "binary", lambda: "/mtg-proxy")
    calls = []

    def fake_run(argv, **kwargs):
        calls.append(argv)
        return SimpleNamespace(returncode=0, stdout="ok", stderr="")

    monkeypatch.setattr(mtg_module.subprocess, "run", fake_run)
    backend.check()
    assert calls == [[
        "/mtg-proxy", "web-relay", backend.config_path, "--check",
    ]]
