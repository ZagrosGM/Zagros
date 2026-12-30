from __future__ import annotations

import base64
import hashlib
import sys

import pytest

from app.cores.drivers.xray.backend import LegacyXrayBackend
from app.cores.shadowsocks import (
    SS2022_BOOTSTRAP_EMAIL,
    ensure_ss2022_multi_user,
    is_ss2022_method,
    normalize_ss2022_user_key,
    ss2022_inbound_credentials,
    validate_ss2022_server_key,
)
from app.cores.types import UserAccount
from app.xray.config import XRayConfig
from xray_api.proto.proxy.shadowsocks_2022 import config_pb2 as ss2022_pb2
from xray_api.types.account import Shadowsocks2022Account, ShadowsocksAccount


METHOD = "2022-blake3-aes-128-gcm"
IPSK = base64.b64encode(b"i" * 16).decode("ascii")
SECRET = "legacy-token"
UPSK = base64.b64encode(hashlib.sha256(SECRET.encode()).digest()[:16]).decode("ascii")


def test_ss2022_account_uses_key_only_typed_message():
    account = Shadowsocks2022Account(email="1.alice", key=UPSK, method=METHOD)
    message = account.message
    assert message.type == "xray.proxy.shadowsocks_2022.Account"
    decoded = ss2022_pb2.Account.FromString(message.value)
    assert decoded.key == UPSK
    assert len(base64.b64decode(decoded.key)) == 16
    with pytest.raises(ValueError):
        ShadowsocksAccount(email="1.alice", password="pw", method=METHOD)


def test_bootstrap_is_stable_and_account_validation_rejects_bad_keys():
    inbound = {"settings": {"method": METHOD, "password": IPSK, "clients": []}}
    assert ensure_ss2022_multi_user(inbound) is True
    first = inbound["settings"]["clients"][0]
    assert first["email"] == SS2022_BOOTSTRAP_EMAIL
    assert ensure_ss2022_multi_user(inbound) is True
    assert inbound["settings"]["clients"] == [first]
    with pytest.raises(ValueError, match="exact byte length"):
        Shadowsocks2022Account(email="bad", key="short", method=METHOD)
    with pytest.raises(ValueError, match="AES methods only"):
        Shadowsocks2022Account(
            email="bad", key=base64.b64encode(b"u" * 32).decode(), method="2022-blake3-chacha20-poly1305"
        )
    with pytest.raises(ValueError, match="classic Xray account"):
        ShadowsocksAccount(email="bad", password="pw", method="aes-192-gcm")


def test_ss2022_key_derivation_and_delivery_are_deterministic():
    assert normalize_ss2022_user_key(SECRET, METHOD) == UPSK
    assert normalize_ss2022_user_key(SECRET, METHOD) == UPSK
    inbound = {"method": METHOD, "password": IPSK, "ss2022_multi_user": True}
    assert ss2022_inbound_credentials(inbound, {"method": "aes-128-gcm", "password": SECRET}) == (
        METHOD, f"{IPSK}:{UPSK}"
    )
    # Native single-user SS-2022 uses its one key, not a duplicated iPSK:uPSK.
    single = {"method": METHOD, "password": IPSK, "ss2022_multi_user": False}
    assert ss2022_inbound_credentials(single, {"password": SECRET}) == (METHOD, IPSK)
    classic = {"method": "aes-128-gcm", "password": "listener-secret"}
    assert ss2022_inbound_credentials(classic, {"method": "aes-256-gcm", "password": SECRET}) == (
        "aes-256-gcm", SECRET
    )
    with pytest.raises(ValueError, match="16-byte"):
        validate_ss2022_server_key("short", METHOD)
    assert is_ss2022_method(METHOD)


class _Row:
    def __init__(self):
        self.id = 7
        self.username = "alice"
        self.type = "shadowsocks"
        self.settings = {"method": "aes-128-gcm", "password": SECRET}
        self.excluded_inbound_tags = None


class _Query:
    def __init__(self, rows): self.rows = rows
    def join(self, *args, **kwargs): return self
    def outerjoin(self, *args, **kwargs): return self
    def filter(self, *args, **kwargs): return self
    def group_by(self, *args, **kwargs): return self
    def all(self): return list(self.rows)


class _Session:
    def __init__(self, rows): self.rows = rows
    def __enter__(self): return self
    def __exit__(self, *args): return False
    def get_bind(self): return None
    def query(self, *args, **kwargs): return _Query(self.rows)


def test_restart_injection_uses_listener_method_and_derives_upsk(tmp_path, monkeypatch):
    module = sys.modules["app.xray.config"]
    monkeypatch.setattr(module, "GetDB", lambda: _Session([_Row()]))
    monkeypatch.setenv("ZAGROS_XRAY_MANAGED_STATE", str(tmp_path / "managed.json"))
    document = {
        "inbounds": [{
            "tag": "ss2022", "protocol": "shadowsocks", "port": 8388,
            "settings": {"method": METHOD, "password": IPSK, "clients": []},
            "streamSettings": {"network": "tcp", "security": "none"},
        }],
        "outbounds": [{"protocol": "freedom", "tag": "DIRECT"}],
    }
    config = XRayConfig(document)
    assert config.inbounds_by_tag["ss2022"]["method"] == METHOD
    assert config.inbounds_by_tag["ss2022"]["password"] == IPSK
    assert config.inbounds_by_tag["ss2022"]["ss2022_multi_user"] is True
    rebuilt = config.include_db_users()
    clients = rebuilt.get_inbound("ss2022")["settings"]["clients"]
    assert len(clients) == 2
    bootstrap = next(row for row in clients if row["email"] == SS2022_BOOTSTRAP_EMAIL)
    assert bootstrap["method"] == ""
    assert len(base64.b64decode(bootstrap["password"])) == 16
    real = next(row for row in clients if row["email"] == "7.alice")
    assert real["method"] == ""
    assert real["password"] == UPSK


def test_native_single_user_keeps_ipsk_and_does_not_inject_db_users(tmp_path, monkeypatch):
    module = sys.modules["app.xray.config"]
    monkeypatch.setattr(module, "GetDB", lambda: _Session([_Row()]))
    monkeypatch.setenv("ZAGROS_XRAY_MANAGED_STATE", str(tmp_path / "managed.json"))
    document = {
        "inbounds": [{
            "tag": "ss-single", "protocol": "shadowsocks", "port": 8388,
            "settings": {"method": METHOD, "password": IPSK},
            "streamSettings": {"network": "tcp", "security": "none"},
        }],
        "outbounds": [{"protocol": "freedom", "tag": "DIRECT"}],
    }
    config = XRayConfig(document)
    assert config.inbounds_by_tag["ss-single"]["ss2022_multi_user"] is False
    assert ss2022_inbound_credentials(
        config.inbounds_by_tag["ss-single"], {"password": SECRET}
    ) == (METHOD, IPSK)
    rebuilt = config.include_db_users()
    native_settings = rebuilt.get_inbound("ss-single")["settings"]
    assert "clients" not in native_settings
    # A second parse of the native document must not turn the absent list
    # into an explicit multi-user list or create a bootstrap account.
    reparsed = XRayConfig({
        "inbounds": [{
            "tag": "ss-single", "protocol": "shadowsocks", "port": 8388,
            "settings": native_settings,
            "streamSettings": {"network": "tcp", "security": "none"},
        }],
        "outbounds": [{"protocol": "freedom", "tag": "DIRECT"}],
    })
    assert "clients" not in reparsed.get_inbound("ss-single")["settings"]
    assert reparsed.inbounds_by_tag["ss-single"]["ss2022_multi_user"] is False


class _Api:
    def __init__(self): self.users = []
    def add_inbound_user(self, *, tag, user, timeout=None): self.users.append((tag, user))


class _Config:
    def __init__(self):
        self.inbounds_by_tag = {
            "ss2022": {"method": METHOD, "password": IPSK, "ss2022_multi_user": True}
        }
    def get_inbound(self, tag):
        return {"settings": {"method": METHOD, "password": IPSK, "clients": []}}


class _Mod:
    def __init__(self):
        self.config = _Config()
        self.api = _Api()
        self.exc = type("Exceptions", (), {
            "EmailExistsError": type("EmailExistsError", (Exception,), {}),
            "ConnectionError": type("ConnectionError", (Exception,), {}),
        })


def test_live_grpc_backend_selects_ss2022_account():
    mod = _Mod()
    backend = LegacyXrayBackend(settings={})
    backend._mod = mod
    backend.add_user("ss2022", "shadowsocks", "7.alice", {
        "method": "", "password": UPSK,
    })
    tag, account = mod.api.users[0]
    assert tag == "ss2022"
    assert isinstance(account, Shadowsocks2022Account)
    assert account.message.type == "xray.proxy.shadowsocks_2022.Account"
    assert ss2022_pb2.Account.FromString(account.message.value).key == UPSK


def test_standalone_catalog_preserves_ss2022_listener_mode(tmp_path):
    from app.cores.drivers.xray.standalone import StandaloneXrayBackend

    backend = StandaloneXrayBackend({
        "executable_path": str(tmp_path / "xray"),
        "assets_path": str(tmp_path / "assets"),
        "config_path": str(tmp_path / "xray.json"),
    })
    backend.apply_config_document({
        "inbounds": [
            {
                "tag": "native", "protocol": "shadowsocks", "port": 8388,
                "settings": {"method": METHOD, "password": IPSK},
                "streamSettings": {"network": "tcp", "security": "none"},
            },
            {
                "tag": "managed", "protocol": "shadowsocks", "port": 8389,
                "settings": {"method": METHOD, "password": IPSK, "clients": []},
                "streamSettings": {"network": "tcp", "security": "none"},
            },
        ],
        "outbounds": [{"protocol": "freedom", "tag": "DIRECT"}],
    })
    inbounds = backend.inbounds()
    assert inbounds["native"]["method"] == METHOD
    assert inbounds["native"]["password"] == IPSK
    assert inbounds["native"]["ss2022_multi_user"] is False
    assert inbounds["managed"]["ss2022_multi_user"] is True
    assert "clients" not in backend._read()["inbounds"][0]["settings"]


def test_legacy_share_link_uses_sip022_password():
    from app.subscription.v2ray import V2rayShareLink

    conf = V2rayShareLink()
    inbound = {
        "tag": "ss2022", "protocol": "shadowsocks", "network": "tcp",
        "path": "", "port": 8388, "method": METHOD, "password": IPSK,
        "ss2022_multi_user": True, "tls": "none", "sni": [], "host": [],
    }
    conf.add("alice", "vpn.example.com", inbound, {"method": "aes-128-gcm", "password": SECRET})
    link = conf.links[0]
    userinfo = link.split("ss://", 1)[1].split("@", 1)[0]
    decoded = base64.b64decode(userinfo).decode()
    assert decoded == f"{METHOD}:{IPSK}:{UPSK}"
    assert SS2022_BOOTSTRAP_EMAIL not in link
