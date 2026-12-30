from __future__ import annotations

import pytest

from app.cores.drivers.singbox.driver import SingBoxDriver
from app.cores.drivers.xray.driver import XrayDriver
from app.cores.outbounds.model import Outbound, OutboundKind
from app.cores.outbounds.profile_schema import outbound_schemas
from app.cores.shadowsocks import (
    SINGBOX_SS_ACCOUNT_METHODS,
    SINGBOX_SS_OUTBOUND_METHODS,
    XRAY_SS_ACCOUNT_METHODS,
    XRAY_SS_OUTBOUND_METHODS,
    valid_ss_outbound_method,
)


def _outbound(method: str, core: str) -> Outbound:
    return Outbound(
        name="ss-mode", kind=OutboundKind.SHADOWSOCKS,
        settings={
            "server": "192.0.2.10", "server_port": 8388,
            "method": method, "password": "secret", "policy_core": core,
        },
    )


def test_xray_shadowsocks_outbound_uses_flat_current_settings():
    driver = XrayDriver(settings={}, backend=object())
    native, gap = driver._outbound_to_native(_outbound("aes-256-gcm", "xray"))
    assert gap is None
    assert native["settings"] == {
        "address": "192.0.2.10", "port": 8388,
        "method": "aes-256-gcm", "password": "secret",
    }
    assert "servers" not in native["settings"]


def test_xray_outbound_alias_is_normalized_but_account_matrix_stays_narrow():
    driver = XrayDriver(settings={}, backend=object())
    native, gap = driver._outbound_to_native(_outbound("chacha20-poly1305", "xray"))
    assert gap is None
    assert native["settings"]["method"] == "chacha20-ietf-poly1305"
    assert "chacha20-poly1305" not in XRAY_SS_ACCOUNT_METHODS
    assert "2022-blake3-aes-128-gcm" in XRAY_SS_ACCOUNT_METHODS
    assert "2022-blake3-aes-256-gcm" in XRAY_SS_ACCOUNT_METHODS
    assert "2022-blake3-chacha20-poly1305" not in XRAY_SS_ACCOUNT_METHODS


def test_singbox_outbound_matrix_is_not_the_multi_user_account_matrix():
    assert "aes-192-gcm" in SINGBOX_SS_ACCOUNT_METHODS
    assert "aes-192-gcm" in SINGBOX_SS_OUTBOUND_METHODS
    assert "aes-128-cfb" in SINGBOX_SS_OUTBOUND_METHODS
    assert "aes-128-cfb" not in SINGBOX_SS_ACCOUNT_METHODS
    assert "2022-blake3-chacha20-poly1305" in SINGBOX_SS_OUTBOUND_METHODS
    assert "2022-blake3-chacha20-poly1305" not in SINGBOX_SS_ACCOUNT_METHODS
    assert "none" in SINGBOX_SS_OUTBOUND_METHODS
    assert "none" not in SINGBOX_SS_ACCOUNT_METHODS
    assert "chacha20-poly1305" not in SINGBOX_SS_OUTBOUND_METHODS


def test_outbound_schema_exposes_per_core_choices_and_defaults():
    schema = outbound_schemas()["shadowsocks"]
    method = schema["properties"]["method"]
    assert method["default"] == "aes-256-gcm"
    assert method["x-core-options"]["xray"] == [
        method for method in method["x-core-options"]["xray"]
        if method in XRAY_SS_OUTBOUND_METHODS
    ]
    assert "aes-192-gcm" not in method["x-core-options"]["xray"]
    assert "aes-192-gcm" in method["x-core-options"]["sing-box"]
    assert "aes-128-cfb" in method["x-core-options"]["sing-box"]
    assert "aes-128-cfb" not in method["x-core-options"]["xray"]


def test_explicit_core_rejects_a_cipher_that_engine_does_not_support():
    with pytest.raises(ValueError, match="not supported"):
        _outbound("aes-192-gcm", "xray")
    with pytest.raises(ValueError, match="not supported"):
        _outbound("chacha20-poly1305", "sing-box")
    assert valid_ss_outbound_method("sing-box", "aes-128-cfb")
    assert not valid_ss_outbound_method("xray", "aes-128-cfb")


def test_singbox_driver_reports_unsupported_outbound_instead_of_emitting_it():
    driver = SingBoxDriver(settings={}, backend=object(), stats=object())
    # Bypass the model's early validation to pin the driver's own fail-closed
    # deployment boundary as well.
    outbound = Outbound.model_construct(
        name="ss-mode", kind=OutboundKind.SHADOWSOCKS,
        settings={
            "server": "192.0.2.10", "server_port": 8388,
            "method": "aes-192-gcm", "password": "secret",
        },
    )
    # aes-192-gcm is valid for sing-box; use the Xray-only restriction in the
    # Xray driver for the negative path and verify sing-box accepts this one.
    native, gap = driver._outbound_to_native(outbound)
    assert gap is None and native["method"] == "aes-192-gcm"

    outbound.settings["method"] = "chacha20-poly1305"
    native, gap = driver._outbound_to_native(outbound)
    assert native is None and gap is not None
    assert "does not support" in gap.reason
