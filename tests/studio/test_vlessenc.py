"""VLESS-native encryption (vlessenc) + XHTTP wizard/link contracts.

Every rule pinned here was verified against the real xray binaries
(26.11.9 and 26.3.27, ``xray run -test``):
  * inbound ``settings.decryption`` is required (``none`` default);
  * per-client ``encryption`` is refused by the binary — the client mirror
    lives at the settings top level (3x-ui shape, tolerated rc0);
  * ``settings.flow`` only accepts ``xtls-rprx-vision``;
  * ``testseed`` is exactly 4 positive ints;
  * xhttp knob validation mirrors ``SplitHTTPConfig.Build()``;
  * link shape follows 3x-ui's golden fixtures (top-level path/host/mode +
    flat ``x_padding_bytes`` + compact JSON ``extra``).

Run: pytest tests/studio/test_vlessenc.py -q
"""
from __future__ import annotations

import json
import sys
import types as _types
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[2]
if "app" not in sys.modules:
    _pkg = _types.ModuleType("app")
    _pkg.__path__ = [str(ROOT / "app")]
    sys.modules["app"] = _pkg

import pytest  # noqa: E402


# --------------------------------------------------------------------- #
# key material module
# --------------------------------------------------------------------- #

def test_generate_pair_x25519_roundtrips_through_validation():
    from app.studio import vlessenc

    pair = vlessenc.generate_pair("x25519")
    assert pair["decryption"].startswith("mlkem768x25519plus.native.600s.")
    assert pair["encryption"].startswith("mlkem768x25519plus.native.0rtt.")
    assert vlessenc.validate_inbound(pair["decryption"]) == pair["decryption"]
    assert vlessenc.validate_client(pair["encryption"]) == pair["encryption"]
    # the client mirror is the PUBLIC derivation of the server key
    assert vlessenc.client_decryption_to_encryption(
        pair["decryption"]) == pair["encryption"]
    assert vlessenc.is_enabled({"decryption": pair["decryption"]})
    assert not vlessenc.is_enabled({"decryption": "none"})


def test_generate_pair_mlkem768_is_a_real_post_quantum_pair():
    from app.studio import vlessenc

    pair = vlessenc.generate_pair("mlkem768")
    dec_key = pair["decryption"].rsplit(".", 1)[1]
    enc_key = pair["encryption"].rsplit(".", 1)[1]
    # 64-byte seed -> 1184-byte encapsulation key (b64url unpadded)
    assert len(vlessenc._b64url_decode(dec_key)) == 64
    assert len(vlessenc._b64url_decode(enc_key)) == 1184
    assert vlessenc.client_decryption_to_encryption(
        pair["decryption"]) == pair["encryption"]


def test_validate_inbound_accepts_xray_grammar_and_rejects_junk():
    from app.studio import vlessenc

    assert vlessenc.validate_inbound(None) == "none"
    assert vlessenc.validate_inbound("") == "none"
    assert vlessenc.validate_inbound("none") == "none"
    pair = vlessenc.generate_pair("x25519", mode="xorpub", seconds="30-600")
    assert pair["decryption"].startswith("mlkem768x25519plus.xorpub.30-600s.")
    with pytest.raises(vlessenc.VlessEncryptionError):
        vlessenc.validate_inbound("mlkem768x25519plus.bogus.600s.AAAA")
    with pytest.raises(vlessenc.VlessEncryptionError):
        vlessenc.validate_inbound("notencrypted")
    with pytest.raises(vlessenc.VlessEncryptionError):
        vlessenc.validate_inbound("mlkem768x25519plus.native.0s.AAAA")


def test_client_encryption_needs_rtt_and_public_lengths():
    from app.studio import vlessenc

    assert vlessenc.validate_client("none") == "none"
    assert vlessenc.validate_client("") == ""
    with pytest.raises(vlessenc.VlessEncryptionError):
        vlessenc.validate_client("mlkem768x25519plus.native.600s.AAAA")
    # 32-byte x25519 private is NOT a valid client key (must be 32B/1184B public)
    pair = vlessenc.generate_pair("x25519")
    assert vlessenc.validate_client(pair["encryption"]) == pair["encryption"]


# --------------------------------------------------------------------- #
# driver: VLESS protocol settings
# --------------------------------------------------------------------- #

def _xray(tmp_path):
    from app.cores.drivers.xray.driver import XrayDriver

    return XrayDriver(settings={"cert_dir": str(tmp_path / "certs")})


def _xr(driver, **entry):
    base = {"tag": "t1", "listen": "0.0.0.0", "port": 1443,
            "protocol": "vless", "transport": "tcp", "security": "none"}
    base.update(entry)
    return driver._studio_entry_to_native(base)


def _xr_merged(driver, *parts):
    """Translate from several dicts (later keys win) — no kwargs conflicts."""
    merged = {}
    for part in parts:
        merged.update(part)
    return _xr(driver, **merged)


def test_wizard_vless_defaults_to_decryption_none_and_encryption_none(tmp_path):
    ib = _xr(_xray(tmp_path))
    assert ib["settings"]["decryption"] == "none"
    assert ib["settings"]["encryption"] == "none"
    assert ib["settings"]["clients"] == []
    # no phantom flow/testseed keys when never set
    assert "flow" not in ib["settings"]
    assert "testseed" not in ib["settings"]


def test_wizard_vless_encryption_key_derives_the_client_mirror(tmp_path):
    from app.studio import vlessenc

    pair = vlessenc.generate_pair("x25519")
    ib = _xr(_xray(tmp_path), decryption=pair["decryption"])
    assert ib["settings"]["decryption"] == pair["decryption"]
    assert ib["settings"]["encryption"] == pair["encryption"]


def test_wizard_vless_encryption_mismatch_and_bad_values_fail_loudly(tmp_path):
    from app.cores.exceptions import CoreError
    from app.studio import vlessenc

    a, b = vlessenc.generate_pair("x25519"), vlessenc.generate_pair("x25519")
    d = _xray(tmp_path)
    with pytest.raises(CoreError, match="does not match the decryption key"):
        _xr(d, decryption=a["decryption"], encryption=b["encryption"])
    with pytest.raises(CoreError, match="VLESS inbound"):
        _xr(d, decryption="garbage-key")


def test_wizard_vless_explicit_matching_pair_is_accepted(tmp_path):
    from app.studio import vlessenc

    pair = vlessenc.generate_pair("mlkem768")
    ib = _xr(_xray(tmp_path), decryption=pair["decryption"],
             encryption=pair["encryption"])
    assert ib["settings"]["encryption"] == pair["encryption"]


def test_wizard_vless_flow_only_accepts_inbound_vision(tmp_path):
    from app.cores.exceptions import CoreError

    d = _xray(tmp_path)
    ib = _xr(d, flow="xtls-rprx-vision")
    assert ib["settings"]["flow"] == "xtls-rprx-vision"
    with pytest.raises(CoreError, match="xtls-rprx-vision"):
        _xr(d, flow="xtls-rprx-vision-udp443")


def test_wizard_vless_testseed_needs_exactly_four_positive_ints(tmp_path):
    from app.cores.exceptions import CoreError

    d = _xray(tmp_path)
    assert _xr(d, testseed="900,500,900,256")["settings"]["testseed"] == [
        900, 500, 900, 256]
    assert _xr(d, testseed=[900, 500, 900, 256])["settings"]["testseed"] == [
        900, 500, 900, 256]
    with pytest.raises(CoreError, match="4 positive"):
        _xr(d, testseed="900,500")
    with pytest.raises(CoreError, match="4 positive"):
        _xr(d, testseed="0,500,900,256")


def test_wizard_trojan_never_emits_flow(tmp_path):
    """Trojan flow is a REMOVED feature in xray 26.x (`Flow for Trojan`):
    the wizard entry that carries it never reaches the native settings."""
    d = _xray(tmp_path)
    ib = _xr(d, tag="tj", protocol="trojan", security="tls",
             sni="t.example.com", flow="xtls-rprx-vision")
    assert "flow" not in ib["settings"]


# --------------------------------------------------------------------- #
# driver: XHTTP knob matrix
# --------------------------------------------------------------------- #

_GOLDEN = {
    "tag": "g", "protocol": "vless", "transport": "xhttp", "security": "none",
    "path": "/xh", "host": "xh.example.test", "mode": "stream-one",
    "headers": "X-Token: abc", "xPaddingBytes": "100-1000",
}


def test_wizard_xhttp_golden_fixture_matches_3ui_shape(tmp_path):
    ib = _xr(_xray(tmp_path), **_GOLDEN)
    xh = ib["streamSettings"]["xhttpSettings"]
    assert xh == {
        "path": "/xh", "host": "xh.example.test", "mode": "stream-one",
        "headers": {"X-Token": "abc"}, "xPaddingBytes": "100-1000",
    }


def test_wizard_xhttp_full_tuning_matrix_maps_every_knob(tmp_path):
    ib = _xr_merged(_xray(tmp_path), _GOLDEN, {
        "mode": "packet-up",
        "xPaddingObfsMode": True, "xPaddingKey": "k",
        "xPaddingHeader": "X-Pad", "xPaddingPlacement": "header",
        "xPaddingMethod": "tokenish",
        "sessionIDPlacement": "header", "sessionIDKey": "X-Session",
        "sessionIDTable": "Base62", "sessionIDLength": "8-16",
        "seqPlacement": "cookie", "seqKey": "X-Seq",
        "uplinkDataPlacement": "cookie", "uplinkDataKey": "u",
        "uplinkHTTPMethod": "PUT", "scMaxEachPostBytes": "2000000",
        "scMaxBufferedPosts": 50, "scStreamUpServerSecs": "30-90",
        "scMinPostsIntervalMs": "60", "noSSEHeader": True,
        "serverMaxHeaderBytes": 16384, "uplinkChunkSize": 8192,
        "noGRPCHeader": True,
        "xmux_maxConcurrency": "16-32", "xmux_hMaxRequestTimes": "600-900",
        "xmux_hMaxReusableSecs": "1800-3000", "xmux_hKeepAlivePeriod": 30,
    })
    xh = ib["streamSettings"]["xhttpSettings"]
    assert xh["mode"] == "packet-up"
    assert xh["xPaddingObfsMode"] is True and xh["xPaddingKey"] == "k"
    assert xh["sessionIDTable"] == "Base62"
    assert xh["uplinkDataPlacement"] == "cookie"
    assert xh["xmux"] == {"maxConcurrency": "16-32",
                          "hMaxRequestTimes": "600-900",
                          "hMaxReusableSecs": "1800-3000",
                          "hKeepAlivePeriod": 30}


@pytest.mark.parametrize("bad,expected", [
    ({"mode": "bogus"}, "unsupported mode"),
    ({"headers": "Host: x.com"}, "Host header"),
    ({"xPaddingBytes": "0-100"}, "positive"),
    ({"uplinkDataPlacement": "header"}, "packet-up"),
    ({"uplinkHTTPMethod": "GET"}, "GET"),
    ({"xmux_maxConcurrency": "16-32", "xmux_maxConnections": "3-3"},
     "maxConnections"),
    ({"serverMaxHeaderBytes": -1}, "negative"),
    ({"sessionIDTable": "Base62", "sessionIDLength": "4-4"}, "too small"),
    ({"sessionIDTable": "HEX"}, "too small"),
])
def test_wizard_xhttp_binary_validation_errors_surface_readably(
        tmp_path, bad, expected):
    from app.cores.exceptions import CoreError

    with pytest.raises(CoreError, match=expected):
        _xr_merged(_xray(tmp_path), _GOLDEN, bad)


# --------------------------------------------------------------------- #
# share links: 3x-ui golden shape
# --------------------------------------------------------------------- #

def test_share_link_vless_xhttp_matches_the_3ui_golden_fixture(tmp_path):
    from app.cores.delivery import share_url_for_outbound

    # the outbound shape the driver composes for the golden inbound
    from app.cores.drivers.xray.driver import XrayDriver

    ib = _xr(_xray(tmp_path), **_GOLDEN)
    d = _xray(tmp_path)
    inbound_cat = {
        "protocol": "vless", "network": "xhttp", "tls": "none",
        "path": "/xh", "host": ["xh.example.test"], "port": 443,
        "xhttp": dict(ib["streamSettings"]["xhttpSettings"]),
    }
    out = d._compose_outbound(
        "vless", {"id": "22222222-3333-4444-9555-666666666666"}, "g",
        inbound_cat, {"address": ["example.test"]}, {})
    link = share_url_for_outbound(out, "golden")
    parts = urlsplit(link)
    q = parse_qs(parts.query)
    assert q["type"] == ["xhttp"]
    assert q["security"] == ["none"]
    assert q["encryption"] == ["none"]
    assert q["path"] == ["/xh"]
    assert q["host"] == ["xh.example.test"]
    assert q["mode"] == ["stream-one"]
    assert q["x_padding_bytes"] == ["100-1000"]
    extra = json.loads(q["extra"][0])
    assert extra == {"headers": {"X-Token": "abc"}, "mode": "stream-one",
                     "xPaddingBytes": "100-1000"}


def test_share_link_vless_encryption_param_uses_the_public_half(tmp_path):
    from app.cores import delivery
    from app.studio import vlessenc

    pair = vlessenc.generate_pair("x25519")
    out = {
        "type": "vless", "tag": "e", "server": "de.example.com",
        "server_port": 443, "uuid": "11111111-2222-3333-4444-555555555555",
        "encryption": pair["encryption"],
        "tls": {"enabled": True, "server_name": "sni.example.com",
                "alpn": None, "utls": {"enabled": False, "fingerprint": None}},
        "transport": {"type": "tcp"},
    }
    q = parse_qs(urlsplit(delivery.share_url_for_outbound(out, "e")).query)
    assert q["encryption"] == [pair["encryption"]]


def test_compose_outbound_derives_client_encryption_from_decryption(tmp_path):
    from app.studio import vlessenc

    d = _xray(tmp_path)
    pair = vlessenc.generate_pair("x25519")
    inbound_cat = {
        "protocol": "vless", "network": "tcp", "tls": "tls",
        "sni": ["s.example.com"], "port": 443,
        "decryption": pair["decryption"], "encryption": "none",
    }
    out = d._compose_outbound(
        "vless", {"id": "11111111-2222-3333-4444-555555555555"}, "t",
        inbound_cat, {}, {})
    assert out["encryption"] == pair["encryption"]


def test_compose_outbound_xhttp_legacy_catalog_projection(tmp_path):
    """A legacy catalog row (no `xhttp` dict) still builds an xhttp link."""
    from app.cores.delivery import share_url_for_outbound

    d = _xray(tmp_path)
    inbound_cat = {
        "protocol": "vless", "network": "xhttp", "tls": "none",
        "path": "/old", "host": ["old.example.com"], "port": 8443,
        "mode": "auto", "xPaddingBytes": "250-500",
        "scMaxEachPostBytes": 1000000, "scMinPostsIntervalMs": 30,
    }
    out = d._compose_outbound(
        "vless", {"id": "11111111-2222-3333-4444-555555555555"}, "o",
        inbound_cat, {"address": ["o.example.com"]}, {})
    q = parse_qs(urlsplit(share_url_for_outbound(out, "o")).query)
    assert q["mode"] == ["auto"]
    assert q["x_padding_bytes"] == ["250-500"]


# --------------------------------------------------------------------- #
# flow policy: encryption-enabled path + trojan strip
# --------------------------------------------------------------------- #

def test_apply_flow_policy_allows_vision_inside_encryption_on_any_transport():
    from app.cores.drivers.xray.driver import XrayDriver

    pair = ("mlkem768x25519plus.native.600s." + "A" * 43)
    inbound = {"protocol": "vless", "network": "ws", "tls": "none",
               "decryption": pair}
    out = XrayDriver._apply_flow_policy(
        {"id": "u", "flow": "xtls-rprx-vision"}, inbound)
    assert out["flow"] == "xtls-rprx-vision"


def test_apply_flow_policy_strips_without_encryption_and_for_trojan():
    from app.cores.drivers.xray.driver import XrayDriver

    ws_plain = {"protocol": "vless", "network": "ws", "tls": "none"}
    assert XrayDriver._apply_flow_policy(
        {"flow": "xtls-rprx-vision"}, ws_plain)["flow"] == ""
    trojan = {"protocol": "trojan", "network": "tcp", "tls": "tls"}
    assert XrayDriver._apply_flow_policy(
        {"flow": "xtls-rprx-vision"}, trojan)["flow"] == ""
    xdrive = {"protocol": "vless", "network": "xdrive",
              "decryption": "mlkem768x25519plus.native.600s." + "A" * 43}
    assert XrayDriver._apply_flow_policy(
        {"flow": "xtls-rprx-vision"}, xdrive)["flow"] == ""


# --------------------------------------------------------------------- #
# catalog (xray/config.py): encryption fields + flow gate
# --------------------------------------------------------------------- #

def test_catalog_carries_decryption_encryption_testseed_and_xhttp():
    from app.xray.config import XRayConfig

    pair_dec = "mlkem768x25519plus.native.600s." + "A" * 43
    doc = {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "enc", "listen": "0.0.0.0", "port": 1443,
            "protocol": "vless",
            "settings": {"clients": [], "decryption": pair_dec,
                         "encryption": "mlkem768x25519plus.native.0rtt." + "B" * 43,
                         "flow": "xtls-rprx-vision", "testseed": [900, 500, 900, 256]},
            "streamSettings": {"network": "xhttp", "security": "none",
                               "xhttpSettings": {"path": "/xh", "mode": "packet-up",
                                                 "xPaddingBytes": "250-500"}},
        }],
        "outbounds": [{"tag": "DIRECT", "protocol": "freedom"}],
    }
    cfg = XRayConfig(doc, api_host="127.0.0.1", api_port=0)
    parsed = cfg.inbounds_by_tag["enc"]
    assert parsed["decryption"] == pair_dec
    assert parsed["encryption"].startswith("mlkem768x25519plus.native.0rtt.")
    assert parsed["flow"] == "xtls-rprx-vision"
    assert parsed["testseed"] == [900, 500, 900, 256]
    assert parsed["xhttp"]["mode"] == "packet-up"
    assert parsed["xhttp"]["xPaddingBytes"] == "250-500"
    assert parsed["vless_encryption"] is True


# --------------------------------------------------------------------- #
# legacy v2ray link builder
# --------------------------------------------------------------------- #

def test_legacy_v2ray_vless_link_carries_encryption_and_xhttp_extra():
    from app.subscription.v2ray import V2rayShareLink

    link = V2rayShareLink.vless(
        remark="r", address="h.example.com", port=443,
        id="11111111-2222-3333-4444-555555555555",
        net="xhttp", path="/xh", host="cdn.example.com", mode="stream-one",
        encryption="mlkem768x25519plus.native.0rtt." + "B" * 43,
        xhttp_raw={"path": "/xh", "host": "cdn.example.com",
                   "mode": "stream-one", "xPaddingBytes": "100-1000",
                   "headers": {"X-Token": "abc"}},
    )
    q = parse_qs(urlsplit(link).query)
    assert q["encryption"] == ["mlkem768x25519plus.native.0rtt." + "B" * 43]
    extra = json.loads(q["extra"][0])
    assert extra["headers"] == {"X-Token": "abc"}
    assert extra["mode"] == "stream-one"


# --------------------------------------------------------------------- #
# share-url parser round trip
# --------------------------------------------------------------------- #

def test_shareurl_parses_xhttp_extra_and_padding():
    from app.utils.shareurl import parse_share_url

    parsed = parse_share_url(
        "vless://11111111-2222-3333-4444-555555555555@h.example.com:443"
        "?type=xhttp&security=none&path=%2Fxh&host=cdn.example.com"
        "&mode=stream-one&x_padding_bytes=100-1000"
        "&extra=%7B%22mode%22%3A%22stream-one%22%7D"
        "&encryption=" + "mlkem768x25519plus.native.0rtt." + "B" * 43 + "#x")
    assert parsed.transport == "splithttp"
    assert parsed.settings["x_padding_bytes"] == "100-1000"
    assert parsed.settings["mode"] == "stream-one"
    assert parsed.settings["extra"] == '{"mode":"stream-one"}'
    assert parsed.settings["encryption"].startswith("mlkem768x25519plus")


def test_hostengine_reemit_keeps_xhttp_params():
    from app.portal.hostengine import HostSettingsEngine, _emit
    from app.utils.shareurl import parse_share_url

    link = ("vless://11111111-2222-3333-4444-555555555555@old.example.com:443"
            "?type=xhttp&security=none&path=%2Fxh&host=cdn.old.com"
            "&mode=stream-one&x_padding_bytes=100-1000"
            "&extra=%7B%22mode%22%3A%22stream-one%22%7D#base")
    parsed = parse_share_url(link)
    out = _emit(parsed, "renamed")
    q = parse_qs(urlsplit(out).query)
    assert q["mode"] == ["stream-one"]
    assert q["x_padding_bytes"] == ["100-1000"]
    assert q["extra"] == ['{"mode":"stream-one"}']
    assert q["host"] == ["cdn.old.com"]


# --------------------------------------------------------------------- #
# wizard blueprint: field matrix
# --------------------------------------------------------------------- #

def _cell(core, proto, transport_id):
    from app.studio.wizard import blueprint_for

    bp = blueprint_for(core)
    p = next(x for x in bp["protocols"] if x["id"] == proto)
    return next(x for x in p["transports"] if x["id"] == transport_id)


def test_blueprint_vless_cells_carry_encryption_everywhere_and_flow_on_raw():
    """VLESS-native encryption exists on every transport; ``flow`` does not.

    xtls-rprx-vision is a RAW/TCP flow that needs a TLS/REALITY layer. The old
    blueprint attached it to every cell (ws/grpc/xhttp/mkcp and even
    security=none too), so a wizard-authored VLESS+ws inbound produced links
    asking the client for a flow its transport cannot carry.
    """
    from app.studio.wizard import blueprint_for

    bp = blueprint_for("xray")
    vless = next(p for p in bp["protocols"] if p["id"] == "vless")
    for tr in vless["transports"]:
        for sec in tr["securities"]:
            keys = {f["key"] for f in sec["fields"]}
            assert {"decryption", "encryption"} <= keys, (tr["id"], sec["id"])
            flow_ok = tr["id"] == "tcp" and sec["id"] in ("tls", "reality")
            assert ("flow" in keys) == flow_ok, (tr["id"], sec["id"])
            # testseed rides the same rule (it is vision's own knob)
            assert ("testseed" in keys) == flow_ok, (tr["id"], sec["id"])


def test_blueprint_vless_encryption_fields_are_advanced_with_none_default():
    from app.studio.wizard import blueprint_for

    bp = blueprint_for("xray")
    vless = next(p for p in bp["protocols"] if p["id"] == "vless")
    dec = next(f for tr in vless["transports"] for sec in tr["securities"]
               for f in sec["fields"] if f["key"] == "decryption")
    assert dec["default"] == "none"
    assert dec.get("section") == "advanced"


def test_blueprint_xhttp_carries_the_full_knob_matrix():
    from app.studio.wizard import blueprint_for

    bp = blueprint_for("xray")
    vless = next(p for p in bp["protocols"] if p["id"] == "vless")
    xhttp = next(tr for tr in vless["transports"] if tr["id"] == "xhttp")
    for sec in xhttp["securities"]:
        keys = {f["key"] for f in sec["fields"]}
        assert {
            "mode", "headers", "xPaddingBytes", "xPaddingObfsMode",
            "sessionIDPlacement", "sessionIDTable", "seqKey",
            "uplinkDataPlacement", "uplinkHTTPMethod", "noSSEHeader",
            "noGRPCHeader", "xmux_maxConcurrency", "serverMaxHeaderBytes",
            "scMaxEachPostBytes", "scMinPostsIntervalMs",
        } <= keys, sec["id"]


def test_blueprint_flow_field_only_offers_inbound_vision():
    from app.studio.wizard import blueprint_for

    bp = blueprint_for("xray")
    vless = next(p for p in bp["protocols"] if p["id"] == "vless")
    flow = next(f for tr in vless["transports"] for sec in tr["securities"]
                for f in sec["fields"] if f["key"] == "flow")
    assert flow["options"] == ["xtls-rprx-vision"]


# --------------------------------------------------------------------- #
# keygen endpoint (pure function level)
# --------------------------------------------------------------------- #

def test_vlessenc_endpoint_generates_and_validates_kinds():
    import asyncio as _asyncio
    import importlib

    routers = importlib.import_module("app.platform.routers")
    gen = routers.utils_vlessenc_generate
    pair = _asyncio.run(gen({"kind": "x25519", "mode": "native"}))
    assert pair["kind"] == "x25519"
    assert pair["decryption"].startswith("mlkem768x25519plus.native.600s.")
    pair2 = _asyncio.run(gen({"kind": "mlkem768"}))
    assert pair2["kind"] == "mlkem768"
    default = _asyncio.run(gen(None))
    assert default["kind"] == "x25519"
    from fastapi import HTTPException
    with pytest.raises(HTTPException):
        _asyncio.run(gen({"kind": "bogus"}))
