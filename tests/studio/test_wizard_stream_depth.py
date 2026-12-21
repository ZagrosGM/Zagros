"""Wizard depth: stream/sockopt/sniffing/allocate fields that really deploy.

Report: "the inbound wizard has no advanced stream settings — add what the
screenshots show, make them work for real, and fix the wizard bugs (e.g. TLS
being offered on Dokodemo)". This module pins exactly that:

* every new field is offered by the blueprint **and** translated by the xray
  driver (a field that renders but is dropped at apply time is the bug this
  test exists to prevent);
* the emitted native keys match what Xray 26.11.9 accepts — every helper here
  was verified with ``xray run -test`` against the real binary before it was
  written down (see the case matrix in the module docstring of the driver);
* ``trustedXForwardedFor`` is refused where xray would silently ignore it;
* the wizard bugs are gone: dokodemo/socks/http offer no TLS layer, ``flow``
  and ``testseed`` only exist on RAW/TCP + TLS/REALITY, mKCP cells do not
  offer TCP-only socket knobs, and ``udp_relay`` really changes the protocol
  settings.

Run: pytest tests/studio/test_wizard_stream_depth.py -q
"""
from __future__ import annotations

import sys
import types as _types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
if "app" not in sys.modules:
    _pkg = _types.ModuleType("app")
    _pkg.__path__ = [str(ROOT / "app")]
    sys.modules["app"] = _pkg

import pytest  # noqa: E402

from app.cores.drivers.xray.driver import XrayDriver  # noqa: E402
from app.cores.exceptions import CoreError  # noqa: E402
from app.studio.wizard import blueprint_for  # noqa: E402


def _driver() -> XrayDriver:
    return XrayDriver.__new__(XrayDriver)


def _cell(protocol: str, transport: str, security: str) -> list[str]:
    blueprint = blueprint_for("xray")["protocols"]
    proto = next(p for p in blueprint if p["id"] == protocol)
    cell = next(t for t in proto["transports"] if t["id"] == transport)
    sec = next(s for s in cell["securities"] if s["id"] == security)
    return [f["key"] for f in sec["fields"]]


def _entry(**spec) -> dict:
    spec.setdefault("tag", "probe")
    spec.setdefault("port", 34443)
    spec.setdefault("listen", "127.0.0.1")
    return _driver()._studio_entry_to_native(spec)


# --------------------------------------------------------------------- #
# the bugs the report named
# --------------------------------------------------------------------- #
@pytest.mark.parametrize("protocol", ["dokodemo-door", "socks", "http"])
def test_local_proxy_protocols_offer_no_tls_layer(protocol):
    """A browser/OS proxy client cannot perform an xray TLS handshake.

    The old matrix offered TLS for dokodemo-door (and socks/http), which built
    a listener nothing could talk to — the exact bug in the report.
    """
    blueprint = blueprint_for("xray")["protocols"]
    proto = next(p for p in blueprint if p["id"] == protocol)
    for transport in proto["transports"]:
        assert [s["id"] for s in transport["securities"]] == ["none"], transport["id"]


def test_dokodemo_translation_really_has_no_stream_security():
    entry = _entry(protocol="dokodemo-door", transport="tcp", security="none",
                   address="1.1.1.1", target_port="53")
    assert entry["streamSettings"]["security"] == "none"
    assert "tlsSettings" not in entry["streamSettings"]
    assert "realitySettings" not in entry["streamSettings"]


def test_vision_flow_is_only_offered_where_it_can_run():
    for transport, security, expected in (
        ("tcp", "tls", True), ("tcp", "reality", True),
        ("tcp", "none", False), ("ws", "tls", False), ("grpc", "reality", False),
        ("xhttp", "reality", False), ("mkcp", "tls", False),
    ):
        keys = _cell("vless", transport, security)
        assert ("flow" in keys) is expected, (transport, security)
        assert ("testseed" in keys) is expected, (transport, security)


def test_mkcp_does_not_offer_tcp_only_socket_knobs():
    keys = _cell("shadowsocks", "mkcp", "none")
    assert "uplinkCapacity" in keys and "maxSendingWindow" in keys
    assert "sockopt_mark" in keys              # transport agnostic
    assert "sockopt_tcp_congestion" not in keys
    assert "sockopt_tcp_mptcp" not in keys


# --------------------------------------------------------------------- #
# the depth that has to reach the deployed listener
# --------------------------------------------------------------------- #
def test_sockopt_fields_land_in_stream_settings():
    entry = _entry(
        protocol="vless", transport="ws", security="none", decryption="none",
        path="/ws", sockopt_mark="0x255", sockopt_tcp_fast_open="true",
        sockopt_tcp_fast_open_queue="64", sockopt_tcp_no_delay="true",
        sockopt_tcp_mptcp="true", sockopt_tcp_keep_alive_idle="60",
        sockopt_tcp_keep_alive_interval="30", sockopt_tcp_user_timeout="10000",
        sockopt_tcp_congestion="bbr", sockopt_tcp_window_clamp="600",
        sockopt_tcp_max_seg="1440", sockopt_penetrate="true",
        sockopt_domain_strategy="UseIP", sockopt_tproxy="off",
        sockopt_interface="eth0", sockopt_bind_address="0.0.0.0",
        sockopt_custom="6:19:1",
    )
    sockopt = entry["streamSettings"]["sockopt"]
    assert sockopt["mark"] == 0x255                     # hex notation accepted
    assert sockopt["tcpFastOpen"] is True
    assert sockopt["tcpFastOpenQueue"] == 64
    assert sockopt["tcpNoDelay"] is True
    assert sockopt["tcpMptcp"] is True
    assert sockopt["tcpKeepAliveIdle"] == 60
    assert sockopt["tcpKeepAliveInterval"] == 30
    assert sockopt["tcpUserTimeout"] == 10000
    assert sockopt["tcpCongestion"] == "bbr"
    assert sockopt["tcpWindowClamp"] == 600
    assert sockopt["tcpMaxSeg"] == 1440
    assert sockopt["penetrate"] is True
    assert sockopt["domainStrategy"] == "UseIP"
    assert sockopt["tproxy"] == "off"
    assert sockopt["interface"] == "eth0"
    assert sockopt["bindAddress"] == "0.0.0.0"
    # xray's schema wants STRINGS for every numeric custom sockopt value
    assert sockopt["customSockopt"] == [
        {"type": "int", "system": "linux", "level": "6", "opt": "19", "value": "1"}]


def test_noop_sockopt_values_are_not_written():
    entry = _entry(protocol="vless", transport="tcp", security="none",
                   decryption="none", sockopt_tcp_fast_open="false",
                   sockopt_v6only="false", sockopt_penetrate="false")
    assert "sockopt" not in entry["streamSettings"]


def test_bad_sockopt_values_fail_with_the_field_name():
    driver = _driver()
    with pytest.raises(CoreError, match="sockopt_tcp_keep_alive_idle"):
        driver._studio_stream_settings("t", {"transport": "tcp",
                                             "sockopt_tcp_keep_alive_idle": "-5"})
    with pytest.raises(CoreError, match="domainStrategy"):
        driver._studio_stream_settings("t", {"transport": "tcp",
                                             "sockopt_domain_strategy": "Whatever"})
    with pytest.raises(CoreError, match="level:opt:value"):
        driver._studio_stream_settings("t", {"transport": "tcp",
                                             "sockopt_custom": "nonsense"})


def test_trusted_x_forwarded_for_is_refused_where_xray_ignores_it():
    driver = _driver()
    allowed = driver._studio_stream_settings(
        "t", {"transport": "ws", "sockopt_trusted_xff": "CF-Connecting-IP"})
    assert allowed["sockopt"]["trustedXForwardedFor"] == ["CF-Connecting-IP"]
    with pytest.raises(CoreError, match="trustedXForwardedFor is only honoured"):
        driver._studio_stream_settings(
            "t", {"transport": "tcp", "sockopt_trusted_xff": "CF-Connecting-IP"})
    with pytest.raises(CoreError, match="trustedXForwardedFor is only honoured"):
        driver._studio_stream_settings(
            "t", {"transport": "mkcp", "sockopt_trusted_xff": "X-Real-IP"})


def test_proxy_protocol_rides_the_sockopt_block():
    entry = _entry(protocol="vless", transport="tcp", security="none",
                   decryption="none", accept_proxy_protocol="true")
    assert entry["streamSettings"]["sockopt"]["acceptProxyProtocol"] is True


def test_websocket_heartbeat_reaches_the_listener():
    entry = _entry(protocol="vless", transport="ws", security="none",
                   decryption="none", path="/ws", heartbeatPeriod="30")
    assert entry["streamSettings"]["wsSettings"]["heartbeatPeriod"] == 30
    # 0 (the default) stays out of the config
    plain = _entry(protocol="vless", transport="ws", security="none",
                   decryption="none", path="/ws", heartbeatPeriod="0")
    assert "heartbeatPeriod" not in plain["streamSettings"]["wsSettings"]


def test_grpc_server_keepalive_fields_reach_grpc_settings():
    entry = _entry(protocol="vmess", transport="grpc", security="none",
                   service_name="svc", idle_timeout="60", health_check_timeout="20",
                   permit_without_stream="true", initial_windows_size="4194304")
    grpc = entry["streamSettings"]["grpcSettings"]
    assert grpc["idle_timeout"] == 60
    assert grpc["health_check_timeout"] == 20
    assert grpc["permit_without_stream"] is True
    assert grpc["initial_windows_size"] == 4194304


def test_mkcp_tuning_reaches_kcp_settings():
    entry = _entry(protocol="shadowsocks", transport="mkcp", security="none",
                   method="aes-256-gcm", mtu="1350", tti="50", congestion="true",
                   uplinkCapacity="5", downlinkCapacity="20", readBufferSize="2",
                   writeBufferSize="2", cwndMultiplier="1",
                   maxSendingWindow="2097152")
    kcp = entry["streamSettings"]["kcpSettings"]
    assert kcp == {"mtu": 1350, "tti": 50, "uplinkCapacity": 5,
                   "downlinkCapacity": 20, "readBufferSize": 2,
                   "writeBufferSize": 2, "cwndMultiplier": 1,
                   "maxSendingWindow": 2097152, "congestion": True}


def test_sniffing_is_configurable_and_defaults_stay_backwards_compatible():
    default = _entry(protocol="vless", transport="tcp", security="none",
                     decryption="none")
    assert default["sniffing"] == {"enabled": True,
                                   "destOverride": ["http", "tls", "quic"],
                                   "routeOnly": True}
    off = _entry(protocol="vless", transport="tcp", security="none",
                 decryption="none", sniffing_enabled="false")
    assert off["sniffing"] == {"enabled": False}
    custom = _entry(protocol="vless", transport="tcp", security="none",
                    decryption="none", sniffing_enabled="true",
                    dest_override=["tls"], sniffing_route_only="false",
                    sniffing_metadata_only="true",
                    sniffing_domains_excluded="example.com\nfull:exact.example.org")
    assert custom["sniffing"] == {
        "enabled": True, "destOverride": ["tls"], "routeOnly": False,
        "metadataOnly": True,
        "domainsExcluded": ["example.com", "full:exact.example.org"]}


def test_unknown_sniffing_protocol_is_refused():
    with pytest.raises(CoreError, match="sniffing cannot override"):
        _entry(protocol="vless", transport="tcp", security="none",
               decryption="none", dest_override=["smtp"])


def test_allocate_block_is_emitted_only_when_asked_for():
    plain = _entry(protocol="vless", transport="tcp", security="none",
                   decryption="none")
    assert "allocate" not in plain
    tuned = _entry(protocol="vless", transport="tcp", security="none",
                   decryption="none", allocate_strategy="random",
                   allocate_refresh="5", allocate_concurrency="3")
    assert tuned["allocate"] == {"strategy": "random", "refresh": 5, "concurrency": 3}
    with pytest.raises(CoreError, match="allocate strategy"):
        _entry(protocol="vless", transport="tcp", security="none",
               decryption="none", allocate_strategy="sometimes")


def test_udp_relay_really_changes_protocol_settings():
    on = _entry(protocol="socks", transport="tcp", security="none", udp_relay="true")
    off = _entry(protocol="socks", transport="tcp", security="none", udp_relay="false")
    assert on["settings"]["udp"] is True and off["settings"]["udp"] is False
    dns_on = _entry(protocol="dokodemo-door", transport="tcp", security="none",
                    address="1.1.1.1", target_port="53", udp_relay="true")
    dns_off = _entry(protocol="dokodemo-door", transport="tcp", security="none",
                     address="1.1.1.1", target_port="53", udp_relay="false")
    assert dns_on["settings"]["network"] == "tcp,udp"
    assert dns_off["settings"]["network"] == "tcp"


# --------------------------------------------------------------------- #
# nothing may render without a translation
# --------------------------------------------------------------------- #
@pytest.mark.parametrize("protocol", ["vless", "vmess", "shadowsocks", "socks",
                                      "http", "dokodemo-door"])
def test_every_offered_field_is_translatable_by_the_driver(protocol):
    """A blueprint field the driver does not know is a 422 at apply time."""
    known = XrayDriver._STUDIO_KNOWN_FIELDS
    blueprint = blueprint_for("xray")["protocols"]
    proto = next(p for p in blueprint if p["id"] == protocol)
    for transport in proto["transports"]:
        for security in transport["securities"]:
            for field in security["fields"]:
                assert field["key"] in known, (protocol, transport["id"], field["key"])


def test_every_field_section_is_renderable_by_the_dashboard():
    """A field carrying a `section` the UI never renders is an invisible field.

    Caught in review: the first cut of the new stream knobs used
    ``section="stream"`` while the wizard renders tabs named
    stream/security/sniffing/advanced over SECTIONS transport/headers/… —
    so heartbeat, gRPC keep-alive and mKCP tuning were accepted by the API but
    never shown. The dashboard's section list is the source of truth here.
    """
    import re

    tsx = (ROOT / "app/dashboard/src/pages/Inbounds.tsx").read_text()
    block = re.search(r"const WIZARD_TAB_SECTIONS = \[(.*?)\] as const;", tsx, re.S)
    assert block, "WIZARD_TAB_SECTIONS not found in Inbounds.tsx"
    rendered = set(re.findall(r'"([a-z]+)"', block.group(1)))
    assert {"transport", "sockopt", "sniffing", "allocate"} <= rendered, rendered

    unknown = set()
    for core in ("xray", "sing-box"):
        for proto in blueprint_for(core)["protocols"]:
            for transport in proto["transports"]:
                for security in transport["securities"]:
                    for field in security["fields"]:
                        section = field.get("section") or "advanced"
                        if section not in rendered:
                            unknown.add((core, section, field["key"]))
    assert not unknown, f"sections the dashboard cannot render: {sorted(unknown)}"
