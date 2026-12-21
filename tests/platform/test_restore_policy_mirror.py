"""The restored routing graph has to be VISIBLE on the Outbounds/Routing pages.

Report: after a Marzban restore the core served 19 outbounds and 17 routing
rules (country inbounds → loopback SOCKS upstreams), yet
``/api/zagros/outbounds`` and ``/api/zagros/routing/rules`` both returned empty
lists because those pages read the panel's own KV store
(``admin.outbounds.v1`` / ``admin.routing.rules.v1``) and a restore only fills
the core document. The two pages were blank while the kernel was routing.

These tests pin the mirror that closes that gap:

* every source proxy outbound becomes a ``zg-<tag>`` row carrying the real
  loopback endpoint, marked ``native_only``;
* ``freedom``/``blackhole``/``dns`` are NOT invented as rows (the panel model
  expresses them as rule actions / built-in outbounds, and a row would collide
  with ``zg-direct``/``zg-block``);
* inbound-tag, ``geoip:`` and ``geosite:`` matchers survive, the source's
  ``blocked`` target becomes a ``block`` action, document order survives;
* nothing is deployed — the rows only land in KV, and the policy plane refuses
  to give a ``native_only``/loopback profile a kernel dataplane (a restored
  country upstream lives in this namespace; a TUN domain would route nowhere);
* re-running the mirror is idempotent and never touches operator-made rows.

Run: pytest tests/platform/test_restore_policy_mirror.py -q
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import pytest  # noqa: E402

from app.cores.outbounds import OUTBOUNDS_KV_KEY  # noqa: E402
from app.cores.outbounds.model import Outbound, OutboundKind  # noqa: E402
from app.cores.outbounds.repository import OutboundSecretCodec  # noqa: E402
from app.cores.routing import RULES_KV_KEY  # noqa: E402
from app.cores.routing.model import RoutingRule  # noqa: E402
from app.cores.routing.policy import PolicyRoutingManager  # noqa: E402
from app.platform import restore_policy  # noqa: E402

COUNTRIES = [("IT", 1085), ("DE", 1094), ("GB", 1095)]


def _document() -> dict:
    outbounds = [
        {"tag": "DIRECT", "protocol": "freedom", "settings": {}},
        {"tag": "BLOCK", "protocol": "blackhole", "settings": {}},
    ]
    outbounds += [
        {"tag": tag, "protocol": "socks",
         "settings": {"servers": [{"address": "127.0.0.1", "port": port}]}}
        for tag, port in COUNTRIES
    ]
    outbounds.append({"tag": "TOR", "protocol": "socks",
                      "settings": {"servers": [{"address": "127.0.0.1", "port": 9050}]}})
    return {
        "inbounds": [
            {"tag": "VMESS+WS+NONE+5012", "protocol": "vmess", "port": 5012},
            {"tag": "VMESS+WS+NONE+5000", "protocol": "vmess", "port": 5000},
        ],
        "outbounds": outbounds,
        "routing": {"rules": [
            {"type": "field", "inboundTag": ["VMESS+WS+NONE+5012"],
             "outboundTag": "IT"},
            {"type": "field", "inboundTag": ["VMESS+WS+NONE+5000"],
             "outboundTag": "DE"},
            {"type": "field", "ip": ["geoip:private"], "outboundTag": "BLOCK"},
            {"type": "field", "domain": ["geosite:category-ads-all"],
             "outboundTag": "BLOCK"},
        ]},
    }


# --------------------------------------------------------------------- #
# derivation
# --------------------------------------------------------------------- #
def test_every_source_proxy_outbound_becomes_a_row_with_its_real_endpoint():
    mirror = restore_policy.derive_policy_rows(_document())

    assert [row.name for row in mirror.outbounds] == [
        "zg-IT", "zg-DE", "zg-GB", "zg-TOR"]
    assert {row.kind for row in mirror.outbounds} == {OutboundKind.SOCKS}
    by_name = {row.name: row for row in mirror.outbounds}
    assert by_name["zg-IT"].settings["server"] == "127.0.0.1"
    assert by_name["zg-IT"].settings["server_port"] == 1085
    assert by_name["zg-TOR"].settings["server_port"] == 9050
    # the source tag is kept for traceability back to the core document
    assert by_name["zg-DE"].settings["source_tag"] == "DE"


def test_a_loopback_gateway_is_marked_native_only():
    mirror = restore_policy.derive_policy_rows(_document())
    assert all(row.settings["native_only"] is True for row in mirror.outbounds)


def test_direct_block_and_dns_are_not_invented_as_rows():
    document = _document()
    document["outbounds"].append(
        {"tag": "dns-out", "protocol": "dns", "settings": {}})
    mirror = restore_policy.derive_policy_rows(document)

    names = {row.name for row in mirror.outbounds}
    # rows named after them would duplicate the always-present zg-direct /
    # zg-block / zg-dns tags in the deployed configuration
    assert "zg-DIRECT" not in names and "zg-BLOCK" not in names
    assert "zg-dns-out" not in names
    assert names == {"zg-IT", "zg-DE", "zg-GB", "zg-TOR"}


def test_rules_keep_their_matchers_targets_and_document_order():
    mirror = restore_policy.derive_policy_rows(_document())

    assert [rule.priority for rule in mirror.rules] == [10, 20, 30, 40]
    first, second, third, fourth = mirror.rules
    assert first.matcher.inbounds == ["VMESS+WS+NONE+5012"]
    assert first.action.value == "route_to"
    assert first.outbound == "zg-IT"
    assert first.name == "restored: 5012 → IT"
    assert second.outbound == "zg-DE"
    # the source's lowercase 'blocked' target is the panel's block action
    assert third.action.value == "block" and third.outbound is None
    assert third.matcher.geoips == ["private"]
    assert fourth.action.value == "block"
    assert fourth.matcher.geosites == ["category-ads-all"]


def test_an_unmirrorable_outbound_is_reported_not_silently_routed():
    document = _document()
    document["outbounds"].append(
        {"tag": "AL", "protocol": "vless",
         "settings": {"vnext": [{"address": "78.159.131.57", "port": 10004}]}})
    document["routing"]["rules"].append(
        {"type": "field", "inboundTag": ["VMESS+WS+NONE+5001"],
         "outboundTag": "AL"})

    mirror = restore_policy.derive_policy_rows(document)

    assert all(rule.outbound != "zg-AL" for rule in mirror.rules)
    assert any("AL" in note for note in mirror.notes)
    assert len(mirror.rules) == 4


def test_an_empty_document_derives_nothing():
    assert restore_policy.derive_policy_rows({}).counts()["outbounds"] == 0
    assert restore_policy.derive_policy_rows(None).counts()["rules"] == 0


# --------------------------------------------------------------------- #
# the policy plane must not take these profiles over
# --------------------------------------------------------------------- #
def test_native_only_profiles_get_no_kernel_dataplane():
    settings = {"server": "127.0.0.1", "server_port": 1085, "native_only": True}
    assert PolicyRoutingManager._mode(OutboundKind.SOCKS, settings) is None


def test_a_loopback_upstream_alone_is_enough():
    # even without the marker (e.g. an operator re-saved the row through the
    # UI, which only round-trips known form fields)
    assert PolicyRoutingManager._mode(
        OutboundKind.SOCKS, {"server": "127.0.0.1", "server_port": 1085}) is None
    assert PolicyRoutingManager._mode(
        OutboundKind.VLESS, {"server": "::1", "server_port": 443}) is None


def test_a_remote_profile_still_gets_its_policy_domain():
    mode = PolicyRoutingManager._mode(
        OutboundKind.SOCKS,
        {"server": "10.9.9.9", "server_port": 1080, "policy_core": "xray"})
    assert mode == "xray_proxy"
    assert PolicyRoutingManager._mode(
        OutboundKind.SOCKS, {"server": "10.9.9.9", "server_port": 1080}) == "proxy"


# --------------------------------------------------------------------- #
# writing the store
# --------------------------------------------------------------------- #
class _KV:
    def __init__(self):
        self.values: dict = {}
        self.writes: list[str] = []

    async def get_value(self, key):
        return self.values.get(key)

    async def set_value(self, key, value):
        self.values[key] = value
        self.writes.append(key)


class _Registry:
    def __init__(self):
        self.rows: dict = {}

    def list(self):
        return list(self.rows.values())

    def register(self, outbound):
        self.rows[outbound.name] = outbound

    def unregister(self, name):
        self.rows.pop(name, None)


def _runtime(kv=None):
    return SimpleNamespace(kv=kv or _KV(), cipher=None,
                           outbound_manager=_Registry(),
                           routing_engine=SimpleNamespace(validate=lambda r: list(r)))


def test_the_rows_land_in_the_two_store_keys_only():
    runtime = _runtime()
    mirror, summary = asyncio.run(
        restore_policy.mirror_policy_store(runtime, _document()))

    assert summary["outbounds"] == 4 and summary["rules"] == 4
    assert runtime.kv.writes == [OUTBOUNDS_KV_KEY, RULES_KV_KEY]
    stored = OutboundSecretCodec(None).decode(runtime.kv.values[OUTBOUNDS_KV_KEY])
    assert [row.name for row in stored] == ["zg-IT", "zg-DE", "zg-GB", "zg-TOR"]
    loaded = [RoutingRule.model_validate(item)
              for item in runtime.kv.values[RULES_KV_KEY]]
    assert [rule.outbound for rule in loaded] == ["zg-IT", "zg-DE", None, None]
    # the in-process registry sees the same rows, so the pages agree
    assert sorted(runtime.outbound_manager.rows) == ["zg-DE", "zg-GB", "zg-IT", "zg-TOR"]
    # nothing deployed
    assert not hasattr(runtime, "deploy_called")


def test_mirroring_twice_changes_nothing():
    runtime = _runtime()
    asyncio.run(restore_policy.mirror_policy_store(runtime, _document()))
    first_out = runtime.kv.values[OUTBOUNDS_KV_KEY]
    first_rules = runtime.kv.values[RULES_KV_KEY]

    _mirror, summary = asyncio.run(
        restore_policy.mirror_policy_store(runtime, _document()))

    assert runtime.kv.values[OUTBOUNDS_KV_KEY] == first_out
    assert runtime.kv.values[RULES_KV_KEY] == first_rules
    assert summary["outbounds_total"] == 4 and summary["rules_total"] == 4


def test_operator_rows_survive_a_re_mirror():
    kv = _KV()
    runtime = _runtime(kv)
    operator = Outbound(name="office-http", kind=OutboundKind.HTTP,
                        settings={"server": "203.0.113.7", "server_port": 8080})
    operator_rule = RoutingRule(name="office only", action="route_to",
                                outbound="office-http",
                                matcher={"domains": ["office.example"]})
    runtime.kv.values[OUTBOUNDS_KV_KEY] = OutboundSecretCodec(None).encode([operator])
    runtime.kv.values[RULES_KV_KEY] = [operator_rule.model_dump(mode="json")]

    _mirror, summary = asyncio.run(
        restore_policy.mirror_policy_store(runtime, _document()))

    stored = OutboundSecretCodec(None).decode(runtime.kv.values[OUTBOUNDS_KV_KEY])
    assert "office-http" in [row.name for row in stored]
    assert "zg-IT" in [row.name for row in stored]
    rules = [item["name"] for item in runtime.kv.values[RULES_KV_KEY]]
    assert "office only" in rules
    assert summary["outbounds_total"] == 5 and summary["rules_total"] == 5
