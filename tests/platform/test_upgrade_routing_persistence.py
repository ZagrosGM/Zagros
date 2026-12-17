"""// routing desired-state replay regressions."""
from __future__ import annotations

import asyncio

import pytest

from app.platform.runtime import PlatformRuntime


class KV:
    def __init__(self, outbounds, rules):
        self.data = {
            "admin.outbounds.v1": outbounds,
            "admin.routing.rules.v1": rules,
        }
    async def get_value(self, key): return self.data.get(key)


class Outbounds:
    def __init__(self, events, fail=False):
        self.events = events; self.rows = []; self.fail = fail
    def list(self): return list(self.rows)
    def unregister(self, name): self.rows = [row for row in self.rows if row.name != name]
    def register(self, outbound): self.rows.append(outbound)
    async def deploy(self):
        self.events.append(("outbounds", [row.name for row in self.rows]))
        if self.fail: raise RuntimeError("interface did not appear")


class Routing:
    def __init__(self, events): self.events = events
    async def deploy(self, rules, *, outbounds):
        self.events.append(("rules", [row.name for row in rules],
                            [row.name for row in outbounds]))


def _runtime(*, fail=False):
    events = []
    runtime = object.__new__(PlatformRuntime)
    runtime.kv = KV(
        [{"name": "legacy-wg", "kind": "wireguard", "enabled": True,
          "settings": {"server": "198.51.100.9", "server_port": 51820,
                       "private_key": "x", "peer_public_key": "y",
                       "local_address": ["10.0.0.2/32"]}}],
        [{"name": "legacy-rule", "matcher": {"inbounds": ["openvpn"]},
          "action": "route_to", "outbound": "legacy-wg",
          "priority": 100, "enabled": True}],
    )
    runtime.outbound_manager = Outbounds(events, fail=fail)
    runtime.routing_engine = Routing(events)
    return runtime, events


def test_boot_replays_outbound_before_rule_for_old_kv_documents() -> None:
    runtime, events = _runtime()
    deferred = asyncio.run(runtime._hydrate_network_policy())
    assert deferred == set()
    assert events == [
        ("outbounds", ["legacy-wg"]),
        ("rules", ["legacy-rule"], ["legacy-wg"]),
    ]


def test_boot_report_fails_closed_when_policy_interface_cannot_restore() -> None:
    runtime, events = _runtime(fail=True)
    deferred = asyncio.run(runtime._hydrate_network_policy())
    assert deferred == {"policy"}
    assert events == [("outbounds", ["legacy-wg"])]


@pytest.mark.parametrize("released_baseline", [
    "", "", "",
])
def test_released_kv_shapes_replay_without_version_specific_loss(released_baseline) -> None:
    """All three released lines used the same KV source contract.

    Version metadata must not gate migration: names, grants and priorities
    converge through the shared replay path for every supported upgrade base.
    """
    runtime, events = _runtime()
    runtime.kv.data["release.source"] = released_baseline
    deferred = asyncio.run(runtime._hydrate_network_policy())
    assert deferred == set()
    assert events[0] == ("outbounds", ["legacy-wg"])
    assert events[1][1] == ["legacy-rule"]


def test_an_empty_kv_leaves_the_running_core_configuration_alone() -> None:
    """A restored Marzban panel keeps its rules INSIDE xray_config.json.

    ``admin.outbounds.v1``/``admin.routing.rules.v1`` were never written on
    that panel, so replaying "nothing" used to strip the routing graph of the
    freshly restored document on the very next boot — the restore looked
    complete until the panel restarted.
    """
    events = []
    runtime = object.__new__(PlatformRuntime)
    runtime.kv = KV([], [])
    runtime.outbound_manager = Outbounds(events)
    runtime.routing_engine = Routing(events)

    deferred = asyncio.run(runtime._hydrate_network_policy())

    assert deferred == set()
    assert events == []          # nothing registered, nothing deployed


# --------------------------------------------------------------------- #
# the restore mirror must not overwrite the document it mirrors
# --------------------------------------------------------------------- #
class _Studio:
    def __init__(self, document):
        self.document = document

    async def get_document(self, core_id):
        return self.document


def _mirror_runtime(document):
    events = []
    runtime = object.__new__(PlatformRuntime)
    runtime.kv = KV(
        [{"name": "zg-DE", "kind": "socks", "enabled": True,
          "settings": {"server": "127.0.0.1", "server_port": 1094,
                       "native_only": True}}],
        [{"name": "restored: 5000 → DE",
          "matcher": {"inbounds": ["VMESS+WS+NONE+5000"]},
          "action": "route_to", "outbound": "zg-DE",
          "priority": 10, "enabled": True}],
    )
    runtime.outbound_manager = Outbounds(events)
    runtime.routing_engine = Routing(events)
    runtime.studio_store = _Studio(document)
    return runtime, events


_DOCUMENT = {"inbounds": [{"tag": "VMESS+WS+NONE+5000", "protocol": "vmess"}],
             "outbounds": [{"tag": "DIRECT", "protocol": "freedom"},
                           {"tag": "DE", "protocol": "socks",
                            "settings": {"servers": [{"address": "127.0.0.1",
                                                      "port": 1094}]}}],
             "routing": {"rules": [{"type": "field",
                                    "inboundTag": ["VMESS+WS+NONE+5000"],
                                    "outboundTag": "DE"}]}}


def test_a_pure_mirror_of_a_restored_document_is_registered_not_redeployed() -> None:
    """The restored document is already live; deploying its mirror would
    translate the same graph a second time and restart the core twice."""
    runtime, events = _mirror_runtime(_DOCUMENT)

    deferred = asyncio.run(runtime._hydrate_network_policy())

    assert deferred == set()
    assert events == []                                  # nothing deployed
    assert [row.name for row in runtime.outbound_manager.rows] == ["zg-DE"]


def test_one_operator_row_brings_the_normal_deploy_back() -> None:
    runtime, events = _mirror_runtime(_DOCUMENT)
    runtime.kv.data["admin.routing.rules.v1"].append(
        {"name": "office only", "matcher": {"domains": ["office.example"]},
         "action": "route_to", "outbound": "zg-DE", "priority": 5, "enabled": True})

    asyncio.run(runtime._hydrate_network_policy())

    assert events and events[0][0] == "outbounds"


def test_without_a_document_routing_block_the_mirror_is_still_deployed() -> None:
    runtime, events = _mirror_runtime({"inbounds": [], "outbounds": []})

    asyncio.run(runtime._hydrate_network_policy())

    assert events and events[0] == ("outbounds", ["zg-DE"])
