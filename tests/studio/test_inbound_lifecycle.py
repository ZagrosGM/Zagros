"""Inbound lifecycle — identity, atomicity, idempotency.

Field reports this module pins shut:

* create sometimes answered "request failed (500)" while the inbound WAS
  created (persist happened before the core ever saw the document);
* one inbound created several times (double click / retry / timeout-retry);
* DUPLICATE inbounds with identical port/settings;
* deleting one inbound removed the WRONG one (the frontend computed an
  INDEX on a stale snapshot and patched positionally).

Root fixes under test here: stable tag identity + per-core mutation lock +
stage → materialize → persist (a refused candidate never reaches the store)
+ idempotent replay + 404/409 lifecycle mapping.

Run: pytest tests/studio/test_inbound_lifecycle.py -q
"""
from __future__ import annotations

import asyncio
import copy
import sys
import traceback
import types as _types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
if "app" not in sys.modules:
    _pkg = _types.ModuleType("app")
    _pkg.__path__ = [str(ROOT / "app")]
    sys.modules["app"] = _pkg

import pytest  # noqa: E402

from app.cores.types import Capability, CoreMetadata  # noqa: E402
from app.studio.jsonpatch import PatchOperation  # noqa: E402
from app.studio.service import (  # noqa: E402
    ConfigStudioService,
    InboundSpec,
    InMemoryStudioStore,
    StudioConflictError,
    StudioNotFoundError,
    StudioError,
)


class _StubDriver:
    """Metadata-only driver stand-in; ``apply_studio_document`` optionally
    rejects to pin the stage→materialize→persist atomicity."""

    def __init__(self, core_id: str = "stubcore", *, max_inbounds=None,
                 reject: str | None = None):
        self.metadata = CoreMetadata(
            id=core_id, name=core_id, description="",
            protocols=["vless"], capabilities=set(Capability),
            config_schema={},
            studio_inbounds_path="/inbounds",
        )
        if max_inbounds is not None:
            self.metadata.studio_max_inbounds = max_inbounds
        self._reject = reject
        self.applied: list[dict] = []

    async def apply_studio_document(self, doc):
        if self._reject:
            from app.cores.exceptions import CoreError

            raise CoreError(self._reject)
        self.applied.append(doc)


def _svc(seed: dict | None = None, *, driver: _StubDriver | None = None):
    driver = driver or _StubDriver()
    store = InMemoryStudioStore()
    if seed is not None:
        asyncio.run(store.save_document(driver.metadata.id, seed))
    return ConfigStudioService(store), store, driver


def _spec(tag="wg-1", port=1443, **settings):
    settings.setdefault("transport", "tcp")
    settings.setdefault("security", "none")
    return InboundSpec(tag=tag, listen="0.0.0.0", port=port,
                       protocol="vless", settings=settings)


def _tags(store, core_id="stubcore"):
    doc = asyncio.run(store.get_document(core_id))
    return [e["tag"] for e in (doc or {}).get("inbounds", [])]


# --------------------------------------------------------------------- #
# create once / idempotent replay / conflict
# --------------------------------------------------------------------- #

def test_create_once_persists_exactly_one():
    service, store, driver = _svc({"inbounds": []})
    result = asyncio.run(service.wizard_create(driver, _spec()))
    assert result.valid and result.changed
    assert _tags(store) == ["wg-1"]


def test_double_click_create_is_idempotent_no_duplicate():
    service, store, driver = _svc({"inbounds": []})
    first = asyncio.run(service.wizard_create(driver, _spec()))
    assert first.changed
    # the exact replay the frontend would send on a double click
    second = asyncio.run(service.wizard_create(driver, _spec()))
    assert second.valid and not second.changed
    assert "idempotent" in (second.detail or "")
    assert _tags(store) == ["wg-1"]  # still exactly one


def test_timeout_retry_after_success_does_not_duplicate():
    """The scary one from the field: the request timed out client-side but
    the server HAD completed; the retry must be a no-op, not a twin."""
    service, store, driver = _svc({"inbounds": []})
    first = asyncio.run(service.wizard_create(driver, _spec()))
    assert first.changed  # server actually done
    retry = asyncio.run(service.wizard_create(driver, _spec()))
    assert retry.valid and not retry.changed
    assert _tags(store) == ["wg-1"]


def test_same_tag_different_settings_is_a_loud_conflict():
    service, store, driver = _svc({"inbounds": []})
    asyncio.run(service.wizard_create(driver, _spec()))
    with pytest.raises(StudioConflictError) as ei:
        asyncio.run(service.wizard_stage_create(driver, _spec(port=2443)))
    assert "DIFFERENT settings" in str(ei.value)
    assert _tags(store) == ["wg-1"]  # refusal forked nothing


def test_concurrent_create_same_spec_serializes_to_one():
    service, store, driver = _svc({"inbounds": []})

    async def go():
        return await asyncio.gather(
            service.wizard_create(driver, _spec()),
            service.wizard_create(driver, _spec()),
        )

    r1, r2 = asyncio.run(go())
    assert r1.valid and r2.valid
    assert [r.changed for r in (r1, r2)].count(True) == 1  # one wrote, one replayed
    assert _tags(store) == ["wg-1"]


def test_concurrent_create_different_tags_both_survive():
    service, store, driver = _svc({"inbounds": []})

    async def go():
        return await asyncio.gather(
            service.wizard_create(driver, _spec("a-1", port=1001)),
            service.wizard_create(driver, _spec("b-1", port=1002)),
        )

    asyncio.run(go())
    assert sorted(_tags(store)) == ["a-1", "b-1"]


# --------------------------------------------------------------------- #
# delete — exactly the addressed identity, ghost ≠ success
# --------------------------------------------------------------------- #

def test_delete_removes_exactly_the_addressed_tag():
    seed = {"inbounds": [
        {"tag": "keep-1", "protocol": "vless", "port": 1111, "listen": "0.0.0.0",
         "transport": "tcp", "security": "none"},
        {"tag": "drop-1", "protocol": "vless", "port": 2222, "listen": "0.0.0.0",
         "transport": "tcp", "security": "none"},
        {"tag": "keep-2", "protocol": "vless", "port": 3333, "listen": "0.0.0.0",
         "transport": "tcp", "security": "none"},
    ]}
    service, store, driver = _svc(seed)
    result = asyncio.run(service.wizard_delete(driver, "drop-1"))
    assert result.valid
    assert _tags(store) == ["keep-1", "keep-2"]  # middle gone, order kept


def test_concurrent_deletes_of_two_tags_never_collide():
    """Two admins delete two different inbounds at once: with positional
    patches computed on the same snapshot the second delete hit the WRONG
    index (or lost). The lock + tag identity must land both exactly."""
    seed = {"inbounds": [
        {"tag": t, "protocol": "vless", "port": 1000 + i, "listen": "0.0.0.0",
         "transport": "tcp", "security": "none"}
        for i, t in enumerate(["t1", "t2", "t3", "t4"])
    ]}
    service, store, driver = _svc(seed)

    async def go():
        return await asyncio.gather(
            service.wizard_delete(driver, "t2"),
            service.wizard_delete(driver, "t4"),
        )

    asyncio.run(go())
    assert _tags(store) == ["t1", "t3"]


def test_delete_ghost_is_not_found_not_success():
    service, _store, driver = _svc({"inbounds": [
        {"tag": "real-1", "protocol": "vless", "port": 443, "listen": "0.0.0.0",
         "transport": "tcp", "security": "none"},
    ]})
    with pytest.raises(StudioNotFoundError) as ei:
        asyncio.run(service.wizard_stage_delete(driver, "ghost-9"))
    assert "ghost-9" in str(ei.value)


def test_delete_with_duplicate_tags_refuses_ambiguous_identity():
    """A document broken by an older version may carry twin tags — deleting
    by tag would be a coin flip; refuse loudly (409), delete nothing."""
    seed = {"inbounds": [
        {"tag": "twin", "protocol": "vless", "port": 1111, "listen": "0.0.0.0"},
        {"tag": "twin", "protocol": "vless", "port": 2222, "listen": "0.0.0.0"},
    ]}
    service, _store, driver = _svc(seed)
    with pytest.raises(StudioConflictError) as ei:
        asyncio.run(service.wizard_stage_delete(driver, "twin"))
    assert "ambiguous" in str(ei.value)


def test_delete_then_recreate_works():
    service, store, driver = _svc({"inbounds": []})
    asyncio.run(service.wizard_create(driver, _spec()))
    asyncio.run(service.wizard_delete(driver, "wg-1"))
    assert _tags(store) == []
    again = asyncio.run(service.wizard_create(driver, _spec()))
    assert again.valid and again.changed
    assert _tags(store) == ["wg-1"]


# --------------------------------------------------------------------- #
# update — ghost 404, rename clash 409, identical replay no-op
# --------------------------------------------------------------------- #

def test_update_ghost_is_not_found():
    service, _store, driver = _svc({"inbounds": []})
    with pytest.raises(StudioNotFoundError):
        asyncio.run(service.wizard_update(driver, "ghost", _spec("ghost")))


def test_update_rename_must_not_fork_a_twin():
    seed = {"inbounds": [
        {"tag": "a", "protocol": "vless", "port": 1111, "listen": "0.0.0.0",
         "transport": "tcp", "security": "none"},
        {"tag": "b", "protocol": "vless", "port": 2222, "listen": "0.0.0.0",
         "transport": "tcp", "security": "none"},
    ]}
    service, _store, driver = _svc(seed)
    with pytest.raises(StudioConflictError) as ei:
        asyncio.run(service.wizard_stage_update(driver, "a", _spec("b")))
    assert "clash" in str(ei.value)


# --------------------------------------------------------------------- #
# atomicity — a refused candidate must never reach the store
# --------------------------------------------------------------------- #

def test_materialize_failure_leaves_the_store_untouched():
    """candidate → materialize raises → NO persist (the '500 but created
    anyway' split). Route-shaped: wizard_create with a rejecting hook."""
    from app.cores.exceptions import CoreError

    service, store, driver = _svc({"inbounds": []})

    async def _reject(_doc):
        raise CoreError("core refused the doc")

    with pytest.raises(CoreError) as ei:
        asyncio.run(service.wizard_create(driver, _spec(), materialize=_reject))
    assert "core refused the doc" in str(ei.value)
    # the store still holds the ORIGINAL document — nothing half-created
    assert _tags(store) == []
    # and the identity check never saw a phantom: the retry can proceed
    from app.studio.service import InboundSpec as _IS
    ok = asyncio.run(service.wizard_create(driver, _IS(
        tag="wg-1", listen="0.0.0.0", port=1443, protocol="vless",
        settings={"transport": "tcp", "security": "none"})))
    assert ok.valid and ok.changed
    assert _tags(store) == ["wg-1"]


def test_single_listener_replace_semantics_kept_under_lock():
    driver = _StubDriver(max_inbounds=1)
    service, store, _ = _svc({"inbounds": [
        {"tag": "old", "protocol": "vless", "port": 1, "listen": "0.0.0.0",
         "transport": "udp", "security": "none"},
    ]}, driver=driver)
    result = asyncio.run(service.wizard_create(driver, _spec("new-tune")))
    assert result.valid and result.changed
    assert _tags(store) == ["new-tune"]  # ONE listener, reconfigured


def test_single_listener_identical_replay_is_a_noop():
    driver = _StubDriver(max_inbounds=1)
    seed = {"inbounds": [
        {"tag": "wg-1", "protocol": "vless", "port": 1443, "listen": "0.0.0.0",
         "transport": "tcp", "security": "none"},
    ]}
    service, _store, _ = _svc(seed, driver=driver)
    result = asyncio.run(service.wizard_stage_create(driver, _spec()))
    assert result.valid and not result.changed


# --------------------------------------------------------------------- #
# misc parity — generic apply stays atomic & staged
# --------------------------------------------------------------------- #

def test_stage_apply_persists_nothing_until_committed():
    service, store, driver = _svc({"inbounds": [], "log": {"loglevel": "warning"}})
    result = asyncio.run(service.stage_apply(driver, [
        PatchOperation(op="replace", path="/log/loglevel", value="debug"),
    ]))
    assert result.valid and result.document["log"]["loglevel"] == "debug"
    doc = asyncio.run(store.get_document("stubcore"))
    assert doc["log"]["loglevel"] == "warning"  # not persisted yet
    asyncio.run(service.persist(driver, result.document))
    doc = asyncio.run(store.get_document("stubcore"))
    assert doc["log"]["loglevel"] == "debug"


def test_apply_operations_materialize_hook_gates_persistence():
    from app.cores.exceptions import CoreError

    service, store, driver = _svc({"inbounds": [], "log": {"loglevel": "warning"}})

    async def _reject(_doc):
        raise CoreError("engine down")

    with pytest.raises(CoreError):
        asyncio.run(service.apply_operations(driver, [
            PatchOperation(op="replace", path="/log/loglevel", value="debug"),
        ], materialize=_reject))
    doc = asyncio.run(store.get_document("stubcore"))
    assert doc["log"]["loglevel"] == "warning"  # refused candidate never stored
    # without a hook the same patch commits
    ok = asyncio.run(service.apply_operations(driver, [
        PatchOperation(op="replace", path="/log/loglevel", value="debug"),
    ]))
    assert ok.valid
    doc = asyncio.run(store.get_document("stubcore"))
    assert doc["log"]["loglevel"] == "debug"


# --------------------------------------------------------------------- #
# edit preservation — flat, native, and raw/legacy documents
# --------------------------------------------------------------------- #

def test_flat_update_preserves_unknown_and_write_only_fields_but_clears_known_ones():
    seed = {"inbounds": [{
        "tag": "raw", "protocol": "vless", "listen": "0.0.0.0", "port": 1111,
        "transport": "tcp", "security": "none", "path": "/old",
        "password": "write-only-secret", "future_setting": {"keep": True},
    }]}
    driver = _StubDriver(core_id="xray")
    service, _store, _ = _svc(seed, driver=driver)
    spec = InboundSpec(
        tag="raw", protocol="vless", listen="0.0.0.0", port=2222,
        settings={"transport": "tcp", "security": "none"},
    )
    result = asyncio.run(service.wizard_update(driver, "raw", spec))
    assert result.valid, result.errors
    entry = result.document["inbounds"][0]
    assert entry["port"] == 2222
    assert entry["future_setting"] == {"keep": True}
    assert entry["password"] == "write-only-secret"
    assert "path" not in entry  # a known optional field was deliberately cleared


def test_native_xray_common_edit_preserves_nested_and_unknown_settings():
    native = {
        "tag": "Shadowsocks TCP", "protocol": "shadowsocks", "listen": "0.0.0.0",
        "port": 1080, "settings": {"clients": [], "network": "tcp"},
        "streamSettings": {"network": "tcp", "security": "none",
                           "sockopt": {"mark": 7007}},
        "future_raw": {"keep": [1, 2, 3]},
    }
    driver = _StubDriver(core_id="xray")
    service, store, _ = _svc({"inbounds": [native]}, driver=driver)
    spec = InboundSpec(
        tag="Shadowsocks TCP", protocol="shadowsocks", listen="0.0.0.0",
        port=1081, settings={}, preserve_existing=True,
    )
    # Preview is the same tagged update and never persists by itself.
    preview = asyncio.run(service.wizard_preview_update_inbound(driver, "Shadowsocks TCP", spec))
    assert preview.valid, preview.errors
    assert preview.document["inbounds"][0]["port"] == 1081
    assert asyncio.run(store.get_document("xray"))["inbounds"][0]["port"] == 1080

    result = asyncio.run(service.wizard_update(driver, "Shadowsocks TCP", spec))
    assert result.valid, result.errors
    entry = result.document["inbounds"][0]
    assert entry["port"] == 1081
    assert entry["settings"] == native["settings"]
    assert entry["streamSettings"] == native["streamSettings"]
    assert entry["future_raw"] == native["future_raw"]
    assert "transport" not in entry and "security" not in entry


def test_native_singbox_common_edit_uses_listen_port_without_flat_aliases():
    native = {
        "type": "shadowsocks", "tag": "ss-native", "listen": "0.0.0.0",
        "listen_port": 8388, "method": "aes-256-gcm",
        "users": [{"name": "1.alice", "password": "secret"}],
        "future_native": {"keep": True},
    }
    driver = _StubDriver(core_id="sing-box")
    service, _store, _ = _svc({"inbounds": [native]}, driver=driver)
    spec = InboundSpec(
        tag="ss-native", protocol="shadowsocks", listen="0.0.0.0",
        port=8389, settings={}, preserve_existing=True,
    )
    result = asyncio.run(service.wizard_update(driver, "ss-native", spec))
    assert result.valid, result.errors
    entry = result.document["inbounds"][0]
    assert entry["listen_port"] == 8389
    assert entry["type"] == "shadowsocks"
    assert entry["method"] == "aes-256-gcm"
    assert entry["users"] == native["users"]
    assert entry["future_native"] == {"keep": True}
    assert "port" not in entry and "protocol" not in entry


def test_raw_preservation_never_writes_a_ui_fallback_protocol():
    seed = {"inbounds": [{
        "tag": "legacy-raw", "listen": "0.0.0.0", "port": 1001,
        "custom_native": {"keep": True},
    }]}
    service, store, driver = _svc(seed)
    spec = InboundSpec(
        tag="legacy-raw", protocol="unknown", listen="0.0.0.0", port=1002,
        settings={}, preserve_existing=True,
    )
    result = asyncio.run(service.wizard_update(driver, "legacy-raw", spec))
    assert result.valid, result.errors
    entry = result.document["inbounds"][0]
    assert entry["port"] == 1002
    assert "protocol" not in entry
    assert entry["custom_native"] == {"keep": True}

    # Even when a protocol exists, preservation does not convert it merely
    # because the blueprint lookup failed in the browser.
    seed["inbounds"][0]["protocol"] = "legacy-proto"
    service, store, driver = _svc(seed)
    result = asyncio.run(service.wizard_update(driver, "legacy-raw", spec))
    assert result.valid, result.errors
    assert result.document["inbounds"][0]["protocol"] == "legacy-proto"


def test_singbox_legacy_port_key_and_generic_settings_are_preserved():
    native = {
        "type": "shadowsocks", "tag": "ss-legacy", "listen": "0.0.0.0",
        "port": 8388, "method": "aes-256-gcm",
        "settings": {"native": True}, "future_native": {"keep": True},
    }
    driver = _StubDriver(core_id="sing-box")
    service, _store, _ = _svc({"inbounds": [native]}, driver=driver)
    spec = InboundSpec(
        tag="ss-legacy", protocol="shadowsocks", listen="0.0.0.0", port=8389,
        settings={}, preserve_existing=True,
    )
    result = asyncio.run(service.wizard_update(driver, "ss-legacy", spec))
    assert result.valid, result.errors
    entry = result.document["inbounds"][0]
    assert entry["port"] == 8389
    assert "listen_port" not in entry
    assert entry["type"] == "shadowsocks"
    assert entry["settings"] == {"native": True}
    assert entry["future_native"] == {"keep": True}


def test_native_raw_edit_replaces_nested_settings_but_locks_protocol():
    native = {
        "tag": "ss-native", "protocol": "shadowsocks", "listen": "0.0.0.0",
        "port": 8388, "settings": {"clients": [], "network": "tcp"},
        "streamSettings": {"network": "tcp", "security": "none"},
        "future_raw": {"keep": [1, 2]},
    }
    driver = _StubDriver(core_id="xray")
    service, _store, _ = _svc({"inbounds": [native]}, driver=driver)
    raw = copy.deepcopy(native)
    raw["listen"] = "127.0.0.1"
    raw["port"] = 9443
    raw["settings"] = {"clients": [{"email": "new", "method": "xchacha20-ietf-poly1305"}],
                       "network": "udp"}
    raw["streamSettings"]["sockopt"] = {"mark": 42}
    spec = InboundSpec(
        tag="ss-native", protocol="shadowsocks", listen="127.0.0.1", port=9443,
        raw=raw,
    )
    result = asyncio.run(service.wizard_update(driver, "ss-native", spec))
    assert result.valid, result.errors
    entry = result.document["inbounds"][0]
    assert entry["settings"] == raw["settings"]
    assert entry["streamSettings"] == raw["streamSettings"]
    assert entry["future_raw"] == native["future_raw"]
    assert entry["protocol"] == "shadowsocks"

    changed_identity = copy.deepcopy(raw)
    changed_identity["protocol"] = "trojan"
    with pytest.raises(StudioError, match="cannot be changed"):
        asyncio.run(service.wizard_update(
            driver, "ss-native",
            InboundSpec(tag="ss-native", protocol="shadowsocks", port=9443,
                        raw=changed_identity),
        ))


def test_native_singbox_raw_edit_preserves_native_port_shape_and_locks_type():
    native = {
        "type": "shadowsocks", "tag": "ss-native", "listen": "0.0.0.0",
        "listen_port": 8388, "method": "aes-256-gcm",
        "users": [{"name": "old", "password": "old"}],
        "future_native": {"keep": True},
    }
    driver = _StubDriver(core_id="sing-box")
    service, _store, _ = _svc({"inbounds": [native]}, driver=driver)
    raw = copy.deepcopy(native)
    raw["listen_port"] = 9443
    raw["method"] = "2022-blake3-aes-128-gcm"
    raw["users"] = [{"name": "new", "password": "new-secret"}]
    spec = InboundSpec(
        tag="ss-native", protocol="shadowsocks", listen="0.0.0.0", port=9443,
        raw=raw,
    )
    result = asyncio.run(service.wizard_update(driver, "ss-native", spec))
    assert result.valid, result.errors
    entry = result.document["inbounds"][0]
    assert entry["listen_port"] == 9443 and "port" not in entry
    assert entry["method"] == raw["method"] and entry["users"] == raw["users"]
    assert entry["type"] == "shadowsocks" and "protocol" not in entry

    changed_identity = copy.deepcopy(raw)
    changed_identity["type"] = "vless"
    with pytest.raises(StudioError, match="cannot be changed"):
        asyncio.run(service.wizard_update(
            driver, "ss-native",
            InboundSpec(tag="ss-native", protocol="shadowsocks", port=9443,
                        raw=changed_identity),
        ))


@pytest.mark.parametrize("core_id,native", [
    ("xray", {
        "tag": "ss-original", "protocol": "shadowsocks", "listen": "0.0.0.0",
        "port": 8388, "settings": {"clients": [{"email": "alice", "password": "secret"}]},
        "streamSettings": {"network": "tcp", "security": "none"},
    }),
    ("sing-box", {
        "type": "shadowsocks", "tag": "ss-original", "listen": "0.0.0.0",
        "listen_port": 8388, "method": "aes-256-gcm",
        "users": [{"name": "alice", "password": "secret"}],
    }),
])
def test_native_clone_preserves_configuration_and_delete_uses_stable_tag(core_id, native):
    driver = _StubDriver(core_id=core_id)
    service, store, _ = _svc({"inbounds": [native]}, driver=driver)
    cloned = copy.deepcopy(native)
    cloned["tag"] = "ss-clone"
    if "listen_port" in cloned:
        cloned["listen_port"] = 9443
    else:
        cloned["port"] = 9443
    spec = InboundSpec(
        tag="ss-clone", protocol="shadowsocks", listen="0.0.0.0", port=9443,
        raw=cloned,
    )
    result = asyncio.run(service.wizard_create(driver, spec))
    assert result.valid, result.errors
    rows = asyncio.run(store.get_document(core_id))["inbounds"]
    assert [row["tag"] for row in rows] == ["ss-original", "ss-clone"]
    assert rows[0] == native
    assert rows[1]["settings" if core_id == "xray" else "users"] == (
        cloned["settings"] if core_id == "xray" else cloned["users"]
    )
    asyncio.run(service.wizard_delete(driver, "ss-original"))
    rows = asyncio.run(store.get_document(core_id))["inbounds"]
    assert [row["tag"] for row in rows] == ["ss-clone"]
    assert rows[0]["tag"] == "ss-clone"


def test_raw_create_materialization_failure_does_not_persist_clone():
    from app.cores.exceptions import CoreError

    native = {
        "tag": "raw-clone", "protocol": "vless", "listen": "0.0.0.0",
        "port": 9443, "settings": {"id": "secret-uuid"},
        "streamSettings": {"network": "tcp"},
    }
    driver = _StubDriver(reject="core refused raw clone")
    service, store, _ = _svc({"inbounds": []}, driver=driver)
    spec = InboundSpec(
        tag="raw-clone", protocol="vless", listen="0.0.0.0", port=9443,
        raw=native,
    )
    with pytest.raises(CoreError, match="refused raw clone"):
        asyncio.run(service.wizard_create(driver, spec, materialize=driver.apply_studio_document))
    assert asyncio.run(store.get_document("stubcore")) == {"inbounds": []}


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
