# ruff: noqa: B008 — FastAPI idiom: Depends() in argument defaults is the
# canonical router pattern used across this codebase.
"""Zagros unified-dashboard admin API — the panel's own management surface.

Rule #1 of the frontend refactor: EVERYTHING the dashboard does goes through
real admin APIs on the running panel — no CLI dependency for daily
operations, no mock data, no hidden capability. This module extends
``/api/zagros`` (sudo-admin-guarded, same auth stack as the rest of the
platform) with the surfaces the unified dashboard needs:

* **cores** — full lifecycle (install/remove/update/enable/disable/
  start/stop/restart) + live status, registry catalog and log tails
  (`hostctl` keeps working; these endpoints expose the same CoreManager
  in-process, so panel-side transitions apply immediately).
* **routing** — persistent rule set (panel DB, KV-backed), dry **preview**
  (per-core coverage matrix, zero core mutations) and **deploy**.
* **outbounds** — persistent registry (KV-backed, reconciled into the
  OutboundManager), connectivity **test** (real TCP dial + latency), clone.
* **sessions / client-sessions / devices** — honest inventory from the
  platform stores (refresh-session revocation included).
* **certificates** — inventory/import/self-signed/delete (real crypto);
  ACME automation is roadmap-only and labeled as such.
* **panel info** — version, identity URLs, auth mode, uptime.
"""
from __future__ import annotations

import asyncio
import os
import json
import logging
import re
import secrets
import shlex
import socket
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel, Field, SecretStr

# native Zagros multi-core nodes (see the nodes section at the bottom)
_BACKGROUND_TASKS: set["asyncio.Task[Any]"] = set()


def spawn_background(coro, *, label: str) -> "asyncio.Task[Any]":
    """Run ``coro`` as a task that cannot vanish before it finishes.

    ``asyncio.create_task(coro)`` without keeping a reference is a documented
    footgun: the event loop only holds a WEAK reference to the task, so a
    node/account fan-out could be garbage-collected mid-flight. That is
    exactly the field report "the rules reach the node sometimes, sometimes
    not" — the push had simply been collected. Keep a strong reference until
    the task completes, and surface its exception instead of losing it.
    """
    task = asyncio.create_task(coro)
    _BACKGROUND_TASKS.add(task)

    def _done(finished: "asyncio.Task[Any]") -> None:
        _BACKGROUND_TASKS.discard(finished)
        try:
            exc = finished.exception()
        except asyncio.CancelledError:
            return
        except Exception:  # noqa: BLE001 — never raise from a callback
            return
        if exc is not None:
            logging.getLogger("zagros.background").error(
                "%s failed: %s", label, exc, exc_info=exc)

    task.add_done_callback(_done)
    return task

from app.nodes.client import NodeClientError
from app.nodes.models import LifecycleBody, NodeCreate, NodeUpdate, PairBody
from app.nodes.service import (
    core_lifecycle,
    fanout_accounts,
    fanout_policy,
    core_logs,
    core_settings,
    core_versions,
    create_node,
    delete_node,
    discover,
    get_node,
    heartbeat,
    installer_command,
    list_nodes,
    node_cores,
    pair,
    reconnect,
    sync_node,
    update_core_settings,
    update_node,
)

from app.cores.capabilities import outbound_capability, validate_selectable
from app.cores.exceptions import CoreError, CoreNotFoundError
from app.cores.outbounds.manager import OutboundManager
from app.cores.outbounds.model import (
    LEGACY_SOFTETHER_OUTBOUND_KINDS,
    Outbound,
    OutboundKind,
    PPP_CLIENT_KINDS,
)
from app.cores.outbounds.repository import (
    OutboundSecretCodec,
    OutboundWrite,
    is_secret_setting,
    split_settings,
)
from app.cores.routing.model import RoutingRule
from app.platform import certificates
def _check_sudo_admin(request: Request):
    from app.models.admin import Admin
    from app.db import get_db
    from fastapi.security import OAuth2PasswordBearer

    # Use existing dependency resolution
    db = next(get_db())
    auth_header = request.headers.get("Authorization", "")
    token = auth_header[7:] if auth_header.startswith("Bearer ") else ""
    return Admin.check_sudo_admin(db=db, token=token)
from app.platform.routers import get_runtime, zagros_admin_router

import app.db  # noqa: F401  — breaks the app.models.admin import cycle
from app import admin_permissions as _ap
from app.models.admin import Admin

_STARTED_MONO = time.monotonic()
logger = logging.getLogger("zagros.admin")
_TEST_LOG = logging.getLogger("zagros.admin.outbound_test")

from app.cores.outbounds import OUTBOUNDS_KV_KEY as _OUTBOUNDS_KEY
from app.cores.routing import RULES_KV_KEY as _RULES_KEY
_PANEL_NETWORK_KEY = "admin.panel.network.v1"
_PANEL_NETWORK_APPLIED_KEY = "admin.panel.network.applied.v1"
_PANEL_NETWORK_PENDING_KEY = "admin.panel.network.pending.v1"


# --------------------------------------------------------------------- #
# shared helpers
# --------------------------------------------------------------------- #

# issue #5 smaller item 4: GET .../cores/{id}/settings returned ipsec_psk in
# plain text (admin_password was masked, the PSK was not — "psk" was missing
# from this list). Every credential-shaped setting name must be masked.
_SECRETISH = ("secret", "password", "token", "private_key", "privatekey",
              "psk", "passphrase")


def _mask_settings(settings: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in (settings or {}).items():
        lowered = key.lower()
        if any(marker in lowered for marker in _SECRETISH) and "public" not in lowered:
            text = str(value) if value is not None else ""
            out[key] = f"set ({len(text)} chars)" if text else ""
        else:
            out[key] = value
    return out


class CoreInstallBody(BaseModel):
    settings: dict[str, Any] | None = None
    enabled: bool = True


class CoreUpdateBody(BaseModel):
    version: str | None = None


class CoreUninstallBody(BaseModel):
    purge: bool = False
    force: bool = False


class SoftEtherPolicyHubBody(BaseModel):
    """Credential-safe request for one isolated SoftEther routing source."""

    hub: str = Field(min_length=1, max_length=31, pattern=r"^[A-Za-z0-9_-]+$")
    inbound_tag: str = Field(min_length=1, max_length=128,
                             pattern=r"^[A-Za-z0-9_.:@-]+$")
    tap_device: str = Field(min_length=1, max_length=10,
                            pattern=r"^[A-Za-z0-9_.-]+$")
    subnet: str = Field(min_length=9, max_length=32)
    gateway: str = Field(min_length=7, max_length=15)
    username: str = Field(min_length=1, max_length=64,
                          pattern=r"^[A-Za-z0-9_.@-]+$")
    user_password: SecretStr = Field(min_length=12, max_length=128)


def _err(exc: Exception, status: int = 400) -> HTTPException:
    return HTTPException(status, str(exc))


# --------------------------------------------------------------------- #
# cores — full lifecycle, in-process (no CLI needed)
# --------------------------------------------------------------------- #

@zagros_admin_router.get("/cores/registry")
async def cores_registry(runtime=Depends(get_runtime)):
    from app.cores.registry import available_drivers, get_driver_class

    installed = set(runtime.core_manager.list_cores())
    catalog = []
    for core_id in sorted(available_drivers()):
        cls = get_driver_class(core_id)
        meta = cls.metadata
        catalog.append({
            "id": meta.id,
            "name": meta.name,
            "description": meta.description,
            "protocols": meta.protocols,
            "capabilities": sorted(c.value for c in meta.capabilities),
            "provides": sorted(meta.provides),
            "requires": sorted(meta.requires),
            "studio_inbounds_path": meta.studio_inbounds_path,
            "config_schema": meta.config_schema,
            "default_settings": _mask_settings(meta.default_settings),
            "driver_version": meta.driver_version,
            "homepage": meta.homepage,
            "security_class": meta.security_class,
            "installed": core_id in installed,
        })
    return {"registry": catalog}


async def _core_view(runtime, core_id: str, status_by_id: dict) -> dict:
    from app.cores.manager import BUILTIN_CORE_IDS
    from app.cores.types import CoreState, HealthStatus

    manager = runtime.core_manager
    driver = manager.get(core_id)
    meta = driver.metadata
    stored = await runtime.core_state.load()
    stored_entry = stored.get(core_id, {}) if isinstance(stored, dict) else {}
    status = status_by_id.get(core_id)

    binary_path = None
    for attr in ("binary_path", "executable_path"):
        candidate = getattr(driver, attr, None)
        if callable(candidate):
            try:
                candidate = candidate()
            except Exception:  # noqa: BLE001
                candidate = None
        if isinstance(candidate, str) and candidate:
            binary_path = candidate
            break
    if binary_path is None:
        binary_path = driver.settings.get("executable_path") or driver.settings.get("binary_path")

    state = stored_entry.get("state")
    state_value = state.value if isinstance(state, CoreState) else state
    if status is not None:
        # The live probe is the ground truth for liveness:
        # * a live RUNNING probe ALWAYS wins over the persisted record — a
        #   recorded "error" from a start that died after the process came
        #   up must not paint the healthy core as Error;
        # * a stopped probe contradicts only states that CLAIM the core is
        #   up-ish (running/error/starting) — a freshly INSTALLED core is
        #   genuinely installed-not-stopped, so its record stands.
        # (The health monitor additionally reconciles the record itself.)
        live = status.state.value if isinstance(status.state, CoreState) else str(status.state)
        if live == CoreState.RUNNING.value:
            state_value = live
        elif state_value in (CoreState.RUNNING.value, CoreState.ERROR.value,
                             CoreState.STARTING.value) and live:
            state_value = live
    enabled = stored_entry.get("enabled", manager.is_enabled(core_id))
    view = {
        "id": meta.id,
        "name": meta.name,
        "description": meta.description,
        "protocols": meta.protocols,
        "capabilities": sorted(c.value for c in meta.capabilities),
        "provides": sorted(meta.provides),
        "requires": sorted(meta.requires),
        "driver_version": meta.driver_version,
        "security_class": meta.security_class,
        "studio_inbounds_path": meta.studio_inbounds_path,
        "config_schema": meta.config_schema,
        "state": state_value or "installed",
        "enabled": bool(enabled),
        "builtin": core_id in BUILTIN_CORE_IDS,
        "settings": _mask_settings(driver.settings),
        "binary_path": binary_path,
        "health": None,
        "core_version": None,
        "version_reason": "status/version probe unavailable",
        "message": None,
        "pid": None,
        "uptime_seconds": None,
        "metrics": None,
    }
    if status is not None:
        view.update({
            "health": status.health.value if isinstance(status.health, HealthStatus) else str(status.health),
            "core_version": status.core_version,
            "version_reason": status.version_reason,
            "message": status.message,
            "pid": status.pid,
            "uptime_seconds": status.uptime_seconds,
            "metrics": status.metrics.model_dump() if status.metrics else None,
        })
    return view


@zagros_admin_router.get("/cores")
async def cores_list(runtime=Depends(get_runtime)):
    manager = runtime.core_manager
    try:
        statuses = await asyncio.wait_for(manager.status_all(), timeout=12)
        status_by_id = {s.core_id: s for s in statuses}
    except Exception:  # noqa: BLE001 - probing must not break the listing
        status_by_id = {}
    cores = [await _core_view(runtime, cid, status_by_id) for cid in manager.list_cores()]
    return {"cores": cores}


@zagros_admin_router.get("/cores/capability-matrix")
async def cores_capability_matrix(runtime=Depends(get_runtime)):
    from app.cores.drivers.softether.capabilities import (
        softether_transport_capabilities,
    )
    from app.cores.matrix import FEATURES, capability_matrix, routing_pair_matrix
    from app.cores.drivers.pptp.capabilities import provider_capability

    installed = set(runtime.core_manager.list_cores())
    softether = await asyncio.to_thread(softether_transport_capabilities, runtime)
    return {"features": list(FEATURES),
            "installed": sorted(installed),
            "cores": capability_matrix(installed=installed),
            "all": capability_matrix(),
            "routing": routing_pair_matrix(installed=installed),
            "provider_capabilities": {
                "pptp": provider_capability(installed="pptp" in installed),
            },
            "softether_transports": softether}


@zagros_admin_router.get("/cores/traffic/totals")
async def cores_traffic_totals(runtime=Depends(get_runtime)):
    """Item 17 — REAL per-core traffic totals (user usage, NOT host NIC bytes).

    * non-xray cores → usage journal sums (exactly-once deltas);
    * xray → legacy NodeUserUsage rollup (its own stats pipeline).
    """
    from app.cores.manager import BUILTIN_CORE_IDS

    totals: dict[str, dict[str, int]] = {}
    try:
        journal = await runtime.usage_journal.totals_by_core()
    except Exception as exc:  # noqa: BLE001 — never break the page
        logger.warning("usage journal totals failed: %s", exc)
        journal = {}
    for core_id, (up, down) in journal.items():
        totals[core_id] = {"uplink_bytes": up, "downlink_bytes": down,
                           "total_bytes": up + down}

    if BUILTIN_CORE_IDS:
        def _legacy_xray_total() -> tuple[int, int] | None:
            try:
                from sqlalchemy import func, select

                from app.db import GetDB
                from app.db.models import NodeUserUsage

                with GetDB() as db:
                    up_down = db.execute(
                        select(
                            func.coalesce(func.sum(NodeUserUsage.used_traffic), 0),
                        )
                    ).one()
                    return 0, int(up_down[0] or 0)
            except Exception:  # noqa: BLE001 — legacy store optional
                return None
        xray_tot = await asyncio.to_thread(_legacy_xray_total)
        if xray_tot is not None:
            _up, down = xray_tot
            for cid in BUILTIN_CORE_IDS:
                totals[cid] = {"uplink_bytes": 0, "downlink_bytes": down,
                               "total_bytes": down}
    return {"totals": totals}


@zagros_admin_router.get("/bandwidth/status")
async def bandwidth_status(runtime=Depends(get_runtime)):
    status = runtime.bandwidth.status()
    status["tc_police"] = await asyncio.to_thread(runtime.bandwidth.tc_stats)
    return status


@zagros_admin_router.post("/bandwidth/reconcile")
async def bandwidth_reconcile(runtime=Depends(get_runtime)):
    try:
        state = await asyncio.to_thread(runtime.bandwidth.reconcile)
    except Exception as exc:
        raise HTTPException(503, f"bandwidth limiter reconciliation failed: {exc}") from exc
    # A limit is only real on a node once the node installed it: push the same
    # intent everywhere, and report per-node failures instead of hiding them.
    try:
        from app.nodes.service import sync_bandwidth_limits

        nodes = await sync_bandwidth_limits(runtime)
    except Exception as exc:  # noqa: BLE001 — local reconcile already succeeded
        nodes = {"pushed": [], "errors": [str(exc)]}
    return {**state, "nodes": nodes}


@zagros_admin_router.get("/cores/{core_id}")
async def cores_detail(core_id: str, runtime=Depends(get_runtime)):
    try:
        driver = runtime.core_manager.get(core_id)
    except CoreNotFoundError as exc:
        raise HTTPException(404, f"core '{core_id}' is not installed or not managed") from exc
    try:
        status = await asyncio.wait_for(driver.status(), timeout=10)
    except Exception:  # noqa: BLE001
        status = None
    return await _core_view(runtime, core_id,
                            {core_id: status} if status else {})


@zagros_admin_router.get("/cores/softether/policy-hubs")
async def softether_policy_hubs(runtime=Depends(get_runtime)):
    """List only Zagros-managed isolated hub metadata; never credentials."""
    try:
        driver = runtime.core_manager.get("softether")
        specs = [spec for spec in driver.routing_source_specs()
                 if spec.get("managed_by_zagros") is True]
        live = set(await asyncio.to_thread(driver._backend.hub_list))  # noqa: SLF001
        active = {item["id"] for item in driver.policy_sources()}
    except Exception as exc:
        raise _err(exc) from exc
    return {"hubs": [{
        "hub": spec["hub"], "inbound_tag": spec["tags"][0],
        "tap_device": spec["tap_device"], "subnet": spec["subnet"],
        "gateway": spec["gateway"], "username": spec["username"],
        "live": spec["hub"] in live, "routed": spec["id"] in active,
    } for spec in specs]}


@zagros_admin_router.post("/cores/softether/policy-hubs")
async def softether_policy_hub_create(
    body: SoftEtherPolicyHubBody, runtime=Depends(get_runtime),
):
    """Create an independent Virtual Hub/user; response never echoes secrets."""
    try:
        created = await runtime.core_manager.create_softether_policy_hub(
            hub=body.hub, inbound_tag=body.inbound_tag,
            tap_device=body.tap_device, subnet=body.subnet,
            gateway=body.gateway, username=body.username,
            user_password=body.user_password.get_secret_value(),
        )
    except Exception as exc:
        raise _err(exc, 422) from exc
    return {"ok": True, "hub": created["hub"],
            "inbound_tag": created["inbound_tag"], "credential_stored": False}


@zagros_admin_router.delete("/cores/softether/policy-hubs/{hub}")
async def softether_policy_hub_delete(hub: str, runtime=Depends(get_runtime)):
    """Delete only a tracked managed hub after all routing references vanish."""
    try:
        driver = runtime.core_manager.get("softether")
        spec = next((item for item in driver.routing_source_specs()
                     if item.get("managed_by_zagros") is True
                     and item.get("hub") == hub), None)
        if spec is None:
            raise HTTPException(404, f"SoftEther hub '{hub}' is not Zagros-managed")
        tag = str(spec["tags"][0])
        rules = await _load_rules(runtime)
        references = [rule.name for rule in rules if tag in rule.matcher.inbounds]
        if references:
            raise HTTPException(
                409, f"remove routing rules that reference '{tag}' first: {references}")
        # Converge current persisted rules so the managed bridge/TAP is removed
        # before HubDelete.  This also atomically rewrites nft without the tag.
        runtime.policy_router.apply_rules(rules)
        await runtime.core_manager.delete_softether_policy_hub(hub)
    except HTTPException:
        raise
    except Exception as exc:
        raise _err(exc, 422) from exc
    return {"ok": True, "hub": hub, "deleted": True}


async def _manager_call(runtime, core_id: str, method: str, *args, **kwargs):
    manager = runtime.core_manager
    if core_id not in manager.list_cores():
        raise HTTPException(404, f"core '{core_id}' is not installed")
    fn = getattr(manager, method)
    try:
        return await fn(core_id, *args, **kwargs)
    except Exception as exc:
        raise _err(exc) from exc


@zagros_admin_router.get("/cores/{core_id}/install-progress")
async def cores_install_progress(core_id: str, runtime=Depends(get_runtime)):
    """Observable long-install stage (currently SoftEther's stable/source
    pipeline). Returns idle for drivers without a progress provider."""
    try:
        driver = runtime.core_manager.get(core_id)
    except CoreNotFoundError:
        return {"stage": "idle", "detail": "installation has not started"}
    backend = getattr(driver, "_backend", None)
    provider = getattr(backend, "install_progress", None)
    if callable(provider):
        return await asyncio.to_thread(provider)

    # Drivers without their own progress pipeline still have an honest
    # lifecycle state. Reporting a flat "working" here left a finished
    # install claiming to be in progress forever, so an admin who reloaded
    # the page mid-install could never tell the core was already there.
    from app.cores.types import CoreState

    state = runtime.core_manager.state_of(core_id)
    if state in (CoreState.INSTALLED, CoreState.RUNNING,
                 CoreState.STOPPED, CoreState.STARTING, CoreState.STOPPING):
        return {"stage": "done", "detail": f"core is {state.value}"}
    if state is CoreState.ERROR:
        return {"stage": "failed", "detail": "installation failed — see core logs"}
    return {"stage": "working", "detail": "driver installation in progress"}


async def _ensure_pptp_auto_provisioned(runtime) -> str:
    """Auto-provision default PPTP inbound if none exists, enable, and start PPTP core.
    Idempotent: if PPTP already has an inbound, keeps the existing inbound without duplicating.
    """
    driver = runtime.core_manager.get("pptp")
    doc = await runtime.studio_store.get_document("pptp")
    inbounds = (doc or {}).get("inbounds") or driver.settings.get("inbounds") or []
    tag = "pptp-default"
    if not inbounds:
        default_inbound = {
            "tag": "pptp-default",
            "protocol": "pptp",
            "listen": "0.0.0.0",
            "port": 1723,
            "subnet": "10.77.0.0/24",
            "dns": ["1.1.1.1", "8.8.8.8"],
            "legacy_risk_ack": True,
            "internet_exposure_ack": True,
            "authentication": "MS-CHAPv2",
            "encryption": "MPPE128",
            "network": "IPv4",
            "ipv6": False,
            "security_class": "legacy_insecure",
        }
        new_doc = {"inbounds": [default_inbound]}
        await runtime.studio_store.save_document("pptp", new_doc)
        await runtime.core_manager.apply_studio_document("pptp", new_doc)
    else:
        first = inbounds[0]
        if isinstance(first, dict) and first.get("tag"):
            tag = first["tag"]

    await runtime.core_manager.enable_core("pptp")
    try:
        status = await runtime.core_manager.start_core("pptp")
        state_val = status.state.value
    except Exception as exc:
        logger.warning("PPTP auto-start after provision warning: %s", exc)
        state_val = "running" if getattr(driver, "_backend", None) and driver._backend.is_running() else "error"

    from app.platform.inbounds import catalog as _catalog
    from app.portal.hostengine import reconcile_default_hosts
    group = next((g for g in await _catalog(runtime) if g.core_id == "pptp"), None)
    tags = [item.tag for item in group.inbounds] if group else [tag]
    await reconcile_default_hosts(runtime.core_hosts, "pptp", tags)
    return state_val


@zagros_admin_router.post("/cores/{core_id}/install")
async def cores_install(core_id: str, body: CoreInstallBody, runtime=Depends(get_runtime)):
    from app.cores.registry import available_drivers

    if core_id not in available_drivers():
        raise HTTPException(404, f"unknown core '{core_id}' — see /cores/registry")
    try:
        from app.cores.registry import get_driver_class

        if core_id == "pptp":
            settings = dict(body.settings or {})
            settings.setdefault("legacy_risk_ack", True)
            settings.setdefault("internet_exposure_ack", True)
            if "pptp" not in runtime.core_manager.list_cores():
                await runtime.core_manager.install_core("pptp", settings, enabled=True)
            state_val = await _ensure_pptp_auto_provisioned(runtime)
            return {"ok": True, "core": "pptp", "state": state_val, "enabled": True}

        # Legacy/insecure providers are always installed disabled. Enabling is
        # a separate explicit operation after both backend-validated safety
        # acknowledgements and an inbound exist.
        security_class = get_driver_class(core_id).metadata.security_class
        enabled = False if security_class == "legacy_insecure" else body.enabled
        state = await runtime.core_manager.install_core(
            core_id, body.settings, enabled=enabled)
        if core_id != "xray":
            # Service cores already have their initial listener at install
            # time. Give each real inbound its own default Host entry once;
            # later studio create/delete calls keep the same lifecycle.
            from app.platform.inbounds import catalog as _catalog
            from app.portal.hostengine import reconcile_default_hosts

            group = next((g for g in await _catalog(runtime)
                          if g.core_id == core_id), None)
            if group is not None:
                await reconcile_default_hosts(
                    runtime.core_hosts, core_id, [item.tag for item in group.inbounds])
    except Exception as exc:
        raise _err(exc) from exc
    return {"ok": True, "core": core_id, "state": state.value, "enabled": enabled}


# --------------------------------------------------------------------- #
# f-coresettings-1: edit an INSTALLED master core's settings in place
# --------------------------------------------------------------------- #

_SECRET_MARKER = "set ("


def _core_settings_view(runtime, core_id: str) -> dict:
    from app.cores.registry import get_driver_class

    manager = runtime.core_manager
    if core_id not in manager.list_cores():
        raise HTTPException(404, f"core '{core_id}' is not installed")
    driver = manager.get(core_id)
    cls = get_driver_class(core_id)
    meta = cls.metadata
    return {
        "core": core_id,
        "settings": _mask_settings(dict(driver.settings or {})),
        "schema": meta.config_schema,
        "default_settings": _mask_settings(dict(meta.default_settings or {})),
    }


def _validate_settings_against_schema(schema: dict, supplied: dict) -> dict:
    """Type-check a settings patch against the driver's own config schema.

    Unknown keys and wrong types are refused (a typo must not silently
    create a dead setting); arrays/objects pass through untouched because
    the DRIVER is the authority on their internal shape.
    """
    props = (schema or {}).get("properties") or {}
    clean: dict = {}
    for key, value in supplied.items():
        if key not in props:
            raise HTTPException(422, f"unknown setting '{key}' for this core")
        spec = props[key] or {}
        if "enum" in spec and value is not None and str(value) not in                 [str(o) for o in spec["enum"]]:
            raise HTTPException(
                422, f"setting '{key}' must be one of {spec['enum']}")
        vtype = spec.get("type")
        if value is None or vtype in (None, "object", "array"):
            clean[key] = value
            continue
        if vtype in ("integer", "number"):
            try:
                num = float(value)
            except (TypeError, ValueError):
                raise HTTPException(
                    422, f"setting '{key}' must be a number") from None
            clean[key] = int(num) if vtype == "integer" else num
        elif vtype == "boolean":
            if not isinstance(value, bool):
                raise HTTPException(
                    422, f"setting '{key}' must be true or false")
            clean[key] = value
        else:  # string and friends
            clean[key] = str(value)
    return clean


@zagros_admin_router.get("/cores/{core_id}/settings")
async def cores_settings_get(core_id: str, runtime=Depends(get_runtime)):
    """f-coresettings-1: a master core's effective settings + its own
    schema, so the dashboard can render a real editor (secrets masked)."""
    return _core_settings_view(runtime, core_id)


class CoreSettingsBody(BaseModel):
    settings: dict[str, Any]


@zagros_admin_router.put("/cores/{core_id}/settings")
async def cores_settings_put(core_id: str, body: CoreSettingsBody,
                             runtime=Depends(get_runtime),
                             request: Request = None):
    """Patch an installed core's settings (validated against the driver's
    own schema), persist them, and restart the core so they take effect.

    Masked placeholder values ("set (N chars)") are dropped — a client that
    round-trips the GET output never clobbers a secret by accident.
    """
    from app.cores.registry import get_driver_class
    from app.cores.types import CoreState

    manager = runtime.core_manager
    if core_id not in manager.list_cores():
        raise HTTPException(404, f"core '{core_id}' is not installed")
    driver = manager.get(core_id)
    cls = get_driver_class(core_id)
    supplied = {k: v for k, v in (body.settings or {}).items()
                if not (isinstance(v, str) and v.startswith(_SECRET_MARKER))}
    clean = _validate_settings_against_schema(cls.metadata.config_schema,
                                              supplied)
    if not clean:
        raise HTTPException(422, "no settings supplied")
    before = {k: driver.settings.get(k) for k in clean}
    driver.settings.update(clean)
    await runtime.core_manager.persist_settings(core_id)
    # The audit trail is readable by every sudo admin; never store raw
    # secrets (admin_password, ipsec_psk, ...) in it — mask like the GET.
    _audit(runtime, "core.settings.update", target=core_id,
           detail={"before": _mask_settings(before),
                   "after": _mask_settings(clean)}, request=request)
    # restart so the running process picks the values up (honour the core's
    # lifecycle: a stopped core stays stopped)
    was_running = manager.state_of(core_id) == CoreState.RUNNING
    if was_running:
        await manager.stop_core(core_id)
        try:
            status = await manager.start_core(core_id)
        except Exception as exc:
            raise HTTPException(
                502, f"settings saved, but the core failed to restart: {exc}"
            ) from exc
        return {"ok": True, "core": core_id, "applied": clean,
                "restarted": True, "state": status.state.value}
    return {"ok": True, "core": core_id, "applied": clean,
            "restarted": False,
            "state": manager.state_of(core_id).value}


@zagros_admin_router.post("/cores/{core_id}/uninstall")
async def cores_uninstall(core_id: str, body: CoreUninstallBody,
                          runtime=Depends(get_runtime)):
    manager = runtime.core_manager
    if core_id not in manager.list_cores():
        raise HTTPException(404, f"core '{core_id}' is not installed")
    dependents = manager.dependents(core_id)
    if dependents and not body.force:
        return {"ok": False, "code": "HAS_DEPENDENTS",
                "dependents": dependents,
                "error": f"cores {dependents} depend on '{core_id}'; pass force=true"}
    try:
        states = await runtime.core_state.load()
        if states.get(core_id, {}).get("state") == "running":
            await manager.stop_core(core_id)  # in-process: we CAN stop it first
        await manager.uninstall_core(core_id, purge=body.purge, force=True)
        if body.purge:
            # Purge only this provider's desired-state artifacts. Historical
            # unrelated users/cores/rules are never touched.
            rows = await asyncio.to_thread(
                runtime.users.accounts_of_core, core_id, decrypt=False)
            for row in rows:
                await asyncio.to_thread(
                    runtime.users.delete_account,
                    user_id=int(row["user_id"]), core_id=core_id,
                    account_id=str(row["account_id"]),
                )
            await runtime.studio_store.save_document(core_id, {})
            grouped = await runtime.core_hosts.list_grouped(core_id)
            if grouped:
                await runtime.core_hosts.replace_tags(
                    core_id, {tag: [] for tag in grouped})
    except Exception as exc:
        raise _err(exc) from exc
    return {"ok": True, "core": core_id, "purged": body.purge}


@zagros_admin_router.post("/cores/{core_id}/reinstall")
async def cores_reinstall(core_id: str, runtime=Depends(get_runtime)):
    """Reinstall preserving EVERYTHING server-side: settings snapshot (the
    full unmasked one — the UI can never round-trip secrets), data dir
    (purge=False) and the running state. Binary is re-fetched by the
    driver's own install()."""
    manager = runtime.core_manager
    if core_id not in manager.list_cores():
        raise HTTPException(404, f"core '{core_id}' is not installed")
    settings = dict(manager.get(core_id).settings)
    enabled = manager.is_enabled(core_id)
    states = await runtime.core_state.load()
    was_running = states.get(core_id, {}).get("state") == "running"
    try:
        await manager.uninstall_core(core_id, purge=False, force=True)
        state = await manager.install_core(core_id, settings, enabled=enabled)
        if was_running:
            await manager.start_core(core_id)
    except Exception as exc:
        raise _err(exc) from exc
    return {"ok": True, "core": core_id, "state": state.value,
            "restarted": was_running}


@zagros_admin_router.post("/cores/{core_id}/start")
async def cores_start(core_id: str, runtime=Depends(get_runtime)):
    status = await _manager_call(runtime, core_id, "start_core")
    return {"ok": True, "core": core_id, "state": status.state.value}


@zagros_admin_router.post("/cores/{core_id}/stop")
async def cores_stop(core_id: str, runtime=Depends(get_runtime)):
    status = await _manager_call(runtime, core_id, "stop_core")
    return {"ok": True, "core": core_id, "state": status.state.value}


@zagros_admin_router.post("/cores/{core_id}/restart")
async def cores_restart(core_id: str, runtime=Depends(get_runtime)):
    status = await _manager_call(runtime, core_id, "restart_core")
    return {"ok": True, "core": core_id, "state": status.state.value}


@zagros_admin_router.post("/cores/{core_id}/enable")
async def cores_enable(core_id: str, runtime=Depends(get_runtime)):
    await _manager_call(runtime, core_id, "enable_core")
    return {"ok": True, "core": core_id, "enabled": True}


@zagros_admin_router.post("/cores/{core_id}/disable")
async def cores_disable(core_id: str, runtime=Depends(get_runtime)):
    await _manager_call(runtime, core_id, "disable_core")
    return {"ok": True, "core": core_id, "enabled": False}


@zagros_admin_router.post("/cores/{core_id}/update")
async def cores_update(core_id: str, body: CoreUpdateBody, runtime=Depends(get_runtime)):
    version = await _manager_call(runtime, core_id, "update_core", body.version)
    states = await runtime.core_state.load()
    running = states.get(core_id, {}).get("state") == "running"
    return {"ok": True, "core": core_id, "version": version,
            "restart_required": running}


@zagros_admin_router.get("/cores/{core_id}/versions")
async def cores_versions(core_id: str, limit: int = 10, runtime=Depends(get_runtime)):
    """Recent upstream release tags for a GitHub-managed core (drives the
    version picker in Simple install mode). Sourced from the DRIVER's own
    metadata (release_repo), never hardcoded. Cached 10 min in-process."""
    from app.cores.releases import NoReleaseFeed, recent_releases

    try:
        return await recent_releases(core_id, limit=limit)
    except KeyError:
        raise HTTPException(404, f"unknown core '{core_id}'") from None
    except NoReleaseFeed as exc:
        raise HTTPException(404, str(exc)) from None
    except Exception as exc:  # noqa: BLE001 - upstream is a network call
        raise HTTPException(502, str(exc)) from exc


@zagros_admin_router.get("/cores/{core_id}/logs")
async def cores_logs(core_id: str, lines: int = 200, runtime=Depends(get_runtime)):
    manager = runtime.core_manager
    if core_id not in manager.list_cores():
        raise HTTPException(404, f"core '{core_id}' is not installed")
    lines = max(10, min(lines, 2000))
    try:
        entries = await manager.get_logs(core_id, tail=lines)
    except Exception as exc:
        raise _err(exc) from exc
    return {"core": core_id, "lines": entries[-lines:], "count": len(entries[-lines:])}


# --------------------------------------------------------------------- #
# routing rules — persistent set + dry preview + deploy
# --------------------------------------------------------------------- #

async def _load_rules(runtime) -> list[RoutingRule]:
    raw = await runtime.kv.get_value(_RULES_KEY)
    if not raw:
        return []
    return [RoutingRule.model_validate(item) for item in raw]


async def _save_rules(runtime, rules: list[RoutingRule]) -> list[RoutingRule]:
    normalized = runtime.routing_engine.validate(rules)
    await runtime.kv.set_value(
        _RULES_KEY, [r.model_dump(mode="json") for r in normalized])
    return normalized


async def _load_outbounds(runtime) -> list[Outbound]:
    raw = await runtime.kv.get_value(_OUTBOUNDS_KEY)
    return OutboundSecretCodec(runtime.cipher).decode(raw)


async def _merge_outbound_writes(
    runtime, writes: list[OutboundWrite],
) -> list[Outbound]:
    """Restore omitted encrypted credentials before strict profile validation."""
    existing = await _load_outbounds(runtime)
    try:
        merged = OutboundSecretCodec(runtime.cipher).merge_writes(writes, existing)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    existing_by_name = {outbound.name: outbound for outbound in existing}
    for outbound in merged:
        if outbound.kind not in LEGACY_SOFTETHER_OUTBOUND_KINDS:
            continue
        previous = existing_by_name.get(outbound.name)
        if previous is None:
            raise HTTPException(
                422,
                f"deprecated outbound kind '{outbound.kind.value}' cannot be created; "
                "use its canonical independent provider",
            )
        if outbound != previous:
            raise HTTPException(
                422,
                f"deprecated outbound '{outbound.name}' is historical/read-only; "
                "it may be retained unchanged or deleted",
            )
    return merged


def _sync_manager(manager: OutboundManager, stored: list[Outbound]) -> None:
    """Reconcile the in-memory registry with the persisted set (idempotent)."""
    for existing in list(manager.list()):
        manager.unregister(existing.name)
    for outbound in stored:
        manager.register(outbound)


def _validate_outbound_capabilities(outbounds: list[Outbound], runtime=None) -> None:
    """Validate against the shared product/runtime matrix, never a deny-list."""
    try:
        validate_selectable(outbounds, runtime)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


async def _save_outbounds(runtime, outbounds: list[Outbound]) -> list[Outbound]:
    names = [o.name for o in outbounds]
    if len(names) != len(set(names)):
        raise HTTPException(422, "duplicate outbound names are not allowed")
    # Unchanged historical aliases may pass through solely so operators can
    # save other rows or delete aliases incrementally. `_merge_outbound_writes`
    # forbids creating or mutating them, and they remain absent from all public
    # schemas/capabilities. Canonical rows still receive full runtime checks.
    _validate_outbound_capabilities(
        [outbound for outbound in outbounds
         if outbound.kind not in LEGACY_SOFTETHER_OUTBOUND_KINDS],
        runtime,
    )
    await runtime.kv.set_value(
        _OUTBOUNDS_KEY, OutboundSecretCodec(runtime.cipher).encode(outbounds))
    _sync_manager(runtime.outbound_manager, outbounds)
    return outbounds


@zagros_admin_router.get("/inbounds")
async def unified_inbound_catalog(runtime=Depends(get_runtime),
                                  admin: Admin = Depends(
                                      _ap.fastapi_dep("inbounds", "view"))):
    """Every selectable inbound across ALL enabled cores (multi-core picker).

    Studio cores contribute their live config inbounds; service cores
    (openvpn/wireguard/ssh/softether) contribute entries derived from their
    real settings — the User dialog / Templates consume this as the grant
    source for ``core_access``.
    """
    from app.platform.inbounds import catalog as _catalog

    groups = await _catalog(runtime)
    allowed = None if admin.is_sudo else _ap.allowed_inbounds(admin.permissions)
    if allowed is not None:
        out = []
        for g in groups:
            d = g.as_dict()
            d["inbounds"] = [i for i in (d.get("inbounds") or [])
                             if i.get("tag") in allowed]
            if d["inbounds"]:
                out.append(d)
        return {"groups": out}
    return {"groups": [g.as_dict() for g in groups]}


@zagros_admin_router.get("/access-catalog")
async def access_picker_catalog(runtime=Depends(get_runtime),
                                admin: Admin = Depends(
                                    _ap.fastapi_dep("users", "view"))):
    """f-reseller-1: the user-dialog protocol tree under the USERS permission.

    A reseller without the Inbounds/Cores sections used to get 403 on
    /inbounds + /cores and could not grant ANY protocol (while a template
    silently still could). This catalog returns ONLY what a grant picker
    needs — core id/name/enabled plus tag/protocol/security_class — already
    filtered by the admin's inbounds allow-list. ``restricted`` tells the UI
    to say "no permission to view inbounds" instead of the misleading
    "no cores installed".
    """
    from app.platform.inbounds import catalog as _catalog

    groups = await _catalog(runtime)
    allowed = None if admin.is_sudo else _ap.allowed_inbounds(admin.permissions)
    restricted = allowed is not None
    keep = ("tag", "protocol", "security_class")
    out = []
    for g in groups:
        d = g.as_dict()
        entries = []
        for i in (d.get("inbounds") or []):
            if restricted and i.get("tag") not in (allowed or set()):
                continue
            entries.append({k: i[k] for k in keep if k in i})
        d["inbounds"] = entries
        if entries:
            out.append(d)
    return {"groups": out, "restricted": bool(restricted)}


@zagros_admin_router.get("/routing/sources")
async def routing_sources(runtime=Depends(get_runtime)):
    """Inbound inventory for rules, including routing-only managed hubs.

    Managed hub tags must be selectable in Routing but must not appear as user
    grant/subscription inbounds, so the general ``/inbounds`` catalog remains
    unchanged.
    """
    from app.platform.inbounds import catalog as _catalog

    groups = [group.as_dict() for group in await _catalog(runtime)]
    try:
        driver = runtime.core_manager.get("softether")
        managed = [spec for spec in driver.routing_source_specs()
                   if spec.get("managed_by_zagros") is True]
    except Exception:  # noqa: BLE001 - absent SoftEther means no extra group
        managed = []
    if managed:
        group = next((item for item in groups if item["core_id"] == "softether"), None)
        if group is None:
            group = {"core_id": "softether", "name": "SoftEther VPN",
                     "enabled": True, "inbounds": []}
            groups.append(group)
        native_port = int(driver.settings.get("native_port") or 5555)
        for spec in managed:
            group["inbounds"].append({
                "tag": spec["tags"][0], "protocol": "softether-managed-hub",
                "port": native_port, "routing_only": True,
            })
    owners: dict[str, set[str]] = {}
    for group in groups:
        for inbound in group.get("inbounds", []):
            tag = str(inbound.get("tag") or "")
            if tag:
                owners.setdefault(tag, set()).add(str(group["core_id"]))
    for group in groups:
        core_id = str(group["core_id"])
        for inbound in group.get("inbounds", []):
            tag = str(inbound.get("tag") or "")
            inbound["source_core"] = core_id
            inbound["source_id"] = f"{core_id}:{tag}"
            inbound["duplicate_tag"] = len(owners.get(tag, set())) > 1
    return {"groups": groups}


async def _routing_source_core_map(
    runtime, rules: list[RoutingRule] | None = None,
) -> dict[str, str]:
    """Resolve live tags and reject ambiguous references before mutation."""
    if rules:
        for rule in rules:
            tags = list(rule.matcher.inbounds)
            repeated = sorted({tag for tag in tags if tags.count(tag) > 1})
            if repeated:
                raise CoreError(
                    f"routing rule '{rule.name}' contains duplicate inbound "
                    f"tag(s) {repeated}; select each inbound once"
                )
    payload = await routing_sources(runtime)
    mapping: dict[str, str] = {}
    duplicates: set[str] = set()
    for group in payload["groups"]:
        core_id = str(group["core_id"])
        for inbound in group.get("inbounds", []):
            tag = str(inbound.get("tag") or "")
            if not tag:
                continue
            if tag in mapping and mapping[tag] != core_id:
                duplicates.add(tag)
            mapping[tag] = core_id
    for tag in duplicates:
        mapping.pop(tag, None)
    if rules:
        referenced = {
            tag for rule in rules for tag in rule.matcher.inbounds
            if tag in duplicates
        }
        if referenced:
            raise CoreError(
                "routing rule references duplicate inbound tag(s) "
                f"{sorted(referenced)} owned by multiple cores; rename the "
                "inbounds before saving/deploying"
            )
    return mapping


@zagros_admin_router.get("/routing/targets")
async def routing_targets(runtime=Depends(get_runtime)):
    """Capability-aware target inventory for the graphical rule builder.

    A single ``tun`` filter hid valid SSH application routing.  Return both
    implemented contexts so clients can select with the rule's source/network:
    service/kernel sources require ``policy_tun``; native Xray/sing-box rules
    explicitly limited to TCP may use ``native_application_tcp``.
    """
    targets = []
    for outbound in await _load_outbounds(runtime):
        capability = outbound_capability(outbound.kind, runtime)
        if not outbound.enabled or capability.state.value in {
            "unsupported", "not_applicable"
        }:
            continue
        contexts = sorted(context.value for context in capability.routing_contexts)
        if not contexts:
            continue
        targets.append({
            "name": outbound.name,
            "kind": outbound.kind.value,
            "state": capability.state.value,
            # NOT_INSTALLED profiles remain configurable; deployment reports
            # the missing runtime honestly. Only unsupported/not-applicable
            # provider identities are non-selectable.
            "selectable": capability.selectable,
            "direction": capability.direction,
            "dataplane": capability.dataplane.value,
            "contexts": contexts,
            # ``transports`` remains the outer carrier for compatibility;
            # payload compatibility comes from traffic_networks.
            "transports": sorted(capability.transports),
            "traffic_networks": sorted(capability.traffic_networks),
            "source_cores": sorted(capability.routing_source_cores),
            "application_level": capability.application_level,
            "tun": capability.tun,
            "reason": capability.reason,
        })
    return {"targets": targets}


@zagros_admin_router.get("/routing/rules")
async def routing_list(runtime=Depends(get_runtime)):
    rules = await _load_rules(runtime)
    return {"rules": [r.model_dump(mode="json") for r in rules]}


class RoutingSetBody(BaseModel):
    rules: list[RoutingRule] = Field(default_factory=list)


@zagros_admin_router.put("/routing/rules")
async def routing_save(body: RoutingSetBody, runtime=Depends(get_runtime)):
    try:
        normalized = runtime.routing_engine.validate(body.rules)
        policy_router = getattr(runtime, "policy_router", None)
        if policy_router is not None:
            policy_router.validate_rule_set(normalized)
        outbounds = {outbound.name: outbound
                     for outbound in await _load_outbounds(runtime)}
        if policy_router is not None:
            policy_router.validate_plan(
                normalized, outbounds.values(),
                source_core_map=await _routing_source_core_map(runtime, normalized),
            )
        for rule in normalized:
            if rule.action.value != "route_to":
                continue
            outbound = outbounds.get(str(rule.outbound))
            if outbound is None:
                raise ValueError(
                    f"rule '{rule.name}' references missing outbound '{rule.outbound}'")
            # f-noderouting-2 phase B: a rule may only reference a profile
            # whose own node scope reaches every node the rule targets.
            if getattr(outbound, "nodes", None):
                outbound_nodes = {int(n) for n in outbound.nodes}
                if rule.scope.targets_nodes_only():
                    if not {int(n) for n in rule.scope.nodes} <= outbound_nodes:
                        raise ValueError(
                            f"rule '{rule.name}': outbound '{outbound.name}' is "
                            f"pinned to node(s) {sorted(outbound_nodes)}, which "
                            f"does not cover the rule's node(s) {rule.scope.nodes}")
                else:
                    raise ValueError(
                        f"rule '{rule.name}': outbound '{outbound.name}' is pinned "
                        f"to node(s) {sorted(outbound_nodes)} — pin the rule to "
                        "those nodes or remove the outbound's node scope")
            policy_router = getattr(runtime, "policy_router", None)
            mode = (policy_router._mode(outbound.kind, outbound.settings)  # noqa: SLF001
                    if policy_router is not None else None)
            policy_cores = {"xray", "sing-box", "openvpn", "wireguard", "softether", "ssh", "pptp"}
            policy_required = bool(
                policy_cores.intersection(runtime.core_manager.list_cores()))
            if mode and rule.enabled and policy_required:
                domain = next((item for item in policy_router.domain_views()
                               if item["outbound"] == outbound.name and item["ready"]), None)
                if domain is None:
                    raise ValueError(
                        f"rule '{rule.name}': outbound '{outbound.name}' is not running; "
                        "Deploy/Test the outbound before saving this enabled rule")
        await runtime.kv.set_value(
            _RULES_KEY, [r.model_dump(mode="json") for r in normalized])
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    except Exception as exc:
        raise HTTPException(422, str(exc)) from exc
    return {"ok": True, "count": len(normalized),
            "order": [r.name for r in normalized]}


class RoutingBody(BaseModel):
    rules: list[RoutingRule] = Field(default_factory=list)
    core_ids: list[str] | None = None


@zagros_admin_router.post("/routing/preview")
async def routing_preview(body: RoutingBody, runtime=Depends(get_runtime)):
    try:
        normalized = runtime.routing_engine.validate(body.rules)
        outbounds = await _load_outbounds(runtime)
        policy_router = getattr(runtime, "policy_router", None)
        if policy_router is not None:
            policy_router.validate_plan(
                normalized, outbounds, body.core_ids,
                source_core_map=await _routing_source_core_map(runtime, normalized),
            )
        report = await runtime.routing_engine.preview(
            normalized, core_ids=body.core_ids, outbounds=outbounds)
    except Exception as exc:
        raise _err(exc) from exc
    return report.model_dump(mode="json")


async def _fanout_policy_logged(runtime, node_ids: list[int] | None = None):
    """Push the rule set to paired nodes and REPORT the outcome.

    ``fanout_policy`` isolates failures per node and hands them back in a
    summary that no caller ever read, so a node that REJECTED the payload was
    indistinguishable from one that applied it — the "it works on the master,
    sometimes not on the node" half of the routing field report. Log every
    per-node failure so it shows up in the panel log instead of vanishing.
    """
    log = logging.getLogger("zagros.nodes")
    try:
        summary = await fanout_policy(runtime, node_ids)
    except Exception as exc:  # noqa: BLE001 - background task, never raise
        log.error("node policy fan-out crashed: %s", exc, exc_info=exc)
        return None
    for item in summary.get("errors") or []:
        log.error("node %s rejected the policy push: %s",
                  item.get("node_id"), item.get("error"))
    for item in summary.get("skipped") or []:
        log.warning("node %s skipped the policy push: %s",
                    item.get("node_id"), item)
    if summary.get("pushed"):
        log.info("node policy fan-out: %d node(s) updated%s",
                 len(summary["pushed"]),
                 (f", {len(summary['errors'])} failed"
                  if summary.get("errors") else ""))
    return summary


@zagros_admin_router.post("/routing/deploy")
async def routing_deploy(body: RoutingBody, runtime=Depends(get_runtime)):
    previous = await _load_rules(runtime)
    # Pure preflight is intentionally outside the mutation/rollback block.
    # Invalid SSH→TUN (and similar capability mismatches) therefore touches no
    # process, interface, classifier or persisted document and cannot produce a
    # misleading secondary rollback failure.
    try:
        normalized = runtime.routing_engine.validate(body.rules)
        outbounds = await _load_outbounds(runtime)
        policy_router = getattr(runtime, "policy_router", None)
        if policy_router is not None:
            policy_router.validate_plan(
                normalized, outbounds, body.core_ids,
                source_core_map=await _routing_source_core_map(runtime, normalized),
            )
    except Exception as exc:
        raise HTTPException(422, str(exc)) from exc

    mutated = False
    try:
        _sync_manager(runtime.outbound_manager, outbounds)
        # A routing transaction owns its dependencies: first prove every
        # outbound interface/table, then atomically replace classifiers and
        # native rules. No separate UI click is required.
        mutated = True
        await runtime.outbound_manager.deploy(core_ids=body.core_ids)
        report = await runtime.routing_engine.deploy(
            normalized, core_ids=body.core_ids, outbounds=outbounds)
        await runtime.kv.set_value(
            _RULES_KEY, [r.model_dump(mode="json") for r in normalized])
    except Exception as exc:
        if not mutated:  # defensive; currently every mutation follows the flag
            raise _err(exc) from exc
        try:
            stored_outbounds = await _load_outbounds(runtime)
            _sync_manager(runtime.outbound_manager, stored_outbounds)
            await runtime.outbound_manager.deploy(core_ids=body.core_ids)
            await runtime.routing_engine.deploy(
                previous, core_ids=body.core_ids, outbounds=stored_outbounds)
        except Exception as rollback_exc:  # noqa: BLE001
            raise HTTPException(
                500,
                f"routing deployment failed ({exc}); rollback also failed: {rollback_exc}",
            ) from exc
        raise _err(exc) from exc
    result = report.model_dump(mode="json")
    result["saved"] = True
    result["policy_domains"] = (policy_router.domain_views() if policy_router else [])
    # f-noderouting-2: a saved rule set reaches paired nodes too — the
    # fanout is asynchronous and per-node isolated; its outcome shows up in
    # the node's next status/sync view, never as a UI error here.
    spawn_background(_fanout_policy_logged(runtime),
                     label="node policy fan-out")
    return result


@zagros_admin_router.get("/routing/runtime")
async def routing_runtime(runtime=Depends(get_runtime)):
    """Secret-free kernel-domain health for validation/UI diagnostics."""
    policy_router = getattr(runtime, "policy_router", None)
    return {
        "domains": policy_router.domain_views() if policy_router else [],
        "rules": [rule.model_dump(mode="json")
                  for rule in await _load_rules(runtime)],
    }


# --------------------------------------------------------------------- #
# outbounds — persistent registry + live connectivity test
# --------------------------------------------------------------------- #

@zagros_admin_router.get("/outbounds")
async def outbounds_list(runtime=Depends(get_runtime)):
    from app.cores.capabilities import outbound_capabilities

    outbounds = await _load_outbounds(runtime)
    codec = OutboundSecretCodec(runtime.cipher)
    return {
        "outbounds": [codec.public_view(o) for o in outbounds],
        "capabilities": {
            kind.value: capability.public()
            for kind, capability in outbound_capabilities(runtime).items()
            if kind not in LEGACY_SOFTETHER_OUTBOUND_KINDS
        },
    }


class OutboundsSetBody(BaseModel):
    outbounds: list[OutboundWrite] = Field(default_factory=list)


@zagros_admin_router.put("/outbounds")
async def outbounds_save(body: OutboundsSetBody, runtime=Depends(get_runtime)):
    try:
        candidates = await _merge_outbound_writes(runtime, body.outbounds)
        saved = await _save_outbounds(runtime, candidates)
    except HTTPException:
        raise
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    return {"ok": True, "count": len(saved)}


def _openvpn_endpoint(settings: dict[str, Any]) -> tuple[Any, Any, str]:
    """First remote + effective transport from an uploaded/manual profile."""
    server, port = settings.get("server"), settings.get("server_port")
    proto = str(settings.get("proto") or "udp").lower()
    content = str(settings.get("ovpn_content") or "")
    for raw in content.splitlines():
        line = raw.strip()
        if not line or line.startswith(('#', ';')):
            continue
        try:
            parts = shlex.split(line)
        except ValueError:
            continue
        if parts and parts[0].lower() == "proto" and len(parts) > 1:
            proto = parts[1].lower()
        elif (parts and parts[0].lower() == "remote" and len(parts) > 1
              and (not server or not port)):
            server = server or parts[1]
            if len(parts) > 2 and not port:
                port = parts[2]
            if len(parts) > 3:
                proto = parts[3].lower()
    return server, port, proto


async def _udp_outbound_preflight(server: str, port: int) -> tuple[float, str]:
    """Resolve and route-connect a datagram endpoint without lying about auth.

    TCP dialing a UDP-only Hysteria2/TUIC/WireGuard/OpenVPN listener always
    returned ConnectionRefused even when the protocol worked. UDP itself has
    no connect handshake, so this test verifies DNS/address/route/socket
    readiness and says explicitly that authentication happens on deployment.
    """
    loop = asyncio.get_running_loop()
    started = time.monotonic()
    infos = await asyncio.wait_for(
        loop.getaddrinfo(server, port, type=socket.SOCK_DGRAM), timeout=6)
    if not infos:
        raise OSError("endpoint did not resolve to a UDP address")
    family, socktype, proto, _canonname, sockaddr = infos[0]
    sock = socket.socket(family, socktype, proto)
    try:
        sock.setblocking(False)
        await asyncio.wait_for(loop.sock_connect(sock, sockaddr), timeout=6)
        local = sock.getsockname()
        if not local:
            raise OSError("kernel did not select a route/source address")
    finally:
        sock.close()
    return round((time.monotonic() - started) * 1000, 1), \
        f"udp {server}:{port} route ready; protocol authentication runs on deploy"


def _test_result(
    *, status: str, rtt_ms: float | None = None, error: str | None = None,
    availability: str | None = None,
) -> dict[str, Any]:
    """The public Test contract: status plus one optional real RTT only."""
    result: dict[str, Any] = {"status": status, "rtt_ms": rtt_ms}
    if error:
        result["error"] = error
    if availability:
        result["availability"] = availability
    return result


async def _test_outbound(runtime, outbound: Outbound) -> dict[str, Any]:
    """Protocol-aware endpoint test; never TCP-probe a UDP-only profile."""
    capability = outbound_capability(outbound.kind, runtime)
    if not capability.selectable:
        return _test_result(
            status="unhealthy", availability=capability.state.value,
            error=capability.reason or "outbound runtime is unavailable")
    if outbound.kind is OutboundKind.CORE:
        core_id = str(outbound.settings.get("core_id", ""))
        manager = runtime.core_manager
        if core_id not in manager.list_cores():
            return _test_result(
                status="unhealthy",
                error=f"target core '{core_id}' is not installed")
        states = await runtime.core_state.load()
        state = states.get(core_id, {}).get("state", "installed")
        running = state == "running"
        return _test_result(status="healthy" if running else "unhealthy")
    if outbound.kind in (OutboundKind.DIRECT, OutboundKind.BLOCK,
                         OutboundKind.BLACKHOLE, OutboundKind.DNS):
        return _test_result(status="healthy")
    if outbound.kind in PPP_CLIENT_KINDS:
        # A TCP/UDP port probe is not a VPN test.  Establish the real isolated
        # provider domain together with all currently stored domains, collect
        # tunnel/interface/session health, then restore the exact persisted set.
        policy = getattr(runtime, "policy_router", None)
        if policy is None:
            return _test_result(
                status="unhealthy", error="Linux policy router is unavailable")
        persisted = await _load_outbounds(runtime)
        candidates = {item.name: item for item in persisted if item.enabled}
        # Always establish a fresh disposable domain. Reusing an already-ready
        # persisted profile made Test measure two dictionary reconciliations,
        # not tunnel setup or network RTT.
        probe_outbound = outbound.model_copy(
            update={"name": f"zgtest-{secrets.token_hex(6)}"})
        candidates[probe_outbound.name] = probe_outbound
        error: Exception | None = None
        view: dict[str, Any] | None = None
        diagnostics: dict[str, Any] | None = None
        try:
            domains = await asyncio.to_thread(policy.prepare, candidates.values())
            domain = domains.get(probe_outbound.name)
            if domain is None or not domain.ready:
                raise CoreError("provider returned no ready policy domain")
            view = next((item for item in policy.domain_views()
                         if item["outbound"] == probe_outbound.name), None)
            if not view or not view.get("ready"):
                raise CoreError("provider tunnel health check did not stay ready")
            diagnostics = await asyncio.to_thread(
                policy.measure_ppp, domain, probe_outbound)
        except Exception as exc:  # noqa: BLE001 - result is returned after rollback
            error = exc
        rollback_error: Exception | None = None
        try:
            await asyncio.to_thread(
                policy.prepare, [item for item in persisted if item.enabled])
        except Exception as exc:  # noqa: BLE001 - report rollback loss explicitly
            rollback_error = exc
        if rollback_error is not None:
            primary = "provider test failed before rollback"
            if error is not None:
                primary = f"{type(error).__name__}: {str(error)[:400]}"
                for key, value in outbound.settings.items():
                    if is_secret_setting(key) and value not in (None, ""):
                        primary = primary.replace(str(value), "<redacted>")
            rollback = f"{type(rollback_error).__name__}: {str(rollback_error)[:400]}"
            for key, value in outbound.settings.items():
                if is_secret_setting(key) and value not in (None, ""):
                    rollback = rollback.replace(str(value), "<redacted>")
            return _test_result(
                status="unhealthy",
                error=(
                    f"{outbound.kind.value} test failed: {primary}; "
                    f"rollback failed: {rollback}"
                ),
            )
        if error is not None:
            message = str(error)
            for key, value in outbound.settings.items():
                if is_secret_setting(key) and value not in (None, ""):
                    message = message.replace(str(value), "<redacted>")
            return _test_result(
                status="unhealthy",
                error=f"{type(error).__name__}: {message[:400]}",
            )
        assert diagnostics is not None
        # Keep credential-free evidence in the server log for operators. The
        # public response deliberately has one measurement only: the
        # post-ready tunnel RTT window selected by policy.
        evidence = {
            "protocol": outbound.kind.value,
            "probe_target": diagnostics.get("probe_target"),
            "probe_url": diagnostics.get("probe_url"),
            "timestamp": diagnostics.get("measurement_timestamp"),
            "interface": diagnostics.get("interface"),
            "namespace": diagnostics.get("namespace"),
            "route_before": diagnostics.get("route_before"),
            "route": diagnostics.get("route"),
            "warmup_samples": diagnostics.get("warmup_samples"),
            "measurement_window_samples": diagnostics.get("measurement_window_samples"),
            "selected_rtt_ms": diagnostics.get("selected_rtt_ms"),
            "tunnel_https_status": (diagnostics.get("tunnel_https") or {}).get("status"),
            "counter_delta": diagnostics.get("counter_delta"),
        }
        # WARNING is intentional: the production image's default log level
        # suppresses INFO, while this evidence must remain available without
        # exposing the full internal diagnostics in the public API.
        _TEST_LOG.warning("outbound-test-evidence %s", json.dumps(evidence, sort_keys=True))
        return _test_result(
            status="healthy",
            rtt_ms=float(diagnostics["selected_rtt_ms"]),
        )

    settings = outbound.settings
    if outbound.kind is OutboundKind.OPENVPN:
        server, port, transport = _openvpn_endpoint(settings)
    else:
        server, port = settings.get("server"), settings.get("server_port")
        transport = str(settings.get("network") or "tcp").lower()
    try:
        server = str(server).strip()
        port = int(port)
    except (TypeError, ValueError):
        return _test_result(
            status="unhealthy",
            error=f"invalid server/server_port: {server!r}:{port!r}")
    if not server or not 1 <= port <= 65535:
        return _test_result(
            status="unhealthy",
            error=f"invalid server/server_port: {server!r}:{port!r}")

    udp = outbound.kind in {
        OutboundKind.HYSTERIA2, OutboundKind.TUIC, OutboundKind.WIREGUARD,
    } or (outbound.kind is OutboundKind.OPENVPN and transport.startswith("udp"))
    if udp:
        try:
            latency, _detail = await _udp_outbound_preflight(server, port)
        except Exception as exc:  # noqa: BLE001 - preflight failure is the answer
            message = str(exc).strip() or "UDP endpoint preflight failed"
            return _test_result(
                status="unhealthy",
                error=f"{type(exc).__name__}: {message}")
        return _test_result(status="healthy", rtt_ms=latency)

    started = time.monotonic()
    try:
        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection(server, port), timeout=6)
    except Exception as exc:  # noqa: BLE001 - dial failure IS the answer
        message = str(exc).strip() or f"TCP connection to {server}:{port} failed"
        return _test_result(
            status="unhealthy",
            error=f"{type(exc).__name__}: {message}")
    latency = round((time.monotonic() - started) * 1000, 1)
    writer.close()
    try:
        await writer.wait_closed()
    except Exception:  # noqa: BLE001, S110 - close is best-effort cleanup
        pass
    return _test_result(status="healthy", rtt_ms=latency)


@zagros_admin_router.post("/outbounds/test")
async def outbounds_test(body: OutboundWrite, runtime=Depends(get_runtime)):
    outbound = (await _merge_outbound_writes(runtime, [body]))[0]
    return await _test_outbound(runtime, outbound)


# --------------------------------------------------------------------- #
# outbounds schema + share-url import + ovpn export
# --------------------------------------------------------------------- #

@zagros_admin_router.get("/outbounds/schema")
async def outbounds_schema(runtime=Depends(get_runtime)):
    """Per-kind field schemas — the SPA builds its forms from THIS, never
    from a hardcoded template (transports + security matrices included)."""
    from app.cores.outbounds.profile_schema import outbound_schemas

    return {"schemas": outbound_schemas(runtime)}


class ShareURLBody(BaseModel):
    url: str = Field(min_length=1)


@zagros_admin_router.post("/utils/parse-share-url")
async def parse_share_url_endpoint(body: ShareURLBody, runtime=Depends(get_runtime)):
    """"Import URL": paste vless://, vmess://, trojan://, ss://,
    hysteria2://, tuic:// → every form field filled automatically."""
    from app.utils.shareurl import SUPPORTED_SCHEMES, ShareURLError, parse_share_url

    try:
        parsed = parse_share_url(body.url)
    except ShareURLError as exc:
        raise HTTPException(422, str(exc)) from exc
    payload = parsed.model_dump(mode="json")
    public, credentials = split_settings(payload.get("settings") or {})
    sealed = OutboundSecretCodec(runtime.cipher).seal_import_credentials(
        parsed.kind, credentials)
    payload["settings"] = public
    payload["secret_state"] = {
        key: value not in (None, "") for key, value in sorted(credentials.items())
    }
    payload["sealed_credentials"] = sealed
    return {**payload, "supported_schemes": SUPPORTED_SCHEMES}


class WireGuardProfileBody(BaseModel):
    content: str = Field(min_length=1, max_length=128 * 1024)


@zagros_admin_router.post("/utils/parse-wireguard-profile")
async def parse_wireguard_profile_endpoint(
    body: WireGuardProfileBody, runtime=Depends(get_runtime),
):
    """Import a standard WireGuard client ``.conf`` into outbound settings."""
    from app.cores.outbounds.wireguard_profile import (
        WireGuardProfileError,
        parse_wireguard_profile,
    )

    try:
        settings = parse_wireguard_profile(body.content)
    except WireGuardProfileError as exc:
        raise HTTPException(422, str(exc)) from exc
    public, credentials = split_settings(settings)
    return {
        "kind": OutboundKind.WIREGUARD.value,
        "settings": public,
        "secret_state": {
            key: value not in (None, "") for key, value in sorted(credentials.items())
        },
        "sealed_credentials": OutboundSecretCodec(
            runtime.cipher).seal_import_credentials(
                OutboundKind.WIREGUARD, credentials),
        "name_hint": f"wireguard-{settings['server_port']}",
    }


def _render_ovpn(name: str, settings: dict[str, Any]) -> str:
    """Synthesize a client .ovpn profile from stored settings (or pass
    through an uploaded one verbatim)."""
    inline = str(settings.get("ovpn_content") or "").strip()
    if inline:
        return inline if inline.endswith("\n") else inline + "\n"
    server = settings.get("server")
    port = int(settings.get("server_port") or 1194)
    if not server:
        raise ValueError(f"outbound '{name}': no server configured")
    proto = str(settings.get("proto") or "udp")
    lines = [
        "client", "dev tun", f"proto {proto}",
        f"remote {server} {port}",
        "resolv-retry infinite", "nobind", "persist-key", "persist-tun",
        "remote-cert-tls server", "verb 3",
    ]
    if settings.get("cipher"):
        lines.append(f"cipher {settings['cipher']}")
    if settings.get("auth"):
        lines.append(f"auth {settings['auth']}")
    if settings.get("username"):
        lines.append("auth-user-pass")
    for key, tag in (("ca_pem", "ca"), ("cert_pem", "cert"), ("key_pem", "key")):
        pem = str(settings.get(key) or "").strip()
        if pem:
            lines += [f"<{tag}>", pem, f"</{tag}>"]
    lines.append("")
    return "\n".join(lines)


@zagros_admin_router.get("/outbounds/export")
async def outbounds_export(name: str, runtime=Depends(get_runtime)):
    """Re-export an OpenVPN outbound as a ready .ovpn client profile."""
    from fastapi.responses import PlainTextResponse

    outbounds = {o.name: o for o in await _load_outbounds(runtime)}
    outbound = outbounds.get(name)
    if outbound is None:
        raise HTTPException(404, f"outbound '{name}' not found")
    if outbound.kind is not OutboundKind.OPENVPN:
        raise HTTPException(422, "only openvpn outbounds export a .ovpn profile")
    if any(outbound.settings.get(key) for key in ("ovpn_content", "key_pem")):
        raise HTTPException(
            409,
            "credential-bearing OpenVPN profile export is disabled: API responses "
            "never return stored private-key/profile material; use the original "
            "secure credential source",
        )
    try:
        content = _render_ovpn(name, outbound.settings)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    return PlainTextResponse(
        content,
        media_type="application/x-openvpn-profile",
        headers={"Content-Disposition": f'attachment; filename="{name}.ovpn"'})


class OutboundDeployBody(BaseModel):
    outbounds: list[OutboundWrite] = Field(default_factory=list)
    core_ids: list[str] | None = None


@zagros_admin_router.post("/outbounds/deploy")
async def outbounds_deploy(body: OutboundDeployBody, runtime=Depends(get_runtime)):
    previous = await _load_outbounds(runtime)
    candidates = await _merge_outbound_writes(runtime, body.outbounds)
    names = [outbound.name for outbound in candidates]
    if len(names) != len(set(names)):
        raise HTTPException(422, "duplicate outbound names are not allowed")
    _validate_outbound_capabilities(candidates, runtime)
    try:
        # Deploy-before-persist: a bad profile/interface/table cannot replace
        # the last known-good desired state. The manager receives a temporary
        # candidate registry; SQL changes only after every runtime converges.
        _sync_manager(runtime.outbound_manager, candidates)
        report = await runtime.outbound_manager.deploy(core_ids=body.core_ids)
        await runtime.kv.set_value(
            _OUTBOUNDS_KEY,
            OutboundSecretCodec(runtime.cipher).encode(candidates),
        )
    except HTTPException:
        raise
    except Exception as exc:
        _sync_manager(runtime.outbound_manager, previous)
        try:
            await runtime.outbound_manager.deploy(core_ids=body.core_ids)
        except Exception as rollback_exc:  # noqa: BLE001
            raise HTTPException(
                500,
                f"outbound deployment failed ({exc}); rollback also failed: {rollback_exc}",
            ) from exc
        raise _err(exc) from exc
    result = report.model_dump(mode="json")
    result["saved"] = True
    policy_router = getattr(runtime, "policy_router", None)
    result["policy_domains"] = (policy_router.domain_views() if policy_router else [])
    return result


# --------------------------------------------------------------------- #
# Monitoring + aggregate Statistics
# --------------------------------------------------------------------- #

@zagros_admin_router.get("/monitoring/live-connections")
async def monitoring_live_connections(page: int = 1, page_size: int = 100,
                                      runtime=Depends(get_runtime)):
    from app.platform.monitoring import live_connections
    return await asyncio.to_thread(
        live_connections, runtime, page=page, page_size=page_size)


@zagros_admin_router.get("/monitoring/devices")
async def monitoring_devices(page: int = 1, page_size: int = 100,
                             runtime=Depends(get_runtime)):
    from app.platform.monitoring import enrolled_devices
    return await asyncio.to_thread(
        enrolled_devices, runtime, page=page, page_size=page_size)


@zagros_admin_router.delete("/monitoring/devices/{device_id}")
async def monitoring_device_remove(device_id: int, request: Request,
                                   runtime=Depends(get_runtime)):
    from sqlalchemy import delete
    from app.persistence.models import SubscriptionDeviceModel

    def _remove() -> int:
        with runtime.session_factory() as session:
            result = session.execute(delete(SubscriptionDeviceModel).where(
                SubscriptionDeviceModel.id == device_id))
            session.commit()
            return int(result.rowcount or 0)

    if not await asyncio.to_thread(_remove):
        raise HTTPException(404, "device not found")
    _audit(runtime, "monitoring.device.removed", str(device_id), request=request)
    return {"removed": device_id}


@zagros_admin_router.get("/monitoring/ip-activity")
async def monitoring_ip_activity(page: int = 1, page_size: int = 100,
                                 user_id: int | None = None,
                                 runtime=Depends(get_runtime)):
    from app.platform.monitoring import ip_activity
    return await asyncio.to_thread(
        ip_activity, runtime, page=page, page_size=page_size,
        user_id=user_id)


@zagros_admin_router.get("/statistics/overview")
async def statistics_overview(runtime=Depends(get_runtime)):
    from app.platform.statistics import overview
    return await asyncio.to_thread(overview, runtime)


@zagros_admin_router.get("/statistics/traffic-history")
async def statistics_traffic_history(range: str = "day",
                                     start: str | None = None,
                                     end: str | None = None,
                                     runtime=Depends(get_runtime)):
    from app.platform.statistics import range_spec, system_history
    try:
        spec = range_spec(range, start, end)
    except (TypeError, ValueError) as exc:
        raise HTTPException(422, str(exc)) from exc
    return await asyncio.to_thread(system_history, runtime, spec)


@zagros_admin_router.get("/statistics/users/by-username/{username}")
async def statistics_user_overview(username: str,
                                   runtime=Depends(get_runtime)):
    from app.platform.statistics import user_overview
    result = await asyncio.to_thread(user_overview, runtime, username)
    if result is None:
        raise HTTPException(404, "user not found")
    return result


@zagros_admin_router.get("/statistics/users/by-username/{username}/traffic")
async def statistics_user_traffic(username: str, range: str = "day",
                                  start: str | None = None,
                                  end: str | None = None,
                                  runtime=Depends(get_runtime)):
    from app.platform.statistics import range_spec, user_overview, user_traffic
    try:
        spec = range_spec(range, start, end)
    except (TypeError, ValueError) as exc:
        raise HTTPException(422, str(exc)) from exc
    user = await asyncio.to_thread(user_overview, runtime, username)
    if user is None:
        raise HTTPException(404, "user not found")
    return await asyncio.to_thread(user_traffic, runtime, user["user_id"], spec)


# --------------------------------------------------------------------- #
# compatibility inventories (legacy dashboard deep links)
# --------------------------------------------------------------------- #

@zagros_admin_router.get("/sessions")
async def sessions_list(user_id: int | None = None, limit: int = 200,
                        runtime=Depends(get_runtime)):
    limit = max(1, min(limit, 1000))
    records = await runtime.sessions_store.history(user_id=user_id, limit=limit)
    return {"sessions": [r.model_dump(mode="json") for r in records]}


@zagros_admin_router.get("/client-sessions")
async def client_sessions(limit: int = 200, runtime=Depends(get_runtime)):
    from sqlalchemy import desc, select

    from app.persistence.models import RefreshTokenModel, UserModel

    limit = max(1, min(limit, 1000))

    def _sync():
        with runtime.session_factory() as s:
            stmt = (select(RefreshTokenModel, UserModel.username)
                    .join(UserModel, UserModel.id == RefreshTokenModel.user_id)
                    .order_by(desc(RefreshTokenModel.created_at)).limit(limit))
            return s.execute(stmt).all()

    rows = await asyncio.to_thread(_sync)
    return {"sessions": [{
        "token_hash": row.RefreshTokenModel.token_hash,
        "user_id": row.RefreshTokenModel.user_id,
        "username": row.username,
        "created_at": row.RefreshTokenModel.created_at,
        "expires_at": row.RefreshTokenModel.expires_at,
        "revoked": row.RefreshTokenModel.revoked,
        "rotated_to": row.RefreshTokenModel.rotated_to,
        "user_agent": row.RefreshTokenModel.user_agent,
    } for row in rows]}


@zagros_admin_router.delete("/client-sessions/{token_hash}")
async def client_session_revoke(token_hash: str, runtime=Depends(get_runtime)):
    record = await runtime.refresh_tokens.get(token_hash)
    if record is None:
        raise HTTPException(404, "session not found")
    await runtime.refresh_tokens.revoke(token_hash)
    return {"ok": True, "revoked": token_hash}


@zagros_admin_router.post("/client-sessions/user/{user_id}/revoke")
async def client_sessions_revoke_user(user_id: int, runtime=Depends(get_runtime)):
    if runtime.users.get_user(user_id) is None:
        raise HTTPException(404, "user not found")
    await runtime.refresh_tokens.revoke_all_for_user(user_id)
    return {"ok": True, "user_id": user_id}


@zagros_admin_router.get("/devices")
async def devices_list(limit: int = 500, runtime=Depends(get_runtime)):
    from sqlalchemy import desc, select

    from app.persistence.models import DeviceModel, UserModel

    limit = max(1, min(limit, 2000))

    def _sync():
        with runtime.session_factory() as s:
            stmt = (select(DeviceModel, UserModel.username)
                    .join(UserModel, UserModel.id == DeviceModel.user_id)
                    .order_by(desc(DeviceModel.last_seen)).limit(limit))
            return s.execute(stmt).all()

    rows = await asyncio.to_thread(_sync)
    return {"devices": [{
        "device_id": row.DeviceModel.device_id,
        "user_id": row.DeviceModel.user_id,
        "username": row.username,
        "name": row.DeviceModel.name,
        "platform": row.DeviceModel.platform,
        "app_version": row.DeviceModel.app_version,
        "last_ip": row.DeviceModel.last_ip,
        "first_seen": row.DeviceModel.first_seen,
        "last_seen": row.DeviceModel.last_seen,
        "current_core": row.DeviceModel.current_core,
        "cores": row.DeviceModel.cores_json,
    } for row in rows]}


@zagros_admin_router.delete("/devices/{device_id}")
async def devices_remove(device_id: str, runtime=Depends(get_runtime)):
    from sqlalchemy import delete

    from app.persistence.models import DeviceModel

    def _sync() -> int:
        with runtime.session_factory() as s:
            result = s.execute(
                delete(DeviceModel).where(DeviceModel.device_id == device_id))
            s.commit()
            return int(result.rowcount or 0)

    removed = await asyncio.to_thread(_sync)
    if removed == 0:
        raise HTTPException(404, "device not found")
    return {"ok": True, "removed": device_id}


# --------------------------------------------------------------------- #
# certificates
# --------------------------------------------------------------------- #

def _data_dir(runtime) -> str:
    url = runtime.database_url
    if url.startswith("sqlite:///"):
        from pathlib import Path

        return str(Path(url[10:]).parent)
    return "/var/lib/zagros"


@zagros_admin_router.get("/certificates")
async def certificates_list(runtime=Depends(get_runtime)):
    from app.platform import acme

    return {"certificates": [c.model_dump(mode="json")
                             for c in certificates.scan(_data_dir(runtime),
                                                        managed_only=True)],
            "acme": acme.acme_available()}


class AcmeIssueBody(BaseModel):
    domain: str
    email: str | None = None
    provider: str | None = None  # certbot | acme.sh | lego (auto = first found)
    force: bool = False
    # f-acmewild-1: wildcard (*.dom) issuance runs DNS-01 on lego with these.
    dns_provider: str | None = None   # lego provider id, e.g. "cloudflare"
    dns_credentials: dict[str, str] | None = None  # credential env vars


@zagros_admin_router.get("/certificates/acme")
async def certificates_acme_status(runtime=Depends(get_runtime)):
    """ACME reality: which clients exist on this host + every ACME-managed
    entry with expiry/renewal facts."""
    from app.platform import acme

    return acme.acme_status(_data_dir(runtime))


@zagros_admin_router.post("/certificates/acme/issue")
async def certificates_acme_issue(body: AcmeIssueBody, runtime=Depends(get_runtime)):
    """REAL issuance via the host ACME client (HTTP-01 standalone). A failed
    run returns the client's own error tail — never a fake success."""
    from app.platform import acme

    try:
        return await asyncio.to_thread(
            acme.issue, _data_dir(runtime), body.domain,
            email=body.email, provider_id=body.provider, force=body.force,
            dns_provider=body.dns_provider,
            dns_env=body.dns_credentials,
            seal=lambda env: runtime.cipher.encrypt_json(
                env, aad="acme-dns-env"))
    except acme.ACMEError as exc:
        raise HTTPException(422, str(exc)) from exc


class AcmeRenewBody(BaseModel):
    force: bool = False


@zagros_admin_router.post("/certificates/acme/{domain}/renew")
async def certificates_acme_renew(domain: str, body: AcmeRenewBody | None = None,
                                  runtime=Depends(get_runtime)):
    from app.platform import acme

    try:
        return await asyncio.to_thread(
            acme.renew, _data_dir(runtime), domain,
            force=bool(body and body.force),
            unseal=lambda blob: runtime.cipher.decrypt_json(
                blob, aad="acme-dns-env"))
    except acme.ACMEError as exc:
        raise HTTPException(422, str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc)) from exc


@zagros_admin_router.delete("/certificates/acme/{domain}")
async def certificates_acme_remove(domain: str, runtime=Depends(get_runtime)):
    """Delete an ACME entry — managed-store removal authoritative, provider
    cleanup best-effort and reported."""
    from app.platform import acme

    try:
        return await asyncio.to_thread(acme.remove_acme, _data_dir(runtime), domain)
    except acme.ACMEError as exc:
        raise HTTPException(422, str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc)) from exc


class CertImportBody(BaseModel):
    name: str
    cert_pem: str = Field(min_length=1)
    key_pem: str = Field(min_length=1)
    overwrite: bool = False


@zagros_admin_router.post("/certificates/import")
async def certificates_import(body: CertImportBody, runtime=Depends(get_runtime)):
    try:
        info = certificates.import_cert(
            _data_dir(runtime), body.name, body.cert_pem, body.key_pem,
            overwrite=body.overwrite)
    except FileExistsError as exc:
        raise HTTPException(409, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    return {"ok": True, "certificate": info.model_dump(mode="json")}


class CertSelfSignedBody(BaseModel):
    name: str
    common_name: str = Field(min_length=1)
    days: int = Field(default=3650, ge=1, le=3650)
    san_dns: list[str] = Field(default_factory=list)
    overwrite: bool = False


@zagros_admin_router.post("/certificates/self-signed")
async def certificates_self_signed(body: CertSelfSignedBody, runtime=Depends(get_runtime)):
    try:
        info = certificates.self_signed(
            _data_dir(runtime), body.name, body.common_name,
            days=body.days, san_dns=body.san_dns, overwrite=body.overwrite)
    except FileExistsError as exc:
        raise HTTPException(409, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    return {"ok": True, "certificate": info.model_dump(mode="json")}


@zagros_admin_router.delete("/certificates/{ident:path}")
async def certificates_remove(ident: str, runtime=Depends(get_runtime)):
    """Delete by stable identifier: the inventory `id` (data-dir-relative
    path — the ONLY handle that reaches core-materialized certs, item 18)
    or a plain managed name for the legacy caller contract."""
    ident = ident.strip().lstrip("/")
    # ACME-managed material must go through the ACME endpoint, which also
    # performs provider-side cleanup and reports it — a bare store delete
    # would orphan the provider account copy and leave a sidecar pointing
    # at files that no longer exist.
    managed_name = ident[len("certs/"):] if ident.startswith("certs/") else ident
    if "/" not in managed_name and managed_name:
        from app.platform import acme
        if acme.has_sidecar(_data_dir(runtime), managed_name):
            raise HTTPException(
                409, f"'{managed_name}' is ACME-managed — delete it via the "
                     f"ACME endpoint (DELETE /api/zagros/certificates/acme/"
                     f"{managed_name}) so provider cleanup runs and is reported")
    try:
        certificates.remove(_data_dir(runtime), ident)
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    return {"ok": True, "removed": ident}


# --------------------------------------------------------------------- #
# native Zagros multi-core nodes (standalone zagros-node agents)
# --------------------------------------------------------------------- #
# The legacy Marzban Xray-only node transport has been removed. A node is a
# separate Docker-deployed agent that can host EVERY core the panel supports
# (xray, sing-box, OpenVPN, WireGuard, SSH, SoftEther, PPTP). Pairing is
# certificate-pinned and every command is HMAC-signed; the business rules
# live in app/nodes/service.py, these routes only translate errors.


class NativeNodeCreateBody(NodeCreate):
    pass


class NodeUpdateBody(NodeUpdate):
    pass


class NativeNodePairBody(PairBody):
    pass


class NativeNodeLifecycleBody(LifecycleBody):
    pass


def _node_http_error(exc: Exception) -> HTTPException:
    """Map service-layer failures onto honest HTTP codes."""
    if isinstance(exc, KeyError):
        return HTTPException(404, "node not found")
    if isinstance(exc, PermissionError):
        return HTTPException(409, str(exc))
    if isinstance(exc, NodeClientError):
        return HTTPException(502, str(exc))
    if isinstance(exc, ValueError):
        message = str(exc)
        return HTTPException(409 if "already exists" in message else 422, message)
    raise exc


@zagros_admin_router.get("/nodes")
async def nodes_list(runtime=Depends(get_runtime)):
    """Every node with its last known health and core inventory."""
    return {"nodes": [node.model_dump(mode="json")
                      for node in await list_nodes(runtime)]}


# --------------------------------------------------------------------- #
# f-panel-keys-1: per-core-account credential view / rotate / ad-tag.
# Generic over cores: settings keys are surfaced selectively (never the
# whole blob) and rotation goes through the driver's KEY_ROTATION contract.
# --------------------------------------------------------------------- #
_VIEW_KEYS = ("uuid", "id", "password", "secret", "ad_tag", "username",
             "private_key", "public_key", "method", "key")


def _core_account_view(entry: dict, runtime=None) -> dict:
    settings = entry.get("settings") or {}
    credentials = {k: settings[k] for k in _VIEW_KEYS if settings.get(k)}
    from app.cores.drivers.mtproto.mtg_backend import is_web_protocol

    if is_web_protocol(entry.get("protocol") or settings.get("protocol") or settings.get("type")):
        # The platform stores the bare 16-byte key.  Never present that as a
        # WEB client secret: Telegram's form and deep link require the dd
        # spelling, plus the hostname (WEB has no TCP port).  Drop the raw
        # value before conversion too, so an invalid legacy row cannot leak
        # the bare key through the generic credential fallback.
        credentials.pop("secret", None)
        credentials.pop("dd", None)
        credentials.pop("tg_url", None)
        credentials.pop("ad_tag", None)
        from urllib.parse import urlencode

        from app.cores.drivers.mtproto.mtg_backend import dd_secret, raw_secret_key

        try:
            dd = dd_secret(raw_secret_key(settings.get("secret")))
            credentials["secret"] = dd
            credentials["dd"] = dd
            host = ""
            if runtime is not None:
                driver = runtime.core_manager.get(entry.get("core_id"))
                tags = set((settings.get("inbound_tags") or []))
                candidates = [
                    ib for ib in (getattr(driver, "settings", {}).get("inbounds") or [])
                    if is_web_protocol(ib.get("protocol"))
                    and (not tags or str(ib.get("tag")) in tags)
                ]
                if candidates:
                    host = str(candidates[0].get("host") or "")
                host = host or str(getattr(driver, "settings", {}).get("advertise_host") or "")
            if host:
                credentials["hostname"] = host
                credentials["tg_url"] = "tg://webproxy?" + urlencode(
                    {"secret": dd, "server": host})
        except Exception:
            # The generic credential row remains available even if an old or
            # hand-edited row has an invalid key; the driver will reject it on
            # the next account apply instead of leaking a malformed link.
            pass
    elif (entry.get("core_id") == "mtproto"
          and (entry.get("protocol") or settings.get("protocol")
               or settings.get("type")) == "mtproto" and runtime is not None):
        # Legacy MTProto has the same user-facing deep-link requirement as
        # WEB, but its secret spelling depends on the daemon's enabled modes.
        # Reuse the driver builder rather than duplicating dd/ee semantics here.
        try:
            driver = runtime.core_manager.get("mtproto")
            links = driver.legacy_telegram_links_for_settings(settings)
            if links:
                credentials["tg_url"] = links[0]["url"]
                credentials["tg_links"] = links
        except Exception:
            # An old/incomplete row still gets its ordinary credential fields;
            # never turn a view request into a credential rotation or a log dump.
            pass
    return {
        "core_id": entry.get("core_id"),
        "account_id": entry.get("account_id"),
        "protocol": entry.get("protocol"),
        "enabled": entry.get("enabled"),
        "credentials": credentials,
    }


def _platform_user_or_404(runtime, username: str):
    user = runtime.users.get_user_by_username(username)
    if user is None:
        raise HTTPException(404, "user has no platform identity")
    return user


@zagros_admin_router.get("/user/{username}/core-credentials")
async def user_core_credentials(username: str, runtime=Depends(get_runtime)):
    user = _platform_user_or_404(runtime, username)
    entries = await asyncio.to_thread(runtime.users.accounts_of, user.id)
    return {"accounts": [_core_account_view(e, runtime) for e in entries]}


class CoreCredentialRotateBody(BaseModel):
    core_id: str
    account_id: str


@zagros_admin_router.post("/user/{username}/core-credentials/rotate")
async def user_core_credential_rotate(username: str, body: CoreCredentialRotateBody,
                                      runtime=Depends(get_runtime)):
    """Rotate an account's secret material via its driver (KEY_ROTATION)."""
    import asyncio as _asyncio
    from app.cores.exceptions import CapabilityNotSupportedError

    user = _platform_user_or_404(runtime, username)
    entries = await asyncio.to_thread(runtime.users.accounts_of, user.id)
    entry = next((e for e in entries
                  if e["core_id"] == body.core_id and e["account_id"] == body.account_id),
                 None)
    if entry is None:
        raise HTTPException(404, "core account not found for this user")
    from app.cores.types import UserAccount as _UA
    account = _UA(
        user_id=user.id, username=username, account_id=body.account_id,
        protocol=entry["protocol"], enabled=bool(entry["enabled"]),
        settings=dict(entry["settings"]),
    )
    driver = runtime.core_manager.get(body.core_id)
    try:
        rotated = await driver.rotate_credentials(account)
    except CapabilityNotSupportedError as exc:
        raise HTTPException(422,
                            f"core '{body.core_id}' does not support key rotation") from exc
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(502, f"rotation failed: {exc}") from exc
    await _asyncio.to_thread(
        runtime.users.upsert_core_account,
        user_id=user.id, core_id=body.core_id, account_id=body.account_id,
        protocol=entry["protocol"], enabled=bool(entry["enabled"]),
        settings=dict(rotated.settings))
    return {"ok": True, "credentials": _core_account_view(
        {**entry, "settings": dict(rotated.settings)}, runtime)["credentials"]}


class CoreAdTagBody(BaseModel):
    core_id: str
    account_id: str
    ad_tag: str = Field(min_length=0, max_length=64)


@zagros_admin_router.post("/user/{username}/core-credentials/ad-tag")
async def user_core_credential_adtag(username: str, body: CoreAdTagBody,
                                     runtime=Depends(get_runtime)):
    """Set/clear the MTProto promoted-channel tag on ONE user account.

    Empty string clears the tag. The daemon hot-reloads; clients on the same
    port keep working and new connections carry the new tag."""
    import asyncio as _asyncio

    tag = (body.ad_tag or "").strip().lower()
    if tag and (len(tag) != 32 or not all(c in "0123456789abcdef" for c in tag)):
        raise HTTPException(422, "ad tag must be 32 hex characters (or empty to clear)")
    user = _platform_user_or_404(runtime, username)
    entries = await asyncio.to_thread(runtime.users.accounts_of, user.id)
    entry = next((e for e in entries
                  if e["core_id"] == body.core_id and e["account_id"] == body.account_id),
                 None)
    if entry is None:
        raise HTTPException(404, "core account not found for this user")
    settings = dict(entry["settings"])
    from app.cores.drivers.mtproto.mtg_backend import is_web_protocol

    if is_web_protocol(entry.get("protocol") or settings.get("protocol") or settings.get("type")):
        raise HTTPException(422, "ad tags are only supported for legacy MTProto accounts")
    if tag:
        settings["ad_tag"] = tag
    else:
        settings.pop("ad_tag", None)
    from app.cores.types import UserAccount as _UA
    account = _UA(
        user_id=user.id, username=username, account_id=body.account_id,
        protocol=entry["protocol"], enabled=bool(entry["enabled"]),
        settings=settings,
    )
    driver = runtime.core_manager.get(body.core_id)
    try:
        await driver.update_account(account)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(502, f"ad tag apply failed: {exc}") from exc
    await _asyncio.to_thread(
        runtime.users.upsert_core_account,
        user_id=user.id, core_id=body.core_id, account_id=body.account_id,
        protocol=entry["protocol"], enabled=bool(entry["enabled"]),
        settings=settings)
    return {"ok": True, "ad_tag": tag}


@zagros_admin_router.post("/nodes", status_code=201)
async def nodes_create(body: NativeNodeCreateBody,
                       runtime=Depends(get_runtime)):
    """Create a node, issue its one-time token and return the installer command.

    The token is returned exactly once; only its SHA-256 (plus a sealed copy
    the panel needs to finish pairing) is stored.
    """
    try:
        node, installer = await create_node(runtime, body)
    except Exception as exc:  # noqa: BLE001 — mapped below
        raise _node_http_error(exc) from exc
    return {"node": node.model_dump(mode="json"),
            "installer": installer.model_dump(mode="json")}


@zagros_admin_router.get("/nodes/{node_id}")
async def nodes_get(node_id: int, runtime=Depends(get_runtime)):
    node = await get_node(runtime, node_id)
    if node is None:
        raise HTTPException(404, "node not found")
    return node.model_dump(mode="json")


@zagros_admin_router.put("/nodes/{node_id}")
async def nodes_update(node_id: int, body: NodeUpdateBody,
                       runtime=Depends(get_runtime)):
    """Rename, retarget or re-price a node.

    Changing the address invalidates the pinned certificate and the sealed
    signing key: the node goes back to ``pending`` and must be paired again.
    """
    try:
        node = await update_node(runtime, node_id, body)
    except Exception as exc:  # noqa: BLE001
        raise _node_http_error(exc) from exc
    return node.model_dump(mode="json")


@zagros_admin_router.get("/nodes/{node_id}/installer-command")
async def nodes_installer_command(node_id: int, rotate: bool = False,
                                  runtime=Depends(get_runtime)):
    """Show the installer command (``?rotate=true`` issues a fresh token)."""
    try:
        installer = await installer_command(runtime, node_id, rotate=rotate)
    except Exception as exc:  # noqa: BLE001
        raise _node_http_error(exc) from exc
    return installer.model_dump(mode="json")


@zagros_admin_router.post("/nodes/{node_id}/discover")
async def nodes_discover(node_id: int, runtime=Depends(get_runtime)):
    """Ask the node's read-only info port who it is.

    Nothing is trusted yet: the returned fingerprint must be compared with
    the one the installer printed on the node before pairing.
    """
    try:
        return (await discover(runtime, node_id)).model_dump(mode="json")
    except Exception as exc:  # noqa: BLE001
        raise _node_http_error(exc) from exc


@zagros_admin_router.post("/nodes/{node_id}/pair")
async def nodes_pair(node_id: int, body: NativeNodePairBody,
                     runtime=Depends(get_runtime)):
    """Pin the node's certificate and exchange the signing key.

    This is the trust-on-first-use step: the caller must pass the
    fingerprint they verified (from the node's console or from
    ``/discover``), and it is checked against the certificate the node
    actually serves on the control plane.
    """
    try:
        node = await pair(
            runtime, node_id,
            certificate_fingerprint=body.certificate_fingerprint,
            registration_token=(body.registration_token.get_secret_value()
                                if body.registration_token else None),
            node_id_hint=body.node_id,
        )
    except Exception as exc:  # noqa: BLE001
        raise _node_http_error(exc) from exc
    return node.model_dump(mode="json")


@zagros_admin_router.post("/nodes/{node_id}/reconnect")
async def nodes_reconnect(node_id: int, runtime=Depends(get_runtime)):
    """Bring a node back online, pairing it first if that is what is missing.

    Everything a stuck node needs in one call: a heartbeat when the pairing is
    intact, otherwise discovery + pairing with the installer's one-time token,
    then the configuration push and core start that make it serve traffic.
    """
    try:
        node = await reconnect(runtime, node_id)
    except Exception as exc:  # noqa: BLE001
        raise _node_http_error(exc) from exc
    return node.model_dump(mode="json")


@zagros_admin_router.post("/nodes/{node_id}/heartbeat")
async def nodes_heartbeat(node_id: int, runtime=Depends(get_runtime)):
    """Verify the signing key end-to-end and refresh health + inventory."""
    try:
        node = await heartbeat(runtime, node_id)
    except Exception as exc:  # noqa: BLE001
        raise _node_http_error(exc) from exc
    return node.model_dump(mode="json")


@zagros_admin_router.get("/nodes/{node_id}/cores")
async def nodes_cores(node_id: int, runtime=Depends(get_runtime)):
    """Live inventory: installed cores + the catalog of installable ones."""
    try:
        inventory = await node_cores(runtime, node_id)
    except Exception as exc:  # noqa: BLE001
        raise _node_http_error(exc) from exc
    return inventory.model_dump(mode="json")


@zagros_admin_router.get("/nodes/{node_id}/cores/{core_id}/settings")
async def nodes_core_settings(node_id: int, core_id: str,
                              runtime=Depends(get_runtime)):
    """A core's effective settings on the node (secrets masked by the node)."""
    try:
        return await core_settings(runtime, node_id, core_id)
    except Exception as exc:  # noqa: BLE001
        raise _node_http_error(exc) from exc


@zagros_admin_router.put("/nodes/{node_id}/cores/{core_id}/settings")
async def nodes_core_settings_update(node_id: int, core_id: str,
                                     body: dict,
                                     runtime=Depends(get_runtime)):
    """Patch a core's settings on the node (validated against its schema)."""
    try:
        settings = body.get("settings") if isinstance(body, dict) else None
        return await update_core_settings(runtime, node_id, core_id,
                                          settings or {})
    except Exception as exc:  # noqa: BLE001
        raise _node_http_error(exc) from exc


@zagros_admin_router.post("/nodes/{node_id}/cores/{core_id}/lifecycle")
async def nodes_core_lifecycle(node_id: int, core_id: str,
                               body: NativeNodeLifecycleBody,
                               runtime=Depends(get_runtime)):
    """install / uninstall / start / stop / restart / update a core on a node.

    Long actions run as a job on the node; this call follows the job to a
    terminal state, so a slow download cannot be cut short by a proxy.
    """
    try:
        result = await core_lifecycle(
            runtime, node_id, core_id, action=body.action,
            settings=body.settings, purge=body.purge, force=body.force,
            version=body.version, start_after=body.start_after)
    except Exception as exc:  # noqa: BLE001
        raise _node_http_error(exc) from exc
    return result


@zagros_admin_router.get("/nodes/{node_id}/cores/{core_id}/versions")
async def nodes_core_versions(node_id: int, core_id: str, limit: int = 10,
                              runtime=Depends(get_runtime)):
    """Upstream releases a core on this node can be pinned to.

    The node installs from the same upstream releases the master would (its
    drivers are a vendored copy of these), so the panel can offer the list
    without asking the node — and it can do so for cores the master itself
    does not run.
    """
    try:
        return await core_versions(runtime, node_id, core_id, limit=limit)
    except Exception as exc:  # noqa: BLE001
        raise _node_http_error(exc) from exc


@zagros_admin_router.get("/nodes/{node_id}/cores/{core_id}/logs")
async def nodes_core_logs(node_id: int, core_id: str, tail: int = 200,
                          runtime=Depends(get_runtime)):
    try:
        return await core_logs(runtime, node_id, core_id, tail)
    except Exception as exc:  # noqa: BLE001
        raise _node_http_error(exc) from exc


@zagros_admin_router.post("/nodes/{node_id}/sync")
async def nodes_sync(node_id: int, runtime=Depends(get_runtime)):
    """Push the master's inbound configuration to the node and bind hosts.

    After a successful sync a client configuration whose address points at
    the node's IP is served by the node itself.
    """
    try:
        result = await sync_node(runtime, node_id)
    except Exception as exc:  # noqa: BLE001
        raise _node_http_error(exc) from exc
    return result.model_dump(mode="json")


@zagros_admin_router.delete("/nodes/{node_id}")
async def nodes_delete(node_id: int, force: bool = False,
                       runtime=Depends(get_runtime)):
    """Revoke the panel's authority on the node, then forget it.

    Revocation is attempted first and is mandatory unless ``force=true`` is
    passed — deleting a live node without revoking it would leave the panel's
    signing key accepted on a server nobody manages any more.
    """
    try:
        return await delete_node(runtime, node_id, force=force)
    except Exception as exc:  # noqa: BLE001
        raise _node_http_error(exc) from exc


# --------------------------------------------------------------------- #
# users: multi-core online states (item 14)
# --------------------------------------------------------------------- #

@zagros_admin_router.get("/users/online")
async def users_online_states(runtime=Depends(get_runtime)):
    """Per-user MULTI-CORE online states for the dashboard presence dot.

    * ``online`` — the freshest device-limit collect saw ≥1 session/presence
      for the user on ANY core (or the legacy xray flow touched online_at
      within the window);
    * ``offline`` — no session anywhere AND ≥1 online-capable core actually
      answered its read and NO probe failed;
    * ``unknown`` — ≥1 core failed its read in the last pass, OR NO
      online-capable core answered at all. A core without an online API
      must never fabricate 'offline': absence of evidence is not evidence
      of absence.
    * ``counts`` — the three buckets tallied, so an aggregate display
      (the Overview "Online now" tile) can never disagree with the dots.
    """
    window = 90.0
    try:
        snapshot = (await runtime.kv.get_value("online.last_collect")) or {}
    except Exception:  # noqa: BLE001
        snapshot = {}
    online_ids = set(snapshot.get("online_user_ids") or [])
    failed = list(snapshot.get("failed_cores") or [])
    # snapshots predating the diagnostic field carry no count: treat a
    # missing count as "nothing answered" (honest, never a fake offline)
    probed = snapshot.get("probed_cores")
    probed = int(probed) if probed is not None else 0

    def _fresh_usernames() -> set[str]:
        now = datetime.now(timezone.utc)
        out: set[str] = set()
        try:
            from app.db import GetDB
            from app.db.models import User as LegacyUser

            with GetDB() as db:
                rows = db.query(LegacyUser.username, LegacyUser.online_at).all()
        except Exception:  # noqa: BLE001 — legacy store optional
            return out
        for username, online_at in rows:
            if not online_at:
                continue
            seen = online_at.replace(tzinfo=timezone.utc) \
                if online_at.tzinfo is None else online_at
            if (now - seen).total_seconds() <= window:
                out.add(username)
        return out

    def _pid_username_map() -> dict[int, str]:
        return {row.id: row.username for row in runtime.users.list_users(limit=100000)}

    fresh = await asyncio.to_thread(_fresh_usernames)
    try:
        pid_map = await asyncio.to_thread(_pid_username_map)
    except Exception:  # noqa: BLE001
        pid_map = {}
    states: dict[str, str] = {}
    for pid, username in pid_map.items():
        if pid in online_ids or username in fresh:
            states[username] = "online"
        elif failed or probed == 0:
            # failed read → state unknowable; no answering online API on
            # this deployment → equally unknowable (item 15)
            states[username] = "unknown"
        else:
            states[username] = "offline"
    # counts are free here — the Overview's "Online now" tile reads them so
    # it can never drift from the dots this endpoint paints
    counts = {"online": 0, "offline": 0, "unknown": 0}
    for state in states.values():
        counts[state] = counts.get(state, 0) + 1
    return {"states": states, "counts": counts,
            "collect_ts": snapshot.get("ts"),
            "failed_cores": failed, "probed_cores": probed,
            "window_seconds": int(window)}


# --------------------------------------------------------------------- #
# subscription page templates
#
# Marzban needed an env var plus shell access to point the panel at a
# custom template. Here an operator uploads an HTML page and picks it in
# the Subscriptions section; selection is by file name only and the
# renderer resolves it inside the managed directory, so no settings value
# can reach outside it. A template that fails to render degrades to the
# built-in page — subscribers never see a broken subscription.
# --------------------------------------------------------------------- #

async def _template_sample_context(runtime, request: Request | None = None):
    """A representative render context built from THIS panel's identity, so
    a validation render sees the brand/support URL a real page would."""
    from app.portal.render import sample_context

    brand, app_name, support_url, lang = "Zagros", "Zagros", None, "fa"
    try:
        settings = await runtime.portal_settings.get_portal_settings()
        brand, app_name = settings.effective_brand(), settings.app_name
        support_url, lang = settings.support_url, settings.default_lang or "fa"
        base = (settings.normalize().public_base_url() or "").rstrip("/")
    except Exception:  # noqa: BLE001 — a sample is a sample
        base = ""
    if not base and request is not None:
        base = f"{request.url.scheme}://{request.url.netloc}"
    url = f"{base}/sub/SAMPLETOKEN" if base else None
    return sample_context(brand=brand, app_name=app_name, support_url=support_url,
                          lang=lang, subscription_url=url)


@zagros_admin_router.get("/subscription/templates")
async def list_subscription_templates(runtime=Depends(get_runtime)):
    """Uploaded subscription page templates: name, size, modified_at — plus
    which one is active, whether it exists, and the last serve-time failure
    (so "why is the built-in page showing?" is answered right here)."""
    from app.portal.templates_store import (
        data_dir_for, last_failure, list_templates, template_exists)

    data_dir = data_dir_for(runtime)
    active: str | None = None
    try:
        settings = await runtime.portal_settings.get_portal_settings()
        active = settings.subscription_template or None
    except Exception:  # noqa: BLE001
        active = None
    return {
        "templates": list_templates(data_dir),
        "active": active,
        "active_exists": bool(active and template_exists(data_dir, active)),
        "last_failure": last_failure(),
    }


@zagros_admin_router.get("/subscription/templates/preview", response_class=HTMLResponse)
async def preview_subscription_template(name: str, request: Request,
                                        username: str | None = None,
                                        runtime=Depends(get_runtime)):
    """Render an uploaded template the way subscribers will see it.

    Without ``username`` a sample subscriber (every artifact kind, quota,
    expiry) is used; with one, that user's real page. Errors come back as
    422 with the line number — never a silent fallback here."""
    from app.portal.render import render_with_template_strict
    from app.portal.templates_store import TemplateError, data_dir_for

    if username:
        row = await asyncio.to_thread(runtime.users.get_user_by_username, username)
        if row is None:
            raise HTTPException(404, f"user '{username}' not found")
        page = await runtime.portal.build_page(row.id, public_host=request.url.hostname)
        if page is None:
            raise HTTPException(404, "subscription not found")
        # the same link the Users page copies/QRs for this user
        try:
            from app.utils.jwt import create_subscription_token

            settings = (await runtime.portal_settings.get_portal_settings()).normalize()
            base = (settings.public_base_url() or f"{request.url.scheme}://{request.url.netloc}").rstrip("/")
            page.subscription_url = f"{base}{settings.canonical_path(create_subscription_token(username))}"
        except Exception:  # noqa: BLE001 — a preview still renders without it
            page.subscription_url = f"{request.url.scheme}://{request.url.netloc}/sub/<token>"
    else:
        page = (await _template_sample_context(runtime, request))["page"]
    try:
        html = render_with_template_strict(page, name, data_dir_for(runtime))
    except TemplateError as exc:
        raise HTTPException(422, str(exc)) from exc
    return HTMLResponse(_preview_storage_shim(html), headers={
        "Cache-Control": "no-store",
        # a preview is an admin-only artifact; never let it be framed by others
        "Content-Security-Policy": "frame-ancestors 'self'",
    })


# The dashboard shows a preview inside a sandboxed iframe WITHOUT
# allow-same-origin, so a third-party template can never reach the admin's
# session. In that sandbox `localStorage` throws — and Marzban templates
# (language toggle, theme) read it on load and would die on the first line.
# An in-memory stand-in is installed only where the real one is unavailable;
# on a real subscriber page this script is not present at all.
_PREVIEW_STORAGE_SHIM = (
    "<script>(function(){try{void window.localStorage.length;return}catch(e){}"
    "var mem=function(){var s={};return{getItem:function(k){return Object.prototype"
    ".hasOwnProperty.call(s,k)?s[k]:null},setItem:function(k,v){s[k]=String(v)},"
    "removeItem:function(k){delete s[k]},clear:function(){s={}},key:function(i)"
    "{return Object.keys(s)[i]||null},get length(){return Object.keys(s).length}}};"
    "try{Object.defineProperty(window,'localStorage',{value:mem(),configurable:true});"
    "Object.defineProperty(window,'sessionStorage',{value:mem(),configurable:true})}"
    "catch(e){}})();</script>"
)
_HEAD_OPEN_RE = re.compile(r"<head\b[^>]*>", re.IGNORECASE)


def _preview_storage_shim(html: str) -> str:
    match = _HEAD_OPEN_RE.search(html)
    if match:
        return html[:match.end()] + _PREVIEW_STORAGE_SHIM + html[match.end():]
    return _PREVIEW_STORAGE_SHIM + html


@zagros_admin_router.get("/subscription/templates/starter",
                         response_class=PlainTextResponse)
async def starter_subscription_template():
    """A working starting point to download, edit and upload back."""
    from app.portal.templates_store import STARTER_TEMPLATE

    return PlainTextResponse(
        STARTER_TEMPLATE,
        headers={"Content-Disposition":
                 'attachment; filename="subscription-starter.html"'},
    )


@zagros_admin_router.post("/subscription/templates")
async def upload_subscription_template(request: Request,
                                       file: UploadFile = File(...),
                                       activate: bool = Form(default=True),
                                       runtime=Depends(get_runtime)):
    """Store an operator-authored HTML template (max 1 MB, .html/.htm).

    The upload is validated with a test render against a sample subscriber:
    a template that cannot render is rejected (400, with the line number)
    and nothing is stored. A stored template is **activated at once**
    (``activate=false`` to only upload): that is what every operator who
    pressed "upload" meant, and it removes the "uploaded but forgot to
    Save" trap that showed the built-in page.
    """
    from app.portal.templates_store import (
        TemplateError, data_dir_for, list_templates, save_template)

    try:
        content = await file.read()
        context = await _template_sample_context(runtime, request)
        name = save_template(data_dir_for(runtime), file.filename or "", content,
                             context=context)
    except TemplateError as exc:
        raise HTTPException(400, str(exc)) from exc
    finally:
        await file.close()
    activated = False
    if activate:
        try:
            settings = await runtime.portal_settings.get_portal_settings()
            if settings.subscription_template != name:
                await runtime.portal_settings.save_portal_settings(
                    settings.model_copy(update={"subscription_template": name}))
            activated = True
        except Exception as exc:  # noqa: BLE001 — stored, but not selected
            logger.warning("template %r stored but could not be activated: %s", name, exc)
    return {"name": name, "activated": activated,
            "templates": list_templates(data_dir_for(runtime))}


class SubscriptionTemplateSelect(BaseModel):
    name: str | None = Field(default=None, max_length=80,
                             description="uploaded template file name; null/empty = built-in page")


@zagros_admin_router.put("/subscription/templates/active")
async def select_subscription_template(body: SubscriptionTemplateSelect,
                                       runtime=Depends(get_runtime)):
    """Pick the active template (or the built-in page) — only that setting,
    so choosing a page never re-validates or re-applies the listener the
    way the full portal-settings PUT does."""
    from app.portal.templates_store import TemplateError, data_dir_for, safe_name, template_exists

    name = (body.name or "").strip() or None
    if name:
        try:
            name = safe_name(name)
        except TemplateError as exc:
            raise HTTPException(400, str(exc)) from exc
        if not template_exists(data_dir_for(runtime), name):
            raise HTTPException(404, f"template '{name}' is not on the server")
    settings = await runtime.portal_settings.get_portal_settings()
    if settings.subscription_template != name:
        try:
            await runtime.portal_settings.save_portal_settings(
                settings.model_copy(update={"subscription_template": name}))
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
    return {"active": name}


@zagros_admin_router.delete("/subscription/templates/{name}")
async def delete_subscription_template(name: str, runtime=Depends(get_runtime)):
    """Delete an uploaded template.

    Deleting the currently selected one is allowed: the portal serves the
    built-in page again until another template is chosen.
    """
    from app.portal.templates_store import (
        TemplateError, data_dir_for, delete_template, list_templates, safe_name)

    try:
        name = safe_name(name)
        deleted = delete_template(data_dir_for(runtime), name)
    except TemplateError as exc:
        raise HTTPException(400, str(exc)) from exc
    if not deleted:
        raise HTTPException(404, "template not found")
    # the selection must not keep pointing at a file that is gone
    try:
        settings = await runtime.portal_settings.get_portal_settings()
        if settings.subscription_template == name:
            await runtime.portal_settings.save_portal_settings(
                settings.model_copy(update={"subscription_template": None}))
    except Exception as exc:  # noqa: BLE001 — the file is gone either way
        logger.warning("could not clear the deleted template %r from settings: %s", name, exc)
    return {"deleted": name, "templates": list_templates(data_dir_for(runtime))}


# --------------------------------------------------------------------- #
# panel network settings — validated DB desired state + host-agent apply
# --------------------------------------------------------------------- #

def _panel_network_runtime_settings(runtime):
    """Actual process/.env network state, independent of staged DB desired state."""
    import config
    from app.platform.network_settings import PanelNetworkSettings

    scheme = "https" if config.TLS_MODE == "on" else "http"
    certificate_id = None
    configured_cert = str(getattr(config, "UVICORN_SSL_CERTFILE", "") or "")
    if scheme == "https" and configured_cert:
        try:
            wanted = Path(configured_cert).resolve()
            found = next((item for item in certificates.scan(
                _data_dir(runtime), managed_only=True)
                if Path(item.path).resolve() == wanted), None)
            certificate_id = found.id if found else None
        except OSError:
            certificate_id = None
    values = {
        "domain": config.DOMAIN or None,
        "port": int(config.UVICORN_PORT),
        "scheme": scheme,
        "bind_address": config.UVICORN_HOST,
        "trusted_proxies": [],
        "tls_certificate_id": certificate_id,
    }
    if scheme == "https" and not certificate_id:
        # Read-only representation of a historical/external TLS path. A future
        # Apply refuses it as a rollback baseline until the cert is imported.
        return PanelNetworkSettings.model_construct(**values)
    return PanelNetworkSettings.model_validate(values)


async def _panel_network_settings(runtime):
    from app.platform.network_settings import PanelNetworkSettings

    raw = await runtime.kv.get_value(_PANEL_NETWORK_KEY)
    if raw:
        return PanelNetworkSettings.model_validate(raw)
    return _panel_network_runtime_settings(runtime)


def _validate_network_certificate(runtime, settings) -> None:
    ident = (settings.tls_certificate_id or "").strip()
    if not ident:
        return
    inventory = certificates.scan(_data_dir(runtime), managed_only=True)
    found = next((item for item in inventory
                  if item.id == ident or item.name == ident), None)
    if found is None:
        raise ValueError(f"TLS certificate '{ident}' does not exist")
    if found.expired or not found.has_key:
        raise ValueError(f"TLS certificate '{ident}' is expired or has no private key")
    hostname = settings.domain
    if hostname and not certificates.certificate_covers(found.path, hostname):
        raise ValueError(
            f"TLS certificate '{ident}' does not cover panel hostname '{hostname}'")


async def _validate_panel_port_ownership(runtime, settings) -> list[dict[str, Any]]:
    import config
    from app.platform.network_settings import detect_port_conflicts

    conflicts = await detect_port_conflicts(
        runtime, settings, current_panel_port=int(config.UVICORN_PORT))
    if conflicts:
        raise HTTPException(409, conflicts[0].message())
    return [item.model_dump(mode="json") for item in conflicts]


async def _reconcile_panel_network_transaction(runtime) -> dict[str, Any] | None:
    """Commit/rollback DB desired state from the root agent's final result."""
    from app.platform.network_settings import HostNetworkRequest

    pending = await runtime.kv.get_value(_PANEL_NETWORK_PENDING_KEY)
    if not isinstance(pending, dict) or not pending.get("operation_id"):
        return None
    result = HostNetworkRequest().status(str(pending["operation_id"]))
    status = result.get("status")
    if status == "success":
        # Candidate was staged before the recreate so the new process sees a
        # coherent source of truth. Success finalizes it as rollback baseline.
        await runtime.kv.set_value(
            _PANEL_NETWORK_APPLIED_KEY, dict(pending.get("candidate") or {}))
        await runtime.kv.set_value(_PANEL_NETWORK_PENDING_KEY, None)
    elif status == "failed":
        await runtime.kv.set_value(
            _PANEL_NETWORK_KEY, dict(pending.get("previous") or {}))
        await runtime.kv.set_value(_PANEL_NETWORK_PENDING_KEY, None)
    return result


# --------------------------------------------------------------------- #
# f-branding-1: operator white-labeling of the dashboard
# --------------------------------------------------------------------- #

@zagros_admin_router.get("/settings/branding")
async def branding_get(runtime=Depends(get_runtime)):
    from app.platform import branding as _branding

    return _branding.load(runtime.session_factory).public_dict()


@zagros_admin_router.put("/settings/branding")
async def branding_put(
    body: dict[str, Any],
    runtime=Depends(get_runtime),
    request: Request = None,
):
    from app.platform import branding as _branding

    try:
        current = _branding.load(runtime.session_factory)
        merged = {**current.model_dump(),
                  **{k: v for k, v in body.items()}}
        branding = _branding.Branding.model_validate(merged)
    except Exception as exc:
        raise HTTPException(422, f"invalid branding: {exc}") from exc
    _branding.save(runtime.session_factory, branding)
    _audit(runtime, "branding.update", target="settings",
           detail={"panel_name": branding.panel_name,
                   "accent_color": branding.accent_color},
           request=request)
    return branding.public_dict()


class UsageCoefficientsBody(BaseModel):
    master: float = Field(default=1.0, gt=0, le=1000)
    quota_multiplier: float = Field(default=1.0, gt=0, le=1000)
    billing_multiplier: float = Field(default=1.0, gt=0, le=1000)
    inbounds: dict[str, float] = Field(default_factory=dict)


@zagros_admin_router.get("/settings/usage-coefficients")
async def usage_coefficients_get(runtime=Depends(get_runtime)):
    """f-usagecoeff-1: master + per-inbound factors and the quota/billing
    split. Defaults (1.0 everywhere) reproduce legacy behaviour exactly."""
    from app.platform import settings_kv
    from app.platform.usage_coeffs import (
        K_BILLING, K_INBOUNDS, K_MASTER, K_QUOTA)

    sf = runtime.session_factory
    raw_inbounds = settings_kv.load(sf, K_INBOUNDS, {}) or {}
    return {
        "master": float(settings_kv.load(sf, K_MASTER, 1.0) or 1.0),
        "quota_multiplier": float(settings_kv.load(sf, K_QUOTA, 1.0) or 1.0),
        "billing_multiplier": float(settings_kv.load(sf, K_BILLING, 1.0) or 1.0),
        "inbounds": {str(k): float(v) for k, v in raw_inbounds.items()
                     if isinstance(v, (int, float))},
    }


@zagros_admin_router.put("/settings/usage-coefficients")
async def usage_coefficients_put(
    body: UsageCoefficientsBody,
    runtime=Depends(get_runtime),
    request: Request = None,
):
    """Persist coefficient factors. Coefficients change money — every save
    lands in the audit log with the previous values for comparison."""
    from app.platform import settings_kv
    from app.platform.usage_coeffs import (
        K_BILLING, K_INBOUNDS, K_MASTER, K_QUOTA)

    sf = runtime.session_factory
    before = {
        "master": settings_kv.load(sf, K_MASTER, 1.0),
        "quota_multiplier": settings_kv.load(sf, K_QUOTA, 1.0),
        "billing_multiplier": settings_kv.load(sf, K_BILLING, 1.0),
        "inbounds": settings_kv.load(sf, K_INBOUNDS, {}),
    }
    clean_inbounds = {}
    for tag, factor in body.inbounds.items():
        tag = str(tag).strip()
        try:
            factor = float(factor)
        except (TypeError, ValueError):
            continue
        if tag and factor > 0:
            clean_inbounds[tag] = round(factor, 4)
    settings_kv.save(sf, K_MASTER, float(body.master))
    settings_kv.save(sf, K_QUOTA, float(body.quota_multiplier))
    settings_kv.save(sf, K_BILLING, float(body.billing_multiplier))
    settings_kv.save(sf, K_INBOUNDS, clean_inbounds)
    _audit(runtime, "usage_coefficients.update", target="settings",
           detail={"before": before, "after": body.model_dump()},
           request=request)
    return {"ok": True, "master": float(body.master),
            "quota_multiplier": float(body.quota_multiplier),
            "billing_multiplier": float(body.billing_multiplier),
            "inbounds": clean_inbounds}


@zagros_admin_router.get("/settings/panel-network")
async def panel_network_get(runtime=Depends(get_runtime)):
    await _reconcile_panel_network_transaction(runtime)
    return (await _panel_network_settings(runtime)).model_dump(mode="json")


@zagros_admin_router.post("/settings/panel-network/test")
async def panel_network_test(body: dict[str, Any], runtime=Depends(get_runtime)):
    from app.platform.network_settings import PanelNetworkSettings

    try:
        settings = PanelNetworkSettings.model_validate(body)
        _validate_network_certificate(runtime, settings)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    await _validate_panel_port_ownership(runtime, settings)
    return {
        "ok": True,
        "public_url": settings.public_url(),
        "bind": f"{settings.bind_address}:{settings.port}",
        "tls": settings.scheme == "https",
        "certificate": settings.tls_certificate_id,
        "trusted_proxy_count": len(settings.trusted_proxies),
        "apply_mode": "host-agent-atomic-recreate",
    }


@zagros_admin_router.put("/settings/panel-network")
async def panel_network_save(body: dict[str, Any], runtime=Depends(get_runtime)):
    from app.platform.network_settings import PanelNetworkSettings

    await _reconcile_panel_network_transaction(runtime)
    if await runtime.kv.get_value(_PANEL_NETWORK_PENDING_KEY):
        raise HTTPException(409, "a panel network Apply transaction is still pending")
    try:
        settings = PanelNetworkSettings.model_validate(body)
        _validate_network_certificate(runtime, settings)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    await runtime.kv.set_value(_PANEL_NETWORK_KEY, settings.model_dump(mode="json"))
    return {"ok": True, "settings": settings.model_dump(mode="json")}


async def _panel_network_apply_locked(body: dict[str, Any], runtime):
    from app.platform.network_settings import HostNetworkRequest, PanelNetworkSettings

    await _reconcile_panel_network_transaction(runtime)
    if await runtime.kv.get_value(_PANEL_NETWORK_PENDING_KEY):
        raise HTTPException(409, "a panel network Apply transaction is still pending")
    try:
        settings = PanelNetworkSettings.model_validate(body)
        _validate_network_certificate(runtime, settings)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    await _validate_panel_port_ownership(runtime, settings)
    requester = HostNetworkRequest()
    if not requester.agent_ready():
        raise HTTPException(
            503,
            "Zagros host network agent is not installed; Apply cannot mutate desired state")
    applied = await runtime.kv.get_value(_PANEL_NETWORK_APPLIED_KEY)
    previous_model = (PanelNetworkSettings.model_validate(applied)
                      if applied else _panel_network_runtime_settings(runtime))
    if previous_model.scheme == "https" and not previous_model.tls_certificate_id:
        raise HTTPException(
            409,
            "current HTTPS certificate is not in the managed certificate store; "
            "import/select it before Apply so rollback is possible")
    previous = previous_model.model_dump(mode="json")
    candidate = settings.model_dump(mode="json")
    # Stage the DB transaction before publishing the atomic host request: a
    # watcher can never recreate the panel into a candidate the new process
    # cannot read. Request failure restores synchronously; host failure is
    # reconciled from its signed-by-filesystem result on status/settings read.
    operation = secrets.token_hex(16)
    await runtime.kv.set_value(_PANEL_NETWORK_PENDING_KEY, {
        "operation_id": operation, "previous": previous,
        "candidate": candidate,
    })
    await runtime.kv.set_value(_PANEL_NETWORK_KEY, candidate)
    try:
        accepted = requester.request(settings, operation_id=operation)
    except RuntimeError as exc:
        await runtime.kv.set_value(_PANEL_NETWORK_KEY, previous)
        await runtime.kv.set_value(_PANEL_NETWORK_PENDING_KEY, None)
        raise HTTPException(503, str(exc)) from exc
    return accepted


@zagros_admin_router.post("/settings/panel-network/apply")
async def panel_network_apply(body: dict[str, Any], runtime=Depends(get_runtime)):
    lock = getattr(runtime, "_panel_network_apply_lock", None)
    if lock is None:
        lock = asyncio.Lock()
        runtime._panel_network_apply_lock = lock
    async with lock:
        return await _panel_network_apply_locked(body, runtime)


@zagros_admin_router.get("/settings/panel-network/apply-status")
async def panel_network_apply_status(operation_id: str | None = None,
                                     runtime=Depends(get_runtime)):
    from app.platform.network_settings import HostNetworkRequest

    reconciled = await _reconcile_panel_network_transaction(runtime)
    if reconciled is not None and (
            not operation_id or reconciled.get("operation_id") == operation_id):
        return reconciled
    return HostNetworkRequest().status(operation_id)


# --------------------------------------------------------------------- #
# panel info
# --------------------------------------------------------------------- #

@zagros_admin_router.get("/panel/info")
async def panel_info(runtime=Depends(get_runtime)):
    import config
    from app import __version__

    return {
        "version": __version__,
        "app_name": config.ZAGROS_APP_NAME,
        "domain": config.DOMAIN,
        "panel_base_url": config.PANEL_BASE_URL,
        "app_base_url": config.APP_BASE_URL,
        "client_auth_mode": config.ZAGROS_CLIENT_AUTH_MODE,
        "subscription_path": config.SUBSCRIPTION_PATH,
        "tls_mode": config.TLS_MODE,
        "uptime_seconds": round(time.monotonic() - _STARTED_MONO, 1),
        "database_driver": (runtime.database_url.split(":", 1)[0]
                            if ":" in runtime.database_url else "unknown"),
    }


# --------------------------------------------------------------------- #
# host settings — Marzban-parity, panel-native
# --------------------------------------------------------------------- #
#
# ONE feature, TWO storage backends, honest by construction:
#   * xray       → the legacy ``hosts`` table. The xray driver's delivery
#                  path already expands links per legacy host entry
#                  (Marzban byte-parity); these endpoints manage exactly
#                  that table and refresh ``xray.hosts`` after writes.
#   * every other core → the P3 ``core_hosts`` table consumed by the
#                  cross-core Host Settings engine at the delivery layer.
# Priority (item 13): an entry's position inside its tag's list IS its
# priority — persisted (core_hosts.sort / row order) and honored by both
# expansion paths.

class HostEntryBody(BaseModel):
    """One host variant — the full Marzban-parity field set."""

    remark: str = ""
    address: str = ""
    port: int | None = None
    sni: str | None = None
    host: str | None = None
    path: str | None = None
    security: str | None = None           # inbound_default / none / tls
    alpn: str | None = None
    fingerprint: str | None = None
    allowinsecure: bool | None = None
    is_disabled: bool = False
    mux_enable: bool = False
    fragment_setting: str | None = None
    noise_setting: str | None = None
    random_user_agent: bool = False
    use_sni_as_host: bool = False

    model_config = {"extra": "allow"}     # unrecognized attrs round-trip


class HostsPutBody(BaseModel):
    hosts: dict[str, list[HostEntryBody]]


_HOST_SECURITIES = {"inbound_default", "none", "tls"}


def _normalize_security(value: str | None) -> str:
    """Return the explicit non-null state required by legacy ProxyHost.

    Older dashboard builds sent ``null`` for ``inbound_default`` and empty TLS
    hints.  HostEntryBody accepts that compatibility input, but the Xray model
    is backed by non-null enums; normalize at the API boundary so old and new
    clients persist one canonical wire shape.
    """
    if value is None or not value.strip():
        return "inbound_default"
    value = value.strip().lower()
    if value not in _HOST_SECURITIES:
        raise HTTPException(422, f"invalid security '{value}' — "
                            f"one of {sorted(_HOST_SECURITIES)} (or empty)")
    return value


def _validate_entry(e: HostEntryBody, *, for_xray: bool) -> None:
    if e.port is not None and not (1 <= e.port <= 65535):
        raise HTTPException(422, f"invalid port {e.port}")
    e.security = _normalize_security(e.security)
    # ALPN and fingerprint are enum-backed empty strings on Xray.  Never pass
    # a nullable compatibility value into ProxyHost validation.
    e.alpn = e.alpn or ""
    e.fingerprint = e.fingerprint or ""
    if for_xray:
        # the legacy columns are single-value enums — validate membership
        from app.models.proxy import ProxyHostALPN, ProxyHostFingerprint

        if e.alpn:
            try:
                ProxyHostALPN(e.alpn)
            except ValueError:
                raise HTTPException(422, f"invalid alpn '{e.alpn}'") from None
        if e.fingerprint:
            try:
                ProxyHostFingerprint(e.fingerprint)
            except ValueError:
                raise HTTPException(422, f"invalid fingerprint '{e.fingerprint}'") from None


def _entry_wire(e) -> dict[str, Any]:
    """HostEntry | HostEntryBody | legacy ProxyHost → one wire shape."""
    get = (lambda k, d=None: getattr(e, k, d))
    out = {
        "remark": get("remark", "") or "",
        "address": get("address", "") or "",
        "port": get("port"),
        "sni": get("sni"),
        "host": get("host") if get("host") is not None else get("host_header"),
        "path": get("path"),
        "security": get("security") or "inbound_default",
        "alpn": get("alpn") or "",
        "fingerprint": get("fingerprint") or "",
        "allowinsecure": get("allowinsecure"),
        "is_disabled": bool(get("is_disabled", False)),
        "mux_enable": bool(get("mux_enable", False)),
        "fragment_setting": get("fragment_setting"),
        "noise_setting": get("noise_setting"),
        "random_user_agent": bool(get("random_user_agent", False)),
        "use_sni_as_host": bool(get("use_sni_as_host", False)),
    }
    extras = getattr(e, "extras", None) or getattr(e, "model_extra", None) or {}
    out.update(extras)
    return out


async def _known_catalog(runtime) -> dict[str, Any]:
    from app.platform.inbounds import catalog as _catalog

    return {g.core_id: g for g in await _catalog(runtime)}


@zagros_admin_router.get("/cores/{core_id}/hosts/schema")
async def host_settings_schema(core_id: str, runtime=Depends(get_runtime)):
    """Item 16 — per-inbound FIELD MATRIX for the editor: which HostEntry
    fields this (core, protocol) pair can actually apply. The dashboard
    renders only those inputs instead of an xray-shaped one-size-fits-all
    (a WireGuard row no longer offers ALPN/fragment/fingerprint)."""
    from app.portal.hostengine import host_field_matrix

    groups = await _known_catalog(runtime)
    group = groups.get(core_id)
    if group is None:
        raise HTTPException(404, f"unknown core '{core_id}'")
    engine = None
    try:
        engine = runtime.core_manager.get(core_id).metadata.name
    except Exception:  # noqa: BLE001
        pass
    return {"core_id": core_id, "engine": engine, "inbounds": [
        {"tag": i.tag, "protocol": i.protocol,
         "fields": host_field_matrix(i.protocol, engine=engine)}
        for i in group.inbounds
    ]}


@zagros_admin_router.get("/cores/{core_id}/hosts")
async def host_settings_get(core_id: str, runtime=Depends(get_runtime)):
    """``{inbound_tag: [entries in priority order]}`` for one core."""
    if core_id == "xray":
        return _xray_hosts_get()
    groups = await _known_catalog(runtime)
    if core_id not in groups:
        raise HTTPException(404, f"unknown core '{core_id}'")
    grouped = await runtime.core_hosts.list_grouped(core_id)
    return {tag: [_entry_wire(e) for e in entries]
            for tag, entries in grouped.items()}


@zagros_admin_router.put("/cores/{core_id}/hosts")
async def host_settings_put(body: HostsPutBody, core_id: str,
                            runtime=Depends(get_runtime)):
    """Bulk-partial replace: only the listed tags are touched; an empty list
    clears a tag; every tag keeps its rows otherwise. List order is the
    priority (item 13)."""
    if core_id == "xray":
        return _xray_hosts_put(body)
    groups = await _known_catalog(runtime)
    if core_id not in groups:
        raise HTTPException(404, f"unknown core '{core_id}'")
    known_tags = {i.tag for i in groups[core_id].inbounds}
    for tag, entries in body.hosts.items():
        if tag not in known_tags:
            raise HTTPException(404, f"unknown inbound tag '{tag}' on core "
                                f"'{core_id}'")
        for e in entries:
            _validate_entry(e, for_xray=False)
    from app.portal.hostengine import HostEntry

    await runtime.core_hosts.replace_tags(core_id, {
        tag: [HostEntry(**{k: v for k, v in e.model_dump().items()
                           if k in HostEntry.__dataclass_fields__} | {"extras": e.model_extra or {}})
              for e in entries]
        for tag, entries in body.hosts.items()
    })
    grouped = await runtime.core_hosts.list_grouped(core_id)
    return {tag: [_entry_wire(e) for e in entries]
            for tag, entries in grouped.items()}


# ---- built-in xray: legacy hosts table, managed independently --------- #

def _xray_stack():
    try:
        from app import xray as _xray_mod  # noqa: PLC0415 — lazy by design
        from app.db import GetDB, crud     # noqa: PLC0415
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(
            503, f"the legacy xray stack is unavailable on this install: "
            f"{exc.__class__.__name__}") from exc
    return _xray_mod, GetDB, crud


def _xray_host_wire(row) -> dict[str, Any]:
    def _enum(v):
        return getattr(v, "value", v)
    return {
        "remark": row.remark or "",
        "address": row.address or "",
        "port": row.port,
        "sni": row.sni,
        "host": row.host,
        "path": row.path,
        "security": _enum(row.security) or "inbound_default",
        "alpn": _enum(row.alpn) or "",
        "fingerprint": _enum(row.fingerprint) or "",
        "allowinsecure": row.allowinsecure,
        "is_disabled": bool(row.is_disabled),
        "mux_enable": bool(row.mux_enable),
        "fragment_setting": row.fragment_setting,
        "noise_setting": row.noise_setting,
        "random_user_agent": bool(row.random_user_agent),
        "use_sni_as_host": bool(row.use_sni_as_host),
    }


def _xray_hosts_get() -> dict[str, list[dict[str, Any]]]:
    _xray_mod, GetDB, crud = _xray_stack()
    tags = [inb.get("tag")
            for items in _xray_mod.config.inbounds_by_protocol.values()
            for inb in items if isinstance(inb, dict) and inb.get("tag")]
    out: dict[str, list[dict[str, Any]]] = {}
    old_default = "🚀 Marz ({USERNAME}) [{PROTOCOL} - {TRANSPORT}]"
    new_default = "🛸 Zagros ({USERNAME}) [{PROTOCOL} - {TRANSPORT}]"
    with GetDB() as db:
        migrated = False
        for tag in dict.fromkeys(tags):
            rows = crud.get_hosts(db, tag)
            for row in rows:
                # Upgrade only the byte-exact former product default. Any
                # customized remark, including one mentioning Marz, is owned
                # by the admin and remains untouched.
                if row.remark == old_default and row.address == "{SERVER_IP}":
                    row.remark = new_default
                    migrated = True
            out[tag] = [_xray_host_wire(h) for h in rows]
        if migrated:
            db.commit()
    return out


def _xray_hosts_put(body: HostsPutBody) -> dict[str, list[dict[str, Any]]]:
    _xray_mod, GetDB, crud = _xray_stack()
    known_tags = {inb.get("tag")
                  for items in _xray_mod.config.inbounds_by_protocol.values()
                  for inb in items if isinstance(inb, dict)}
    for tag, entries in body.hosts.items():
        if tag not in known_tags:
            raise HTTPException(404, f"unknown xray inbound tag '{tag}'")
        for e in entries:
            _validate_entry(e, for_xray=True)
    from app.models.proxy import ProxyHost as ProxyHostModify

    with GetDB() as db:
        for tag, entries in body.hosts.items():
            models = []
            for e in entries:
                data = {k: v for k, v in e.model_dump().items() if k != "extras"}
                # legacy model carries enum instances, not raw strings
                try:
                    models.append(ProxyHostModify(**data))
                except Exception as exc:  # noqa: BLE001 — real validator error
                    raise HTTPException(422, str(exc)) from exc
            crud.update_hosts(db, tag, models)
    try:
        _xray_mod.hosts.update()          # delivery cache refresh
    except Exception:  # noqa: BLE001 — rows are persisted; cache refreshes on reload
        pass
    return _xray_hosts_get()


# --------------------------------------------------------------------- #
# support & telegram bot integration
# --------------------------------------------------------------------- #

DEFAULT_SUPPORT_BOT_URL = "https://support.zagrosgm.site"
DEFAULT_SUPPORT_INTEGRATION_SECRET = "6b3f42e6569ab1184fafe7ed3e60879ba5cb74ce855371d92274d36987ebd6dc"


class SupportBotError(RuntimeError):
    """The support bot refused or could not be reached — message says why."""

    def __init__(self, message: str, *, status: int | None) -> None:
        super().__init__(message)
        self.status = status


def _is_upload_size_refusal(bot_error: Any) -> bool:
    """PHP's ``$_FILES[...]['error']`` codes 1 and 2 mean "file too large for
    this server" (upload_max_filesize / MAX_FILE_SIZE); the bot echoes them as
    ``Attachment error: Upload error code: N``."""
    text = str(bot_error or "").lower()
    if not text:
        return False
    if "upload error code: 1" in text or "upload error code: 2" in text:
        return True
    return "too large" in text or ("exceeds" in text and "size" in text)


class SupportConfigBody(BaseModel):
    bot_url: str = Field(default="")
    integration_secret: str = Field(default="")


class SupportTestBody(BaseModel):
    confirm: bool = False


def _support_target_urls(bot_url: str) -> list[str]:
    """Resolve an operator value to concrete support API endpoints.

    The current Cloudflare Worker serves ``/api/ticket``.  Older PHP installs
    served ``/api.php``.  An explicit endpoint is always honoured; a base URL
    tries the Worker route first and retains a 404-only PHP fallback so an
    upgrade of the panel does not break self-hosted legacy bots.
    """
    base = str(bot_url or "").strip().rstrip("/")
    if not base:
        base = DEFAULT_SUPPORT_BOT_URL
    path = base.split("?", 1)[0].lower()
    if path.endswith("/api/ticket") or path.endswith(".php"):
        return [base]
    return [f"{base}/api/ticket", f"{base}/api.php"]


async def _forward_ticket_to_bot(
    bot_url: str,
    secret: str,
    ticket_type: str,
    subject: str,
    message: str,
    file_bytes: bytes | None = None,
    file_name: str | None = None,
    mime_type: str | None = None,
) -> dict[str, Any]:
    """Forward a user support ticket to the independent Telegram Bot API.

    PRIVACY GUARANTEE:
    This payload MUST ONLY contain:
      * ticket_type ('bug' or 'feature')
      * subject
      * message
      * optional attachment file
    No internal panel secrets, user lists, database credentials, server
    IPs, or tokens are ever attached or forwarded.
    """
    import hashlib
    import hmac
    import time
    import httpx

    timestamp = str(int(time.time()))
    sig_payload = f"{timestamp}:{ticket_type}:{subject}:{message}".encode("utf-8")
    signature = hmac.new(secret.encode("utf-8"), sig_payload, hashlib.sha256).hexdigest()

    headers = {
        "X-Zagros-Signature": signature,
        "X-Zagros-Timestamp": timestamp,
    }

    form_data = {
        "type": ticket_type,
        "subject": subject,
        "message": message,
    }

    files = None
    if file_bytes and file_name:
        files = {
            "attachment": (file_name, file_bytes, mime_type or "application/octet-stream")
        }

    targets = _support_target_urls(bot_url)
    target_url = targets[0]
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            for index, candidate in enumerate(targets):
                target_url = candidate
                resp = await client.post(
                    target_url, data=form_data, files=files, headers=headers)
                # Base URLs keep backward compatibility with the retired PHP
                # API.  Never replay on auth/validation/server errors: only a
                # missing Worker route proves this is probably a PHP install.
                if resp.status_code != 404 or index == len(targets) - 1:
                    break
    except httpx.HTTPError as exc:
        raise SupportBotError(
            f"the support bot at {target_url} is unreachable ({exc.__class__.__name__})",
            status=None) from exc
    try:
        data = resp.json()
    except ValueError:
        data = {}
    bot_error = data.get("error") if isinstance(data, dict) else None
    if resp.status_code == 401:
        # The bot verified our HMAC and refused it: the panel's integration
        # secret is not the one configured in the bot (or the clocks differ).
        raise SupportBotError(
            "the support bot rejected this panel's signature "
            f"({bot_error or 'HTTP 401'}) — the integration secret does not match "
            "the bot's configuration, or the two clocks disagree", status=401)
    if resp.status_code != 200:
        if files and _is_upload_size_refusal(bot_error):
            # PHP dropped the file before the bot script saw it
            # (UPLOAD_ERR_INI_SIZE / UPLOAD_ERR_FORM_SIZE): the attachment is
            # bigger than the BOT server accepts, whatever the panel allows.
            raise SupportBotError(
                f"the support bot refused the attachment ({len(file_bytes or b'') // 1024} KB): "
                "it is larger than the bot server accepts (PHP upload_max_filesize / "
                "post_max_size). Attach a smaller file or raise the limit on the bot host",
                status=413)
        raise SupportBotError(
            f"the support bot answered HTTP {resp.status_code}"
            + (f": {bot_error}" if bot_error else ""), status=resp.status_code)
    if not isinstance(data, dict) or not data.get("ok"):
        raise SupportBotError(
            f"the support bot did not accept the ticket: {bot_error or 'unknown error'}",
            status=resp.status_code)
    return data


async def _support_settings(runtime) -> tuple[str, str]:
    """Bot URL + integration secret: the saved override, else the defaults."""
    try:
        raw = await runtime.kv.get_value("admin.support.config.v1") or {}
    except Exception:  # noqa: BLE001 - settings must never block a ticket
        raw = {}
    bot_url = str(raw.get("bot_url") or "").strip() or DEFAULT_SUPPORT_BOT_URL
    secret = str(raw.get("integration_secret") or "").strip() or DEFAULT_SUPPORT_INTEGRATION_SECRET
    return bot_url, secret


@zagros_admin_router.get("/support/config")
async def support_config_get(
    runtime=Depends(get_runtime),
):
    raw = await runtime.kv.get_value("admin.support.config.v1") or {}
    bot_url = str(raw.get("bot_url") or "").strip() or DEFAULT_SUPPORT_BOT_URL
    secret = str(raw.get("integration_secret") or "").strip() or DEFAULT_SUPPORT_INTEGRATION_SECRET
    return {
        "bot_url": bot_url,
        "secret_configured": bool(secret),
        "secret_masked": f"configured ({len(secret)} chars)" if secret else "",
    }


@zagros_admin_router.put("/support/config")
async def support_config_save(
    body: SupportConfigBody,
    runtime=Depends(get_runtime),
):
    existing = await runtime.kv.get_value("admin.support.config.v1") or {}
    new_secret = body.integration_secret.strip()
    if not new_secret and existing.get("integration_secret"):
        new_secret = existing["integration_secret"]
    payload = {
        "bot_url": body.bot_url.strip() or DEFAULT_SUPPORT_BOT_URL,
        "integration_secret": new_secret or DEFAULT_SUPPORT_INTEGRATION_SECRET,
    }
    await runtime.kv.set_value("admin.support.config.v1", payload)
    return {"ok": True, "bot_url": payload["bot_url"], "secret_configured": bool(payload["integration_secret"])}


@zagros_admin_router.post("/support/test")
async def support_test_send(
    body: SupportTestBody,
    runtime=Depends(get_runtime),
):
    if not body.confirm:
        raise HTTPException(400, "Admin confirmation required to send test message")
    bot_url, secret = await _support_settings(runtime)

    try:
        res = await _forward_ticket_to_bot(
            bot_url=bot_url, secret=secret,
            ticket_type="bug",
            subject="Zagros Panel Test Connection",
            message="This is a test message sent from Zagros Panel to verify Telegram Bot integration.",
        )
        return {"ok": True, "detail": "Test message delivered successfully to Telegram Bot", "ticket_id": res.get("ticket_id")}
    except SupportBotError as exc:
        logger.error("Support test connection failed: %s", exc)
        raise HTTPException(502, f"Support service unavailable: {exc}") from exc
    except Exception as exc:
        logger.error("Support test connection failed: %s", exc)
        raise HTTPException(502, "Support service is temporarily unavailable.") from exc


@zagros_admin_router.post("/support/ticket")
async def support_submit_ticket(
    ticket_type: str = Form(...),
    subject: str = Form(...),
    message: str = Form(...),
    attachment: UploadFile | None = File(None),
    runtime=Depends(get_runtime),
):
    t_type = ticket_type.strip().lower()
    if t_type not in ("bug", "feature"):
        raise HTTPException(422, "Ticket type must be 'bug' or 'feature'")
    subj = subject.strip()
    msg = message.strip()
    if not subj or not msg:
        raise HTTPException(422, "Subject and Message are required")

    bot_url, secret = await _support_settings(runtime)

    file_bytes = None
    file_name = None
    mime_type = None
    if attachment is not None and attachment.filename:
        raw = await attachment.read()
        if len(raw) > 0:
            if len(raw) > 10 * 1024 * 1024:
                raise HTTPException(413, "Attachment file size exceeds 10MB limit")
            file_bytes = raw
            file_name = attachment.filename or "attachment"
            mime_type = attachment.content_type or "application/octet-stream"

    try:
        res = await _forward_ticket_to_bot(
            bot_url=bot_url, secret=secret,
            ticket_type=t_type, subject=subj, message=msg,
            file_bytes=file_bytes, file_name=file_name, mime_type=mime_type,
        )
        return {"ok": True, "ticket_id": res.get("ticket_id"), "detail": "Ticket submitted successfully"}
    except HTTPException:
        raise
    except SupportBotError as exc:
        # Say WHY (unreachable / signature refused / bot error) so the operator
        # can act, instead of a blanket "temporarily unavailable".
        logger.error("Support ticket submission failed: %s", exc)
        if exc.status == 413:
            raise HTTPException(413, f"Attachment not accepted: {exc}") from exc
        raise HTTPException(502, f"Support service unavailable: {exc}") from exc
    except Exception as exc:
        logger.error("Support ticket submission failed: %s", exc)
        raise HTTPException(502, "Support service is temporarily unavailable.") from exc


class BulkCreateUsersBody(BaseModel):
    count: int = Field(gt=0, le=100)
    prefix: str = Field(default="user")
    status: str = Field(default="active")
    data_limit_gb: float | None = None
    expire_days: int | None = None
    download_limit_mbps: int | None = None
    upload_limit_mbps: int | None = None
    template_id: int | None = None
    core_access: dict[str, list[str]] | None = None


@zagros_admin_router.post("/users/bulk-create")
async def users_bulk_create(
    body: BulkCreateUsersBody,
    runtime=Depends(get_runtime),
):
    import re
    import secrets
    from datetime import datetime, timedelta
    from app.db import GetDB, crud
    from app.models.user import UserCreate, UserStatusCreate
    from app import xray

    created_usernames = []
    clean_prefix = re.sub(r"[^a-zA-Z0-9-_]", "", body.prefix.strip()) or "user"
    data_limit = int(body.data_limit_gb * (1024 ** 3)) if body.data_limit_gb and body.data_limit_gb > 0 else None
    expire = int((datetime.utcnow() + timedelta(days=body.expire_days)).timestamp()) if body.expire_days and body.expire_days > 0 else None

    with GetDB() as db:
        # f-reseller-policy-1: bulk creation used to bypass EVERY governance
        # cap (admin=None). The router guard already authenticated the
        # caller — resolve the DB row so max_users / allocation budget /
        # enforced-template policy apply to bulk batches exactly like the
        # single-user endpoint.
        from app.platform.routers import _current_admin
        _ctx = _current_admin.get()
        # the guard publishes the resolved PYDANTIC admin — take its username
        gov_admin = (crud.get_admin(db, getattr(_ctx, "username", ""))
                     if _ctx else None)
        tpl = crud.get_user_template(db, body.template_id) if body.template_id else None
        if tpl:
            if not data_limit and tpl.data_limit:
                data_limit = tpl.data_limit
            if not expire and tpl.expire_duration:
                expire = int((datetime.utcnow() + timedelta(seconds=tpl.expire_duration)).timestamp())

        core_access = body.core_access or {}

        for i in range(body.count):
            attempts = 0
            while True:
                suffix = secrets.token_hex(2)
                candidate = f"{clean_prefix}_{suffix}" if attempts > 0 or not clean_prefix.isdigit() else f"{clean_prefix}{i+1}"
                if not crud.get_user(db, candidate):
                    username = candidate
                    break
                attempts += 1
                if attempts > 50:
                    username = f"{clean_prefix}_{secrets.token_hex(4)}"
                    break

            try:
                proxies_val = {}
                inbounds_val = {}
                if not core_access:
                    proxies_val = {"vless": {}, "vmess": {}}

                user_create = UserCreate(
                    username=username,
                    status=UserStatusCreate.active if body.status not in ("active", "on_hold") else UserStatusCreate(body.status),
                    data_limit=data_limit,
                    expire=expire,
                    download_limit_mbps=body.download_limit_mbps or 0,
                    upload_limit_mbps=body.upload_limit_mbps or 0,
                    core_access=core_access,
                    proxies=proxies_val,
                    inbounds=inbounds_val,
                    # f-reseller-policy-1: enforced-template admins must
                    # create FROM a template — pass it through so the
                    # server-side lock applies (rejected otherwise).
                    template_id=body.template_id,
                )
                dbuser = crud.create_user(db, user_create, admin=gov_admin)
                try:
                    from app.platform import provisioning
                    await provisioning.sync_user(runtime, dbuser, core_access if core_access else None)
                except Exception:
                    pass

                if dbuser.status in [UserStatusCreate.active, UserStatusCreate.on_hold]:
                    try:
                        xray.operations.add_user(dbuser)
                    except Exception:
                        pass

                created_usernames.append(username)
            except Exception as exc:
                logger.error("Failed to create bulk user #%d (%s): %s", i+1, username, exc)

    if created_usernames:
        # A node serves the accounts it was last told about; without this a
        # whole batch of new users would connect nowhere until the next sweep.
        spawn_background(fanout_accounts(runtime, force=True),
                         label="node account fan-out")
    return {"ok": True, "created_count": len(created_usernames), "usernames": created_usernames}


class ApplyTemplateBody(BaseModel):
    template_id: int
    usernames: list[str] = Field(default_factory=list, max_length=500)
    # f-tplsync-1 (v1.1.3 bugfix 2): sync EVERY user created from the
    # template — the Templates editor passes this after an edit when the
    # operator accepts the sync prompt. Bound (user, template) rows win over
    # any explicit usernames (capped at 500 like the batch endpoint).
    bound_to_template: bool = False


@zagros_admin_router.post("/users/apply-template")
async def users_apply_template(
    body: ApplyTemplateBody,
    runtime=Depends(get_runtime),
):
    """f-templink-1: re-apply a template to a batch of users.

    Applies the template's quota, expiry duration and core access in one
    pass (full-state grants: cores the template does not mention are
    revoked). The template link (``template_id``) is recorded on every
    touched user.

    What is NOT applied is the Xray (legacy) inbound selection: the legacy
    proxy sets are per-user credentials and the panel does not rewrite
    them here, so an Xray-only template still applies its quota/expiry/
    link but leaves the users' Xray proxies and inbound exclusions as they
    are. Non-sudo admins may only touch their own users.
    """
    from datetime import datetime, timedelta
    from app.db import GetDB, crud
    from app.platform import provisioning
    from app.platform.routers import _current_admin

    _ctx = _current_admin.get()
    with GetDB() as db:
        tpl = crud.get_user_template(db, body.template_id)
        if tpl is None:
            raise HTTPException(404, f"template {body.template_id} not found")
        # the guard publishes the resolved PYDANTIC admin — take its username
        caller = (crud.get_admin(db, getattr(_ctx, "username", ""))
                  if _ctx else None)

        usernames = list(body.usernames)[:500]
        if body.bound_to_template:
            from app.db.models import User as LegacyUser
            bound = (db.query(LegacyUser.username)
                     .filter(LegacyUser.template_id == body.template_id)
                     .order_by(LegacyUser.id).limit(500).all())
            usernames = [row[0] for row in bound]

        applied, skipped, errors = [], [], []
        expire = None
        if tpl.expire_duration:
            expire = int((datetime.utcnow() +
                          timedelta(seconds=int(tpl.expire_duration)))
                         .replace(tzinfo=timezone.utc).timestamp())
        for username in usernames:
            try:
                dbuser = crud.get_user(db, username)
                if dbuser is None:
                    errors.append({"username": username, "error": "not found"})
                    continue
                if caller is not None and not caller.is_sudo and                         (dbuser.admin is None or
                         dbuser.admin.username != caller.username):
                    errors.append({"username": username,
                                   "error": "not your user"})
                    continue
                dbuser.data_limit = (tpl.data_limit or None)
                if expire:
                    dbuser.expire = expire
                dbuser.template_id = tpl.id
                db.commit()

                platform_id = await provisioning.sync_platform_user(
                    runtime, dbuser)
                grants = dict(tpl.core_access or {})
                if grants:
                    from app.db.models import User as LegacyUser
                    lu = db.query(LegacyUser).get(dbuser.id)
                    await provisioning.apply_grants(
                        runtime, lu, platform_id, grants, revoke_missing=True)
                applied.append(username)
            except Exception as exc:  # noqa: BLE001 — per-user isolation
                db.rollback()
                logger.error("apply-template failed for %s: %s", username, exc)
                errors.append({"username": username, "error": str(exc)[:200]})

    if applied:
        spawn_background(fanout_accounts(runtime, force=True),
                         label="node account fan-out")
    return {"ok": not errors, "applied": applied, "errors": errors,
            "template_id": body.template_id}


class BulkInboundBody(BaseModel):
    action: str  # "add" | "remove"
    core_id: str
    tag: str
    usernames: list[str] = Field(min_length=1, max_length=500)


@zagros_admin_router.post("/users/bulk-inbound")
async def users_bulk_inbound(
    body: BulkInboundBody,
    runtime=Depends(get_runtime),
):
    """f-templink-1: bulk grant/revoke ONE inbound for a batch of users —
    useful without templates (e.g. a new location reaches existing users)."""
    from app.db import GetDB, crud
    from app.platform import provisioning
    from app.platform.routers import _current_admin

    action = body.action.strip().lower()
    if action not in ("add", "remove"):
        raise HTTPException(400, "action must be 'add' or 'remove'")
    if body.core_id == provisioning.LEGACY_CORE_ID:
        raise HTTPException(
            400, "xray inbounds are per-protocol proxy sets — edit users "
                 "individually or via a template, not bulk-inbound.")

    _ctx = _current_admin.get()
    changed, errors = [], []
    with GetDB() as db:
        caller = (crud.get_admin(db, getattr(_ctx, "username", ""))
                  if _ctx else None)
        for username in body.usernames[:500]:
            try:
                dbuser = crud.get_user(db, username)
                if dbuser is None:
                    errors.append({"username": username, "error": "not found"})
                    continue
                if caller is not None and not caller.is_sudo and                         (dbuser.admin is None or
                         dbuser.admin.username != caller.username):
                    errors.append({"username": username,
                                   "error": "not your user"})
                    continue
                platform_id = await provisioning.sync_platform_user(
                    runtime, dbuser)
                grants = await provisioning.grants_of(runtime, username)
                tags = set(grants.get(body.core_id) or [])
                if action == "add":
                    tags.add(body.tag)
                else:
                    tags.discard(body.tag)
                grants[body.core_id] = sorted(tags)
                from app.db.models import User as LegacyUser
                lu = db.query(LegacyUser).get(dbuser.id)
                await provisioning.apply_grants(
                    runtime, lu, platform_id, grants, revoke_missing=False)
                changed.append(username)
            except Exception as exc:  # noqa: BLE001
                logger.error("bulk-inbound failed for %s: %s", username, exc)
                errors.append({"username": username, "error": str(exc)[:200]})

    if changed:
        spawn_background(fanout_accounts(runtime, force=True),
                         label="node account fan-out")
    return {"ok": not errors, "changed": changed, "errors": errors}


class DeleteByStatusBody(BaseModel):
    status: str
    confirm: bool = False


class TransferUsersBody(BaseModel):
    # f-transfer-1 (v1.1.3): move users to another admin — ownership only.
    usernames: list[str] = Field(min_length=1, max_length=500)
    target_admin: str = Field(min_length=1, max_length=64)


@zagros_admin_router.post("/users/transfer")
async def users_transfer(
    body: TransferUsersBody,
    request: Request,
    runtime=Depends(get_runtime),
):
    """Move users from one admin to another (f-transfer-1).

    SUDO-ONLY. Ownership only: the users keep their credentials, limits,
    expiry, usage, grants, devices and subscription links — every row that
    says "who owns this user" (legacy ``users.admin_id`` AND the platform
    projection) is re-pointed at the target admin, by username, on both
    engines. Per-user isolation: one unknown username never aborts the
    batch; the report names every row that did not move.
    """
    from app.db import GetDB, crud
    from app.platform.routers import _current_admin

    _ctx = _current_admin.get()
    with GetDB() as db:
        caller = (crud.get_admin(db, getattr(_ctx, "username", ""))
                  if _ctx else None)
        if caller is None or not caller.is_sudo:
            raise HTTPException(403, "only a sudo admin can transfer users")
        target = crud.get_admin(db, body.target_admin.strip())
        if target is None:
            raise HTTPException(404, f"admin {body.target_admin!r} not found")
        target_username = target.username  # ORM row detaches with the session
        if target_username == caller.username:
            raise HTTPException(400, "the users already belong to you — "
                                     "pick a different target admin")

        # platform admin row by username (ids are engine-local). Same rule
        # as routers._owner_admin_id_or_current: the platform admins table
        # mirrors the legacy one (username-keyed, hash copied) — an admin
        # without a mirror yet gets one now, or ownership could never be
        # expressed on this engine.
        from sqlalchemy import select
        from sqlalchemy.exc import IntegrityError as _SAIntegrityError
        from app.persistence.models import AdminModel

        platform_admin_id: int | None = None
        try:
            with runtime.session_factory() as s:
                row = s.execute(select(AdminModel).where(
                    AdminModel.username == target_username)).scalar_one_or_none()
                if row is None:
                    from app.persistence.models import AdminModel as _AM
                    s.add(_AM(username=target_username,
                              password_hash=target.hashed_password or "",
                              is_sudo=bool(target.is_sudo),
                              telegram_id=target.telegram_id))
                    try:
                        s.commit()
                    except _SAIntegrityError:
                        s.rollback()
                    row = s.execute(select(AdminModel).where(
                        AdminModel.username == target_username)).scalar_one_or_none()
                platform_admin_id = row.id if row is not None else None
        except Exception as exc:  # noqa: BLE001 — platform mirror best-effort
            logger.warning("transfer: platform admin mirror failed: %s", exc)

        transferred, errors = [], []
        for username in body.usernames[:500]:
            try:
                dbuser = crud.get_user(db, username)
                if dbuser is None:
                    errors.append({"username": username, "error": "not found"})
                    continue
                current = (dbuser.admin.username
                           if dbuser.admin is not None else None)
                if current == target_username:
                    errors.append({"username": username,
                                   "error": f"already owned by {target.username}"})
                    continue
                dbuser.admin_id = target.id
                db.commit()

                # platform mirror — f-transfer-1: "کامل منتقل بشه" means the
                # projection EXISTS and points at the new owner right now,
                # not "whenever the next full sync runs". sync_platform_user
                # upserts the row (creating it when the user never reached
                # the platform layer) with every limit; set_owner then pins
                # the owner even when the platform has no admin of that
                # username yet.
                try:
                    from app.platform import provisioning
                    await provisioning.sync_platform_user(runtime, dbuser)
                    if platform_admin_id is not None:
                        await asyncio.to_thread(
                            runtime.users.set_owner,
                            username=dbuser.username,
                            admin_id=platform_admin_id)
                except Exception as exc:  # noqa: BLE001
                    logger.warning("transfer: platform mirror failed for %s: %s",
                                   username, exc)
                transferred.append({"username": username,
                                    "from": current or "—"})
            except Exception as exc:  # noqa: BLE001 — per-user isolation
                db.rollback()
                logger.error("transfer failed for %s: %s", username, exc)
                errors.append({"username": username, "error": str(exc)[:200]})

    _audit(runtime, "users.transferred",
           f"{len(transferred)} user(s) → {body.target_admin}", request=request)
    return {"ok": not errors, "transferred": transferred, "errors": errors,
            "target_admin": target_username}


@zagros_admin_router.post("/users/delete-by-status")
async def users_delete_by_status(
    body: DeleteByStatusBody,
    request: Request,
    runtime=Depends(get_runtime),
):
    from app.db import GetDB, crud
    from app.models.user import UserStatus
    from app import xray

    status_val = body.status.strip().lower()
    valid_statuses = [s.value for s in UserStatus]
    if status_val not in valid_statuses:
        raise HTTPException(400, f"Invalid status '{status_val}'. Valid statuses: {valid_statuses}")
    # SQLAlchemy's Enum column must receive the enum member, not its string
    # value.  Some dialects (notably SQLite) otherwise compare the string to
    # the enum's database name and silently return no rows.
    status = UserStatus(status_val)

    with GetDB() as db:
        users = crud.get_users(db, status=status)
        matching_count = len(users)

        if not body.confirm:
            return {
                "ok": True,
                "status": status_val,
                "matching_count": matching_count,
                "usernames": [u.username for u in users[:50]],
            }

        deleted_count = 0
        deleted_usernames = []
        errors: list[dict[str, str]] = []
        from app.routers.user import _bridge_remove
        for dbuser in users:
            username = dbuser.username
            try:
                # The legacy bridge is synchronous and uses asyncio.run().
                # Run it in a worker thread: passing None here used to raise
                # before its cleanup guard, so every row was skipped and the
                # endpoint reported a successful deletion of zero users.
                await asyncio.to_thread(_bridge_remove, request, username)
                crud.remove_user(db, dbuser)
                try:
                    xray.operations.remove_user(dbuser=dbuser)
                except Exception:
                    pass
                deleted_count += 1
                deleted_usernames.append(username)
            except Exception as exc:
                db.rollback()
                errors.append({"username": username, "error": str(exc)[:300]})
                logger.error("Failed to delete user %s by status: %s", username, exc)

        spawn_background(fanout_accounts(runtime, force=True),
                         label="node account fan-out")
        return {
            "ok": not errors,
            "status": status_val,
            "matching_count": matching_count,
            "deleted_count": deleted_count,
            "usernames": deleted_usernames,
            "errors": errors,
        }


# --------------------------------------------------------------------- #
# audit helper
# --------------------------------------------------------------------- #
def _audit(runtime, action: str, target: str = "", *, detail: dict | None = None,
           request: Request | None = None) -> None:
    """Best-effort audit entry — a failed write must never fail the request.

    The actor is taken from the bearer token when the endpoint has the request
    at hand; otherwise the entry is attributed to ``admin`` (the whole router
    is sudo-only, so it is always *some* admin).
    """
    actor = "admin"
    if request is not None:
        try:
            header = request.headers.get("authorization", "")
            token = header.split(" ", 1)[1].strip() if " " in header else ""
            if token:
                from app.utils.jwt import get_admin_payload

                payload = get_admin_payload(token) or {}
                actor = str(payload.get("username") or "admin")
        except Exception:  # noqa: BLE001
            actor = "admin"
    try:
        from app.persistence.models import AuditLogModel

        with runtime.session_factory() as session:
            session.add(AuditLogModel(actor=actor[:64], action=action[:64],
                                      target=(target or None),
                                      detail_json=detail))
            session.commit()
    except Exception as exc:  # noqa: BLE001
        logger.error(f"audit write failed ({action}): {exc}")


# --------------------------------------------------------------------- #
# Backup & Restore — on-demand archives, scheduled delivery, and imports
# from other panels (Zagros / Marzban / Pasarguard / 3x-ui)
# --------------------------------------------------------------------- #
def _effective_legacy_url() -> str | None:
    # f-dbmerge: after the one-time merge the legacy engine serves the MAIN
    # database — pass the EFFECTIVE url so the deduped two-member snapshot
    # branch in backup_store.create fires (same as the scheduled path).
    from app.dbmerge import effective_legacy_url
    return effective_legacy_url(os.environ.get("SQLALCHEMY_DATABASE_URL"))


def _backup_data_dir(runtime) -> str:
    url = getattr(runtime, "database_url", "") or ""
    if url.startswith("sqlite:///"):
        from pathlib import Path

        return str(Path(url[10:]).parent)
    return "/var/lib/zagros"


@zagros_admin_router.get("/backup/artifacts")
async def list_backup_artifacts(runtime=Depends(get_runtime)):
    """Archives already on the server, newest first."""
    from app.platform import backup_store

    data_dir = _backup_data_dir(runtime)
    artifacts = await asyncio.to_thread(backup_store.list_artifacts, data_dir)
    return {"artifacts": [item.to_dict() for item in artifacts],
            "directory": str(backup_store.directory(data_dir))}


@zagros_admin_router.post("/backup/create")
async def create_backup(body: dict | None = None, runtime=Depends(get_runtime)):
    """Build an archive now (databases + config + panel data)."""
    from app.platform import backup_store

    include_logs = bool((body or {}).get("include_logs", False))
    data_dir = _backup_data_dir(runtime)

    def _build():
        return backup_store.create(
            data_dir=data_dir,
            database_url=getattr(runtime, "database_url", None),
            legacy_database_url=_effective_legacy_url(),
            panel_version=getattr(runtime, "version", "") or "",
            include_logs=include_logs)

    try:
        artifact = await asyncio.to_thread(_build)
    except backup_store.BackupError as exc:
        raise HTTPException(400, str(exc)) from exc
    # f-backprune-2 (v1.1.3 bugfix 3): retention is an invariant of the
    # archive directory, not a side effect of the scheduler. A manual
    # "create now" used to bypass "archives kept" entirely — operators who
    # only ever run manual backups watched the directory grow forever.
    pruned: list[str] = []
    store = getattr(runtime, "backup_service", None)
    if store is not None:
        try:
            settings, _state = await asyncio.to_thread(store.load)
            if settings.keep:
                pruned = await asyncio.to_thread(
                    backup_store.prune, settings.keep, data_dir)
                if pruned:
                    logger.info("backup: pruned %d archive(s) after manual create",
                                len(pruned))
        except Exception as exc:  # noqa: BLE001 — pruning must not fail the backup
            logger.warning("backup: post-create prune failed: %s", exc)
    _audit(runtime, "backup.created", artifact.name)
    return {"artifact": artifact.to_dict(),
            "pruned": pruned,
            "artifacts": [a.to_dict() for a in
                          await asyncio.to_thread(backup_store.list_artifacts, data_dir)]}


@zagros_admin_router.get("/backup/artifacts/{name}")
async def download_backup_artifact(name: str, runtime=Depends(get_runtime)):
    """Download one archive (0600 on disk — it holds secrets)."""
    from fastapi.responses import FileResponse

    from app.platform import backup_store

    try:
        path = backup_store.path_for(name, _backup_data_dir(runtime))
    except backup_store.BackupError as exc:
        raise HTTPException(400, str(exc)) from exc
    if not path.is_file():
        raise HTTPException(404, "archive not found")
    return FileResponse(path, media_type="application/gzip", filename=path.name)


@zagros_admin_router.delete("/backup/artifacts/{name}")
async def delete_backup_artifact(name: str, runtime=Depends(get_runtime)):
    from app.platform import backup_store

    try:
        deleted = backup_store.delete(name, _backup_data_dir(runtime))
    except backup_store.BackupError as exc:
        raise HTTPException(400, str(exc)) from exc
    if not deleted:
        raise HTTPException(404, "archive not found")
    _audit(runtime, "backup.deleted", name)
    return {"deleted": name}


@zagros_admin_router.get("/backup/service")
async def get_backup_service(runtime=Depends(get_runtime)):
    """Scheduled-backup configuration + the outcome of the last run."""
    store = getattr(runtime, "backup_service", None)
    if store is None:
        raise HTTPException(503, "backup service is not initialised")
    settings, state = await asyncio.to_thread(store.load)
    return {"settings": settings.public_dict(), "state": state.to_dict()}


@zagros_admin_router.put("/backup/service")
async def put_backup_service(body: dict, runtime=Depends(get_runtime)):
    """Save the schedule. An empty ``bot_token`` keeps the stored one."""
    from app.platform.backup_service import BackupServiceSettings

    store = getattr(runtime, "backup_service", None)
    if store is None:
        raise HTTPException(503, "backup service is not initialised")
    data = dict(body or {})
    data.pop("has_token", None)
    settings = BackupServiceSettings(**{
        k: v for k, v in data.items()
        if k in BackupServiceSettings().__dict__})
    problems = settings.validate()
    if problems:
        raise HTTPException(422, "; ".join(problems))
    saved = await asyncio.to_thread(store.save, settings)
    _audit(runtime, "backup.service.updated",
           f"enabled={saved.enabled} schedule={saved.cron_expression()}")
    return {"settings": saved.public_dict()}


@zagros_admin_router.post("/backup/service/test")
async def test_backup_service(runtime=Depends(get_runtime)):
    """Send a probe message so a wrong chat id is found now, not at 3 AM."""
    from app.platform.backup_service import test_token

    store = getattr(runtime, "backup_service", None)
    if store is None:
        raise HTTPException(503, "backup service is not initialised")
    settings, _state = await asyncio.to_thread(store.load)
    try:
        result = await asyncio.to_thread(test_token, settings.bot_token,
                                         settings.chat_id)
    except Exception as exc:  # noqa: BLE001 - network + API errors
        raise HTTPException(400, str(exc)) from exc
    return result


@zagros_admin_router.post("/backup/service/run")
async def run_backup_service(runtime=Depends(get_runtime)):
    """Build and deliver a backup right now, ignoring the schedule."""
    from app.platform.backup_service import run_once

    try:
        result = await asyncio.to_thread(run_once, runtime)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(400, str(exc)) from exc
    _audit(runtime, "backup.service.run", str(result.get("archive", "")))
    return result


# ----------------------------------------------------------------- restore --
@zagros_admin_router.post("/restore/upload")
async def upload_restore_archive(file: list[UploadFile] | None = File(None),
                                 files: list[UploadFile] | None = File(None),
                                 source: str = Form("zagros"),
                                 runtime=Depends(get_runtime)):
    """Stage uploaded archive(s). Nothing is restored yet — inspect first.

    Accepts one file or several: the ``.part-NNN`` slices and/or the db+data
    bundles a Telegram delivery split into, or a plain single archive (the
    original contract — ``staged`` stays the path of that one file).
    """
    from app.platform import restore_service, restore_sources

    uploads = [*(file or []), *(files or [])]
    if not uploads:
        raise HTTPException(400, "no file was uploaded")
    if source not in restore_sources.SOURCES:
        raise HTTPException(400, f"unsupported source: {source}")
    data_dir = _backup_data_dir(runtime)
    tmp_dir = restore_service.staging_root(data_dir)
    tmp_dir.mkdir(parents=True, exist_ok=True)
    stamp = f"{os.getpid()}-{int(time.time() * 1000)}"
    staged_inputs: list[tuple[Path, str]] = []
    total = 0
    try:
        for index, upload in enumerate(uploads):
            tmp_path = tmp_dir / f".upload-{stamp}-{index}.bin"
            try:
                written = 0
                with tmp_path.open("wb") as handle:
                    while chunk := await upload.read(1024 * 1024):
                        written += len(chunk)
                        total += len(chunk)
                        if written > restore_service.MAX_UPLOAD_BYTES:
                            raise HTTPException(413, f"{upload.filename}: archive is too large")
                        if total > restore_service.MAX_UPLOAD_BYTES * 4:
                            raise HTTPException(413, "the upload is too large")
                        handle.write(chunk)
            finally:
                await upload.close()
            if written == 0:
                tmp_path.unlink(missing_ok=True)
                raise HTTPException(400, f"{upload.filename or 'file'} is empty")
            staged_inputs.append((tmp_path, upload.filename or "upload.tar.gz"))
    except HTTPException:
        for path, _name in staged_inputs:
            path.unlink(missing_ok=True)
        raise

    staged_paths = restore_service.save_uploads(staged_inputs, data_dir=data_dir)
    if len(staged_paths) == 1:
        return {"staged": str(staged_paths[0]), "source": source, "bytes": total,
                "files": [str(staged_paths[0])]}
    return {"staged": [str(p) for p in staged_paths], "source": source,
            "bytes": total, "files": [str(p) for p in staged_paths]}


def _staged_list(body: dict) -> list[str]:
    """``staged`` may be a path or a list of paths (multi-archive upload)."""
    raw = (body or {}).get("staged")
    if raw is None:
        raw = (body or {}).get("files") or []
    if isinstance(raw, str):
        raw = [raw] if raw else []
    return [str(item) for item in raw if str(item)]


def _staged_paths(body: dict) -> list[Path]:
    from app.platform import restore_service

    paths = [Path(item) for item in _staged_list(body)]
    if not paths:
        raise HTTPException(404, "staged archive not found — upload it again")
    missing = [p for p in paths if not p.is_file()]
    if missing:
        names = ", ".join(p.name for p in missing)
        raise HTTPException(404, f"staged archive not found ({names}) — upload it again")
    # Everything must come from the same staging directory: it is the unit
    # discard() deletes after the restore.
    parents = {p.parent for p in paths}
    if len(parents) > 1:
        raise HTTPException(
            400, "the uploaded files belong to different uploads — "
                 "select them together and upload again")
    return paths


@zagros_admin_router.post("/restore/inspect")
async def inspect_restore_archive(body: dict, runtime=Depends(get_runtime)):
    """Report what a restore would do. Writes nothing."""
    from app.db import GetDB
    from app.platform import backup_store, restore_service, restore_sources

    source = str((body or {}).get("source") or "zagros")
    if source not in restore_sources.SOURCES:
        raise HTTPException(400, f"unsupported source: {source}")
    paths = _staged_paths(body)
    target = paths[0] if len(paths) == 1 else paths
    try:
        report = await asyncio.to_thread(
            restore_service.inspect, target, source,
            session_factory=runtime.session_factory, cipher=runtime.cipher,
            users_repo=runtime.users, legacy_session_factory=GetDB)
    except (restore_service.RestoreError, backup_store.BackupError) as exc:
        # A refusal to restore is an answer, not a crash: say what is wrong
        # with the upload instead of handing the UI a 500 to render.
        raise HTTPException(400, str(exc)) from exc
    return report.to_dict()


@zagros_admin_router.post("/restore/apply")
async def apply_restore_archive(body: dict, request: Request,
                                runtime=Depends(get_runtime)):
    """Carry the restore out. Our own archive also restarts the panel."""
    from app.db import GetDB
    from app.platform import backup_store, restore_service, restore_sources

    source = str((body or {}).get("source") or "zagros")
    if source not in restore_sources.SOURCES:
        raise HTTPException(400, f"unsupported source: {source}")
    paths = _staged_paths(body)
    path = paths[0]
    target = paths[0] if len(paths) == 1 else paths

    try:
        if source == "zagros":
            report = await asyncio.to_thread(
                restore_service.restore_zagros, target, data_dir=_backup_data_dir(runtime),
                database_url=getattr(runtime, "database_url", None),
                legacy_database_url=os.environ.get("SQLALCHEMY_DATABASE_URL"),
                session_factory=runtime.session_factory, cipher=runtime.cipher,
                users_repo=runtime.users, legacy_session_factory=GetDB)
        else:
            report = await asyncio.to_thread(
                restore_service.restore_foreign, path, source,
                session_factory=runtime.session_factory, cipher=runtime.cipher,
                users_repo=runtime.users, legacy_session_factory=GetDB)
    except (restore_service.RestoreError, backup_store.BackupError) as exc:
        raise HTTPException(400, str(exc)) from exc
    _audit(runtime, f"restore.applied.{source}", path.name, request=request)
    # The archive is staging-only once applied; keep nothing behind.
    await asyncio.to_thread(restore_service.discard, path)
    payload = report.to_dict()
    if source != "zagros" and report.pending_xray_document:
        # The source panel kept its xray configuration OUTSIDE the database
        # (Marzban: marzban_data/xray_config.json). Restore it as ONE studio
        # document — exact tags, outbounds and routing rules — with the
        # certificate material it references, then write its hosts.
        from app.persistence.legacy_reader import LegacySnapshot
        from app.platform.restore_xray import materialize_imported_xray_config

        snapshot = LegacySnapshot(
            hosts=report.pending_hosts,
            xray_document=report.pending_xray_document,
            xray_certificates=report.pending_xray_certificates)
        try:
            payload = await materialize_imported_xray_config(
                runtime, snapshot, payload, usernames=report.imported_usernames)
        except Exception as exc:  # noqa: BLE001 — rows are in; say what failed
            logger.warning("restore: xray configuration restore failed: %s", exc)
            payload.setdefault("warnings", []).append(
                "the users, hosts and admins were imported but the archive's xray "
                f"configuration could not be applied: {exc} — paste "
                "marzban_data/xray_config.json in Config Studio → Advanced Mode")
    elif source != "zagros" and report.pending_inbounds:
        # 3x-ui carries its listeners in the database: create them on the
        # xray core (studio transaction — async, under the core lock) and
        # attach the imported users, so "imported" means "can connect".
        from app.platform.restore_inbounds import materialize_imported_inbounds
        from app.persistence.legacy_reader import LegacySnapshot

        snapshot = LegacySnapshot(inbounds=report.pending_inbounds,
                                  hosts=report.pending_hosts)
        try:
            payload = await materialize_imported_inbounds(
                runtime, snapshot, payload, usernames=report.imported_usernames)
        except Exception as exc:  # noqa: BLE001 — rows are in; say what failed
            logger.warning("restore: inbound materialization failed: %s", exc)
            payload.setdefault("warnings", []).append(
                f"users were imported but their inbounds could not be created "
                f"on the xray core: {exc} — add them in Inbounds → Add inbound")
    return payload


# --------------------------------------------------------------------- #
# Security — the operator's own credentials, live sessions, token lifetime
# --------------------------------------------------------------------- #
SECURITY_SETTINGS_KEY = "security"


def _current_admin_username(request: Request) -> str:
    """Username carried by the bearer token (the router is sudo-only)."""
    header = request.headers.get("authorization", "")
    token = header.split(" ", 1)[1].strip() if " " in header else ""
    if not token:
        raise HTTPException(401, "missing credentials")
    from app.utils.jwt import get_admin_payload

    payload = get_admin_payload(token) or {}
    username = str(payload.get("username") or "")
    if not username:
        raise HTTPException(401, "invalid or expired token")
    return username


def _legacy_session():
    from app.db import GetDB

    return GetDB()


@zagros_admin_router.get("/security")
async def security_overview(request: Request, runtime=Depends(get_runtime)):
    """Who you are, how long tokens live, and where you are signed in."""
    import config

    from app.platform.settings_kv import load as kv_load

    username = _current_admin_username(request)
    override = kv_load(runtime.session_factory, SECURITY_SETTINGS_KEY, {})
    lifetime = override.get("token_expire_minutes")
    sessions = await asyncio.to_thread(_list_sessions, runtime)
    from app.platform.ip_limits import load_settings as load_ip_limit_settings
    ip_limit = await asyncio.to_thread(load_ip_limit_settings, runtime)
    return {
        "admin": {"username": username},
        "token": {
            "expire_minutes": int(config.JWT_ACCESS_TOKEN_EXPIRE_MINUTES),
            "override_minutes": lifetime,
            "effective_minutes": (lifetime if lifetime is not None
                                  else int(config.JWT_ACCESS_TOKEN_EXPIRE_MINUTES)),
            "source": "database" if lifetime is not None else "environment",
            "env_var": "JWT_ACCESS_TOKEN_EXPIRE_MINUTES",
        },
        "ip_limit": ip_limit,
        "sessions": sessions,
    }


@zagros_admin_router.put("/security/ip-limit")
async def set_ip_limit_settings(body: dict, request: Request,
                                runtime=Depends(get_runtime)):
    from app.platform.ip_limits import save_settings

    data = body or {}
    try:
        ban_minutes = int(data.get("ban_duration_minutes", 15))
        review_seconds = int(data.get("review_interval_seconds", 5))
        saved = await asyncio.to_thread(
            save_settings, runtime,
            ban_duration_minutes=ban_minutes,
            review_interval_seconds=review_seconds,
        )
    except (TypeError, ValueError) as exc:
        raise HTTPException(422, str(exc)) from exc
    _audit(runtime, "security.ip_limit_settings", str(saved), request=request)
    return saved


@zagros_admin_router.get("/security/ip-bans")
async def get_ip_bans(active_only: bool = False,
                       runtime=Depends(get_runtime)):
    from app.platform.ip_limits import list_bans
    return {"bans": await asyncio.to_thread(
        list_bans, runtime, active_only=active_only)}


@zagros_admin_router.delete("/security/ip-bans/{ban_id}")
async def delete_ip_ban(ban_id: int, request: Request,
                        runtime=Depends(get_runtime)):
    from app.platform.ip_limits import revoke_ban, run_once
    if not await asyncio.to_thread(revoke_ban, runtime, ban_id):
        raise HTTPException(404, "ban not found")
    # Reconcile now; do not leave the address blocked until the next tick.
    await run_once(runtime, force=True)
    _audit(runtime, "security.ip_ban.removed", str(ban_id), request=request)
    return {"removed": ban_id}


@zagros_admin_router.post("/security/credentials")
async def change_own_credentials(body: dict, request: Request,
                                 runtime=Depends(get_runtime)):
    """Change your own username and/or password.

    The current password is required: a stolen session must not be enough to
    lock the real owner out of their own panel.
    """
    from app.db import crud
    from app.models.admin import AdminModify

    username = _current_admin_username(request)
    data = dict(body or {})
    current = str(data.get("current_password") or "")
    new_username = (data.get("username") or "").strip() or None
    new_password = (data.get("password") or "").strip() or None
    if not current:
        raise HTTPException(400, "the current password is required")
    if not new_username and not new_password:
        raise HTTPException(400, "nothing to change")

    def _apply() -> dict:
        with _legacy_session() as db:
            admin = crud.get_admin(db, username)
            if admin is None:
                raise HTTPException(404, "admin not found")
            if not admin.verify_password(current):
                raise HTTPException(403, "the current password is incorrect")
            if new_username and new_username != admin.username:
                if crud.get_admin(db, new_username) is not None:
                    raise HTTPException(409, "that username is already taken")
                if len(new_username) < 3:
                    raise HTTPException(400, "username must be at least 3 characters")
            modified = AdminModify(
                **({"username": new_username} if new_username else {}),
                **({"password": new_password} if new_password else {}),
                is_sudo=admin.is_sudo,
            )
            updated = crud.update_admin(db, admin, modified)
            return {"username": updated.username,
                    "password_changed": bool(new_password),
                    "username_changed": bool(new_username)}

    result = await asyncio.to_thread(_apply)
    _audit(runtime, "security.credentials.changed", result["username"], request=request)
    # Anything already issued now describes a username that no longer exists.
    return {**result,
            "note": "other sessions keep working until their token expires"}


@zagros_admin_router.get("/security/sessions")
async def list_security_sessions(runtime=Depends(get_runtime)):
    sessions = await asyncio.to_thread(_list_sessions, runtime)
    return {"sessions": sessions}


@zagros_admin_router.delete("/security/sessions/{token_hash}")
async def revoke_security_session(token_hash: str, request: Request,
                                  runtime=Depends(get_runtime)):
    """Revoke one client session immediately."""
    record = await runtime.refresh_tokens.get(token_hash)
    if record is None:
        raise HTTPException(404, "session not found")
    await runtime.refresh_tokens.revoke(token_hash)
    _audit(runtime, "security.session.revoked", token_hash, request=request)
    return {"revoked": token_hash}


@zagros_admin_router.put("/security/token-lifetime")
async def set_token_lifetime(body: dict, request: Request,
                             runtime=Depends(get_runtime)):
    """Override ``JWT_ACCESS_TOKEN_EXPIRE_MINUTES`` without editing .env.

    ``null`` (or a missing value) removes the override and falls back to the
    environment. ``0`` means tokens never expire.
    """
    from app.platform.settings_kv import save as kv_save

    value = (body or {}).get("expire_minutes", None)
    if value is None:
        minutes = None
    else:
        try:
            minutes = int(value)
        except (TypeError, ValueError) as exc:
            raise HTTPException(422, "expire_minutes must be an integer") from exc
        if minutes < 0:
            raise HTTPException(422, "expire_minutes cannot be negative")
    saved = await asyncio.to_thread(kv_save, runtime.session_factory,
                                    SECURITY_SETTINGS_KEY,
                                    {"token_expire_minutes": minutes})
    _audit(runtime, "security.token_lifetime", str(minutes), request=request)
    return {"override_minutes": saved.get("token_expire_minutes"),
            "source": "database" if minutes is not None else "environment"}


# --------------------------------------------------------------------- #
# API defaults — what Marzban-compatible clients get when they do not say
# --------------------------------------------------------------------- #
@zagros_admin_router.get("/settings/api-defaults")
async def api_defaults_get(runtime=Depends(get_runtime)):
    """The panel-wide policy for ``POST /api/user`` calls without ``core_access``
    (bots and shops written for Marzban), plus a preview of the grants it
    resolves to right now."""
    from app.platform import api_defaults

    policy = await asyncio.to_thread(api_defaults.load_policy, runtime.session_factory)
    try:
        resolved = await api_defaults.default_core_access(runtime)
    except Exception:  # noqa: BLE001 - the policy page still opens
        resolved = None
    return {"core_access": policy.get("core_access", "all"),
            "resolved_core_access": resolved or {}}


@zagros_admin_router.put("/settings/api-defaults")
async def api_defaults_put(body: dict, request: Request, runtime=Depends(get_runtime)):
    from app.platform import api_defaults

    try:
        policy = api_defaults.normalize_policy(dict(body or {}))
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    saved = await asyncio.to_thread(api_defaults.save_policy, runtime.session_factory, policy)
    _audit(runtime, "settings.api_defaults", json.dumps(saved.get("core_access")), request=request)
    resolved = await api_defaults.default_core_access(runtime)
    return {"core_access": saved.get("core_access"), "resolved_core_access": resolved or {}}


def _list_sessions(runtime) -> list[dict]:
    """Live subscriber sessions — the revocable credentials the panel holds.

    Admin sign-ins are stateless JWTs (nothing to revoke server-side), so what
    the Security tab can actually end is a client session.
    """
    from sqlalchemy import desc, select

    from app.persistence.models import RefreshTokenModel, UserModel

    def _sync() -> list[dict]:
        with runtime.session_factory() as session:
            rows = session.execute(
                select(RefreshTokenModel, UserModel.username)
                .join(UserModel, UserModel.id == RefreshTokenModel.user_id)
                .order_by(desc(RefreshTokenModel.created_at)).limit(200)).all()
            return [{
                "token_hash": row.RefreshTokenModel.token_hash,
                "user_id": row.RefreshTokenModel.user_id,
                "username": row.username,
                "created_at": _iso(row.RefreshTokenModel.created_at),
                "expires_at": _iso(row.RefreshTokenModel.expires_at),
                "revoked": bool(getattr(row.RefreshTokenModel, "revoked", False)),
                "user_agent": getattr(row.RefreshTokenModel, "user_agent", None),
            } for row in rows]

    try:
        return _sync()
    except Exception as exc:  # noqa: BLE001 - the panel must still answer
        logger.error(f"security: could not list sessions - {exc}")
        return []


def _iso(value) -> str | None:
    return value.isoformat() if value is not None else None
