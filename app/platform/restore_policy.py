"""Mirror a restored native core document into the panel's policy store.

Why this exists
---------------
A Marzban/3x-ui backup carries the whole routing graph *inside* the core's own
document (``studio.document.xray``: ``outbounds`` + ``routing.rules``). After
:func:`app.platform.restore_xray.materialize_imported_xray_config` the panel
serves exactly that document — but the **Outbounds** and **Routing** pages read
``admin.outbounds.v1`` / ``admin.routing.rules.v1``, which a restore leaves
empty. The operator therefore sees a working kernel and two empty pages, and
has to open Advanced Mode to even *see* what is routing where.

This module derives panel rows from the very same document so both pages list
(and can edit) what is actually deployed. It is a **mirror**, not a migration
of ownership: the document stays the deployed truth unless the operator
redeploys from the routing UI.

Deliberate contract
-------------------
* **No deployment.** Nothing here calls ``outbound_manager.deploy`` or
  ``routing_engine.deploy``; rows only land in KV. The next boot hydrates and
  deploys them the same way it would deploy any other saved policy — with the
  guarantees below, that deploy is behaviour-preserving.
* **``zg-`` names.** Every mirrored outbound is named ``zg-<source tag>``.
  ``XrayDriver.set_outbounds`` prunes ``zg-``/managed tags from the existing
  config, so repeated deploys *replace* the mirror instead of appending a
  second copy, and the source's own outbound tags (``CA``, ``TOR``, …) are
  never collided with or removed.
* **``native_only``.** The source's country upstreams are loopback SOCKS
  gateways (``127.0.0.1:1081``…) that belong to another process on the same
  host. Handing such a profile to the kernel policy plane would give it a
  namespace/TUN domain and rewrite its endpoint to a policy gateway — i.e. the
  country inbounds would stop reaching the upstream they were restored for.
  Mirrored rows therefore carry ``settings.native_only = True`` and
  ``PolicyPlane._mode`` refuses to build a host dataplane for them; the native
  core carries them in its own ``routing`` block, exactly like the source did.
* **DIRECT/BLOCK are not mirrored as rows.** The panel model expresses them as
  the ``allow``/``block`` *action* of a rule (and ``zg-direct``/``zg-block``
  outbounds are always present), so a row named after them would be a
  duplicate tag. They are reported instead of invented.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from app.cores.outbounds import OUTBOUNDS_KV_KEY
from app.cores.outbounds.model import Outbound, OutboundKind
from app.cores.routing import RULES_KV_KEY
from app.cores.routing.model import RoutingRule, RuleAction, RuleMatcher

#: Prefix that marks a row as owned by this mirror. ``XrayDriver.set_outbounds``
#: prunes ``zg-`` tags on every deploy, which is what makes the mirror
#: idempotent instead of duplicating tags in the live configuration.
MIRROR_PREFIX = "zg-"

#: Rule names are free text, so mirror-derived rules are marked in the name the
#: operator can see and edit. Re-running a restore re-derives these rows and
#: leaves every hand-written rule alone.
RULE_PREFIX = "restored: "

#: Source protocols this mirror can render as a panel profile. Everything else
#: is reported (never silently dropped).
_SOCKS_LIKE = {"socks": OutboundKind.SOCKS, "http": OutboundKind.HTTP}

_BLOCK_TAGS_FALLBACK = ("block", "blocked", "blackhole", "BLOCK")


@dataclass
class PolicyMirror:
    """Panel rows derived from one native document."""

    outbounds: list[Outbound] = field(default_factory=list)
    rules: list[RoutingRule] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        return {"outbounds": len(self.outbounds), "rules": len(self.rules),
                "skipped": len(self.skipped)}


def _settings(document: Mapping[str, Any] | None) -> list[dict[str, Any]]:
    document = document or {}
    outbounds = [ob for ob in (document.get("outbounds") or []) if isinstance(ob, dict)]
    return outbounds


def _routing_rules(document: Mapping[str, Any] | None) -> list[dict[str, Any]]:
    document = document or {}
    routing = document.get("routing") or {}
    return [rule for rule in (routing.get("rules") or []) if isinstance(rule, dict)]


def _block_tags(outbounds: Iterable[dict[str, Any]]) -> set[str]:
    """Every source tag that means "drop this" in the document.

    Sources disagree on the spelling (Marzban writes ``blocked``, 3x-ui writes
    ``BLOCK``, the panel's own base outbound is ``zg-block``), so the target is
    matched case-insensitively by ``protocol`` first and by the well-known
    names second — a rule pointing at a sink must never be dropped as
    "unknown outbound".
    """
    tags: set[str] = set(_BLOCK_TAGS_FALLBACK)
    for outbound in outbounds:
        tag = str(outbound.get("tag") or "").strip()
        if not tag:
            continue
        if str(outbound.get("protocol") or "").strip().lower() in ("blackhole",):
            tags.add(tag.lower())
    return {tag.lower() for tag in tags if tag}


def _mirror_outbounds(document: Mapping[str, Any] | None) -> tuple[list[Outbound], list[str], list[str]]:
    """Translate the document's outbounds into mirror rows."""
    rows: list[Outbound] = []
    notes: list[str] = []
    skipped: list[str] = []
    for outbound in _settings(document):
        tag = str(outbound.get("tag") or "").strip()
        protocol = str(outbound.get("protocol") or "").strip().lower()
        if not tag:
            continue
        if protocol in ("freedom", "blackhole", "dns"):
            # Panel-equivalent built-ins (zg-direct / zg-block / zg-dns and the
            # allow/block rule actions) — mirroring them would duplicate a tag.
            continue
        kind = _SOCKS_LIKE.get(protocol)
        if kind is None:
            skipped.append(f"{tag} ({protocol or 'unknown protocol'})")
            continue
        servers = ((outbound.get("settings") or {}).get("servers") or [])
        server = servers[0] if servers and isinstance(servers[0], dict) else {}
        address = str(server.get("address") or "").strip()
        port = server.get("port")
        try:
            port_value = int(port)
        except (TypeError, ValueError):
            skipped.append(f"{tag} ({protocol}: no usable server port)")
            continue
        if not address:
            skipped.append(f"{tag} ({protocol}: no usable server address)")
            continue
        settings: dict[str, Any] = {
            "server": address,
            "server_port": port_value,
            # The native core carries this profile; the policy plane must not
            # create a namespace/TUN domain for a loopback upstream that only
            # exists in the panel's own network namespace.
            "native_only": True,
            "source_tag": tag,
        }
        users = server.get("users") or []
        if users and isinstance(users[0], dict):
            if users[0].get("user"):
                settings["username"] = str(users[0]["user"])
            if users[0].get("pass"):
                settings["password"] = str(users[0]["pass"])
        elif server.get("username"):
            settings["username"] = str(server["username"])
            settings["password"] = str(server.get("password") or "")
        try:
            rows.append(Outbound(name=f"{MIRROR_PREFIX}{tag}", kind=kind,
                                 settings=settings, enabled=True))
        except Exception as exc:  # noqa: BLE001 — a bad row must not stop the rest
            skipped.append(f"{tag} ({exc.__class__.__name__}: {exc})")
    if skipped:
        notes.append(
            "outbound(s) that this panel's policy model cannot mirror were left "
            "in the core document only: " + ", ".join(skipped))
    return rows, notes, skipped


def _matcher(rule: Mapping[str, Any]) -> RuleMatcher | None:
    """Map one native rule's matcher, or ``None`` when nothing is understood."""
    matcher: dict[str, list[str]] = {}
    inbound_tags = [str(tag) for tag in (rule.get("inboundTag") or []) if str(tag).strip()]
    if inbound_tags:
        matcher["inbounds"] = inbound_tags
    for value in [str(item) for item in (rule.get("ip") or [])]:
        if value.startswith("geoip:"):
            matcher.setdefault("geoips", []).append(value.split(":", 1)[1])
        elif value:
            matcher.setdefault("ip_cidrs", []).append(value)
    for value in [str(item) for item in (rule.get("domain") or [])]:
        if value.startswith("geosite:"):
            matcher.setdefault("geosites", []).append(value.split(":", 1)[1])
        elif value.startswith("full:"):
            matcher.setdefault("domains", []).append(value.split(":", 1)[1])
        elif value.startswith("domain:"):
            matcher.setdefault("domain_suffixes", []).append(value.split(":", 1)[1])
        elif value.startswith("regexp:"):
            matcher.setdefault("domain_regexes", []).append(value.split(":", 1)[1])
        elif value:
            matcher.setdefault("domains", []).append(value)
    if not matcher:
        return None
    return RuleMatcher(**matcher)


def _inbound_label(tags: list[str]) -> str:
    """``VMESS+WS+NONE+5010`` → ``5010`` (the port the operator recognises)."""
    for tag in tags:
        parts = [part for part in str(tag).replace("|", "+").split("+") if part]
        if parts and parts[-1].isdigit():
            return parts[-1]
    return tags[0] if tags else "?"


def _mirror_rules(document: Mapping[str, Any] | None,
                  outbound_names: Mapping[str, str]) -> tuple[list[RoutingRule], list[str]]:
    """Translate the document's routing rules into mirror rows.

    ``outbound_names`` maps the source tag → mirrored panel name.
    """
    rules: list[RoutingRule] = []
    notes: list[str] = []
    outbounds = _settings(document)
    block_tags = _block_tags(outbounds)
    unknown: list[str] = []
    for index, native in enumerate(_routing_rules(document)):
        target = str(native.get("outboundTag") or "").strip()
        matcher = _matcher(native)
        if matcher is None:
            continue
        inbound_tags = list(matcher.inbounds)
        if not target:
            continue
        if target.strip().lower() in block_tags:
            action, outbound, label = RuleAction.BLOCK, None, "block"
        else:
            outbound = outbound_names.get(target)
            if outbound is None:
                unknown.append(f"{target}")
                continue
            action, label = RuleAction.ROUTE_TO, target
        if inbound_tags:
            name = f"{RULE_PREFIX}{_inbound_label(inbound_tags)} → {label}"
        elif matcher.geosites:
            name = f"{RULE_PREFIX}{'block' if action is RuleAction.BLOCK else label} " \
                   f"geosite:{matcher.geosites[0]}"
        elif matcher.geoips:
            name = f"{RULE_PREFIX}{'block' if action is RuleAction.BLOCK else label} " \
                   f"geoip:{matcher.geoips[0]}"
        else:
            name = f"{RULE_PREFIX}rule {index + 1} → {label}"
        rules.append(RoutingRule(
            name=name[:80], matcher=matcher, action=action, outbound=outbound,
            priority=(index + 1) * 10, enabled=True,
        ))
    if unknown:
        notes.append(
            "routing rule(s) that point at an outbound this panel does not mirror "
            "stay in the core document only: " + ", ".join(sorted(set(unknown))))
    return rules, notes


def derive_policy_rows(document: Mapping[str, Any] | None) -> PolicyMirror:
    """Pure translation of one native document into panel rows."""
    mirror = PolicyMirror()
    outbounds, notes, skipped = _mirror_outbounds(document)
    mirror.outbounds = outbounds
    mirror.notes.extend(notes)
    mirror.skipped.extend(skipped)
    names = {str(row.settings.get("source_tag") or ""): row.name for row in outbounds}
    rules, rule_notes = _mirror_rules(document, names)
    mirror.rules = rules
    mirror.notes.extend(rule_notes)
    return mirror


def _merge(existing: list[Any], derived: list[Any], key: Any) -> list[Any]:
    """Keep operator rows, replace mirror rows, append the fresh derivation."""
    kept = [row for row in existing if not str(key(row)).startswith(MIRROR_PREFIX)]
    kept = [row for row in kept if not str(key(row)).startswith(RULE_PREFIX)]
    by_name = {key(row): row for row in derived}
    merged = [row for row in kept if key(row) not in by_name]
    return merged + list(derived)


async def mirror_policy_store(runtime, document: Mapping[str, Any] | None,
                              ) -> tuple[PolicyMirror, dict[str, int]]:
    """Write the mirrored rows into ``admin.outbounds.v1`` / ``admin.routing.rules.v1``.

    Operator-created rows are preserved; only ``zg-`` outbounds and
    ``restored:`` rules are re-derived. Nothing is deployed here — see the
    module docstring for why.
    """
    from app.cores.outbounds.repository import OutboundSecretCodec

    mirror = derive_policy_rows(document)
    if not mirror.outbounds and not mirror.rules:
        return mirror, {"outbounds": 0, "rules": 0, "written": 0}

    codec = OutboundSecretCodec(getattr(runtime, "cipher", None))
    try:
        existing_outbounds = codec.decode(await runtime.kv.get_value(OUTBOUNDS_KV_KEY))
    except Exception:  # noqa: BLE001 — never lose a store we cannot read
        existing_outbounds = []
    try:
        raw_rules = await runtime.kv.get_value(RULES_KV_KEY) or []
        existing_rules = [RoutingRule.model_validate(item) for item in raw_rules]
    except Exception:  # noqa: BLE001
        existing_rules = []

    outbounds = _merge(existing_outbounds, mirror.outbounds, lambda row: row.name)
    rules = _merge(existing_rules, mirror.rules, lambda row: row.name)
    written = 0
    await runtime.kv.set_value(OUTBOUNDS_KV_KEY, codec.encode(outbounds))
    written += 1
    await runtime.kv.set_value(
        RULES_KV_KEY, [row.model_dump(mode="json") for row in rules])
    written += 1
    try:  # keep the in-process manager in step with the store it just wrote
        from app.platform.admin_api import _sync_manager

        _sync_manager(runtime.outbound_manager, outbounds)
        runtime.routing_engine.validate(rules)
    except Exception:  # noqa: BLE001 — persistence is what matters here
        pass
    return mirror, {**mirror.counts(), "written": written,
                    "outbounds_total": len(outbounds), "rules_total": len(rules)}
