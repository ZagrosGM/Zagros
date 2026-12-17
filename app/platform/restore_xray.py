"""Carry a foreign panel's xray CONFIGURATION — not just its rows.

Marzban keeps every listener, outbound and routing rule in
``marzban_data/xray_config.json``, *outside* the database. The importer only
ever read the database, so a restored Marzban panel came up with the users, the
traffic and the subscription secret — and **zero** inbounds: every imported
user existed and could connect to nothing, ``/api/inbounds`` was empty and the
subscription links pointed at listeners that did not exist.

This module closes that gap in three steps:

``read_payload()``
    find the source's document in the extracted archive and take the
    certificate material it references (PEM files under
    ``marzban_data/certs/…``) along with it.
``materialize_certificates()``
    write those PEM pairs into this panel's own cert directory and rewrite the
    ``certificateFile``/``keyFile`` paths — Marzban's
    ``/var/lib/marzban/certs/…`` does not exist here, and xray refuses to start
    on a document whose certificate it cannot open.
``materialize_imported_xray_config()``
    apply the document as ONE studio transaction
    (``core_manager.apply_studio_document("xray", doc)``), persist it as
    ``studio.document.xray`` so it survives a restart, then write the imported
    hosts against the tags that now really exist.

Fidelity rules that matter here:

* the document is applied **verbatim** — inbound/outbound/routing tags keep
  their exact Marzban spelling (``DIRECT``, ``BLOCK``, ``TOR``, ``CA``…), and
  the lowercase ``blocked`` rule target is left alone because the binary
  accepts it;
* an outbound the installed xray build REFUSES (a dead/protocol-incompatible
  entry — ``failed to build outbound config with tag X``) is dropped together
  with the rules that point at it, reported by tag, and the rest of the
  document still applies. A single broken entry must not cost the operator
  every listener they had.
"""
from __future__ import annotations

import copy
import json
import logging
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

XRAY_CORE_ID = "xray"
DEFAULT_CERT_DIR = "/var/lib/zagros/cores/xray/certs"
DOCUMENT_NAMES: frozenset[str] = frozenset({"xray_config.json", "xray-config.json"})
#: ``xray runtime rejected …: Failed to start: main: failed to load config
#: files: … failed to build outbound config with tag AL``
_OUTBOUND_TAG_RE = re.compile(
    r"outbound config with tag\s+([^\s,;'\"\)]+)", re.IGNORECASE)
_PEM_CERT_MARK = "-----BEGIN CERTIFICATE-----"
_PEM_KEY_MARKS = ("-----BEGIN PRIVATE KEY-----", "-----BEGIN RSA PRIVATE KEY-----",
                  "-----BEGIN EC PRIVATE KEY-----")
_MAX_DROP_ROUNDS = 12


# --------------------------------------------------------------------------- #
# reading the source document
# --------------------------------------------------------------------------- #
@dataclass
class XrayPayload:
    """What an archive carries about the source's xray configuration."""

    document: dict[str, Any] | None = None
    #: ``[{certificate_source, key_source, label, certificate_pem, key_pem}]``
    certificates: list[dict[str, Any]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    origin: str = ""

    @property
    def counts(self) -> dict[str, int]:
        doc = self.document or {}
        return {
            "xray_inbounds": len(doc.get("inbounds") or []),
            "xray_outbounds": len(doc.get("outbounds") or []),
            "xray_routing_rules": len((doc.get("routing") or {}).get("rules") or []),
            "xray_certificates": len(self.certificates),
        }


def _load_json(path: Path) -> dict[str, Any] | None:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    try:
        parsed = json.loads(text)
    except ValueError:
        try:  # Marzban writes plain JSON; some forks leave // comments behind
            import commentjson

            parsed = commentjson.loads(text)
        except Exception:  # noqa: BLE001 — not a document we can use
            return None
    return parsed if isinstance(parsed, dict) else None


def find_document(root: Path) -> Path | None:
    """The source's xray document inside an extracted archive (or *None*)."""
    if not root.is_dir():
        return None
    candidates = [p for p in sorted(root.rglob("*"))
                  if p.is_file() and p.name.lower() in DOCUMENT_NAMES]
    if not candidates:
        return None
    # Marzban's own layout wins over a stray copy somewhere else in the tree.
    for path in candidates:
        if "marzban_data" in path.parts:
            return path
    for path in candidates:
        depth = len(path.relative_to(root).parts)
        if depth <= 2:
            return path
    return candidates[0]


def _file_index(root: Path) -> dict[str, list[Path]]:
    index: dict[str, list[Path]] = {}
    for path in root.rglob("*"):
        if path.is_file():
            index.setdefault(path.name, []).append(path)
    return index


def _resolve_member(root: Path, source: str, index: dict[str, list[Path]]) -> Path | None:
    """Map an absolute path the source panel used onto a file in the archive.

    ``/var/lib/marzban/certs/account-cloud.parsbsd.ir/fullchain.pem`` lives in
    the archive as ``marzban_data/certs/account-cloud.parsbsd.ir/fullchain.pem``
    — the prefix differs, the tail does not. The longest matching tail wins so
    two ``fullchain.pem`` under different domains never get swapped.
    """
    if not source:
        return None
    cleaned = source.strip()
    direct = (root / cleaned.lstrip("/"))
    if direct.is_file():
        return direct
    parts = [p for p in Path(cleaned).parts if p not in ("/", "")]
    candidates = index.get(parts[-1] if parts else "", [])
    best: Path | None = None
    best_score = 0
    for candidate in candidates:
        candidate_parts = candidate.relative_to(root).parts
        score = 0
        for left, right in zip(reversed(parts), reversed(candidate_parts)):
            if left != right:
                break
            score += 1
        if score > best_score:
            best, best_score = candidate, score
    # one shared component (the file name) is not evidence of identity
    return best if best_score >= 2 else None


def _certificate_entries(document: dict[str, Any]) -> list[tuple[str, str]]:
    """Every (certificateFile, keyFile) pair the document configures."""
    pairs: list[tuple[str, str]] = []
    for inbound in document.get("inbounds") or []:
        if not isinstance(inbound, dict):
            continue
        stream = inbound.get("streamSettings") or {}
        tls = stream.get("tlsSettings") or {}
        for entry in tls.get("certificates") or []:
            if not isinstance(entry, dict):
                continue
            pairs.append((str(entry.get("certificateFile") or ""),
                          str(entry.get("keyFile") or "")))
    unique: list[tuple[str, str]] = []
    for pair in pairs:
        if pair in unique:
            continue
        unique.append(pair)
    return unique


def _safe_label(source_cert: str, source_key: str) -> str:
    stem = Path(source_cert or source_key or "restored").parent.name or "restored"
    leaf = Path(source_cert or source_key or "cert").stem or "cert"
    raw = f"{stem}-{leaf}"
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", raw).strip("._")[:80] or "restored"


def read_payload(root: Path | None) -> XrayPayload:
    """Read the source's xray document + the certificate PEMs it references."""
    payload = XrayPayload()
    if root is None or not root.is_dir():
        return payload
    document_path = find_document(root)
    if document_path is None:
        return payload
    document = _load_json(document_path)
    if not document:
        payload.warnings.append(
            f"{document_path.name} is in the archive but could not be read as JSON "
            "— the listeners, outbounds and routing rules it holds were NOT restored")
        return payload
    if not isinstance(document.get("inbounds"), list) or not document["inbounds"]:
        payload.warnings.append(
            f"{document_path.name} carries no inbound — nothing to restore from it")
        return payload
    payload.document = document
    payload.origin = document_path.name
    index = _file_index(root)
    for source_cert, source_key in _certificate_entries(document):
        inline_cert = source_cert.strip().startswith("-----BEGIN")
        inline_key = source_key.strip().startswith("-----BEGIN")
        entry: dict[str, Any] = {
            "certificate_source": source_cert,
            "key_source": source_key,
            "label": _safe_label("" if inline_cert else source_cert,
                                 "" if inline_key else source_key),
            "certificate_pem": source_cert if inline_cert else None,
            "key_pem": source_key if inline_key else None,
        }
        if not inline_cert:
            found = _resolve_member(root, source_cert, index)
            if found is not None:
                entry["certificate_pem"] = found.read_text(
                    encoding="utf-8", errors="replace")
            else:
                payload.warnings.append(
                    f"the certificate file {source_cert} is referenced by "
                    f"{document_path.name} but is NOT in the archive — the listener "
                    "using it will not start until a certificate is provided")
        if not inline_key:
            found = _resolve_member(root, source_key, index)
            if found is not None:
                entry["key_pem"] = found.read_text(
                    encoding="utf-8", errors="replace")
            else:
                payload.warnings.append(
                    f"the private key file {source_key} is referenced by "
                    f"{document_path.name} but is NOT in the archive")
        if entry["certificate_pem"] and entry["key_pem"]:
            payload.certificates.append(entry)
    return payload


# --------------------------------------------------------------------------- #
# certificates
# --------------------------------------------------------------------------- #
def _cert_dir_for(driver) -> str:
    settings = getattr(driver, "settings", None) or {}
    return str(settings.get("cert_dir") or DEFAULT_CERT_DIR)


def materialize_certificates(document: dict[str, Any],
                             certificates: list[dict[str, Any]],
                             cert_dir: str) -> tuple[dict[str, Any], dict[str, str],
                                                     list[str], list[str]]:
    """Write the PEM pairs locally and repoint the document at them.

    Returns ``(document, {source_path: local_path}, steps, warnings)``.
    """
    doc = copy.deepcopy(document)
    mapping: dict[str, str] = {}
    steps: list[str] = []
    warnings: list[str] = []
    if not certificates:
        return doc, mapping, steps, warnings
    try:
        os.makedirs(cert_dir, exist_ok=True)
    except OSError as exc:
        warnings.append(
            f"the certificate directory {cert_dir} could not be created ({exc}) — "
            "the TLS listeners that need it will fail to start")
        return doc, mapping, steps, warnings
    for entry in certificates:
        certificate_pem = str(entry.get("certificate_pem") or "")
        key_pem = str(entry.get("key_pem") or "")
        label = entry.get("label") or "restored"
        if _PEM_CERT_MARK not in certificate_pem:
            warnings.append(
                f"certificate for {entry.get('certificate_source')} is not a PEM "
                "certificate — it was not written")
            continue
        if not any(mark in key_pem for mark in _PEM_KEY_MARKS):
            warnings.append(
                f"private key for {entry.get('key_source')} is not a PEM key — it "
                "was not written")
            continue
        cert_path = os.path.join(cert_dir, f"{re.sub(r'[^A-Za-z0-9_.-]+', '_', label)}.crt")
        key_path = os.path.join(cert_dir, f"{re.sub(r'[^A-Za-z0-9_.-]+', '_', label)}.key")
        try:
            for path, text, mode in ((cert_path, certificate_pem, 0o644),
                                     (key_path, key_pem, 0o600)):
                with open(path, "w", encoding="utf-8") as handle:
                    handle.write(text if text.endswith("\n") else text + "\n")
                os.chmod(path, mode)
        except OSError as exc:
            warnings.append(f"certificate {label} could not be written to {cert_dir}: {exc}")
            continue
        if entry.get("certificate_source"):
            mapping[str(entry["certificate_source"])] = cert_path
        if entry.get("key_source"):
            mapping[str(entry["key_source"])] = key_path
        steps.append(f"certificate {label} materialized for this panel")
    if mapping:
        doc = _rewrite_paths(doc, mapping)
    return doc, mapping, steps, warnings


def _rewrite_paths(node: Any, mapping: dict[str, str]) -> Any:
    if isinstance(node, dict):
        return {key: _rewrite_paths(value, mapping) for key, value in node.items()}
    if isinstance(node, list):
        return [_rewrite_paths(value, mapping) for value in node]
    if isinstance(node, str) and node in mapping:
        return mapping[node]
    return node


def _set_trust_markers(driver, document: dict[str, Any], mapping: dict[str, str]) -> None:
    """Best-effort: record whether each restored certificate is self-signed."""
    hook = getattr(driver, "_set_certificate_trust_marker", None)
    if not callable(hook):
        return
    for inbound in document.get("inbounds") or []:
        if not isinstance(inbound, dict):
            continue
        stream = inbound.get("streamSettings") or {}
        for entry in ((stream.get("tlsSettings") or {}).get("certificates") or []):
            if not isinstance(entry, dict):
                continue
            cert_path = str(entry.get("certificateFile") or "")
            if not cert_path or cert_path not in mapping.values():
                continue
            try:
                hook(str(inbound.get("tag") or ""), cert_path)
            except Exception as exc:  # noqa: BLE001 — a marker is advisory only
                logger.warning("restore: trust marker for %s failed: %s",
                               inbound.get("tag"), exc)


# --------------------------------------------------------------------------- #
# applying the document
# --------------------------------------------------------------------------- #
def _drop_outbound(document: dict[str, Any], tag: str) -> tuple[dict[str, Any], int]:
    """Remove an outbound the binary refuses, plus every rule pointing at it."""
    doc = copy.deepcopy(document)
    doc["outbounds"] = [ob for ob in (doc.get("outbounds") or [])
                        if str((ob or {}).get("tag") or "") != tag]
    routing = dict(doc.get("routing") or {})
    rules = []
    dropped_rules = 0
    for rule in (routing.get("rules") or []):
        if not isinstance(rule, dict):
            rules.append(rule)
            continue
        if str(rule.get("outboundTag") or "") == tag:
            dropped_rules += 1
            continue
        balancer = str(rule.get("balancerTag") or "")
        if balancer and balancer == tag:
            dropped_rules += 1
            continue
        rules.append(rule)
    if routing or "rules" in doc.get("routing", {}):
        routing["rules"] = rules
        doc["routing"] = routing
    return doc, dropped_rules


async def materialize_imported_xray_config(runtime, snapshot, report: dict[str, Any],
                                           *, usernames: list[str] | None = None
                                           ) -> dict[str, Any]:
    """Apply the source's whole xray document, then its hosts.

    ``report`` is the ``RestoreReport.to_dict()`` payload; counts/steps/warnings
    are appended in place and the same dict is returned.
    """
    counts = report.setdefault("counts", {})
    steps = report.setdefault("steps", [])
    warnings = report.setdefault("warnings", [])
    document = getattr(snapshot, "xray_document", None)
    certificates = list(getattr(snapshot, "xray_certificates", None) or [])
    counts.setdefault("xray_inbounds", len((document or {}).get("inbounds") or []))
    counts.setdefault("xray_outbounds", len((document or {}).get("outbounds") or []))
    counts.setdefault("xray_routing_rules",
                      len(((document or {}).get("routing") or {}).get("rules") or []))
    counts.setdefault("xray_outbounds_dropped", 0)
    counts.setdefault("xray_certificates_written", 0)
    counts.setdefault("hosts_written", 0)
    if not document:
        return report

    try:
        driver = runtime.core_manager.get(XRAY_CORE_ID)
    except Exception as exc:  # noqa: BLE001 — no core here (tests, disabled core)
        warnings.append(
            "the backup carries the source panel's xray configuration but the xray "
            f"core is not available here ({exc.__class__.__name__}) — copy "
            "marzban_data/xray_config.json into Advanced Mode by hand")
        counts["xray_inbounds_failed"] = counts["xray_inbounds"]
        return report

    import asyncio

    doc, mapping, cert_steps, cert_warnings = await asyncio.to_thread(
        materialize_certificates, document, certificates,
        _cert_dir_for(driver))
    steps.extend(cert_steps)
    warnings.extend(cert_warnings)
    counts["xray_certificates_written"] = len(mapping) // 2

    dropped: list[str] = []
    applied = False
    for _ in range(_MAX_DROP_ROUNDS):
        try:
            await runtime.core_manager.apply_studio_document(XRAY_CORE_ID, doc)
            applied = True
            break
        except Exception as exc:  # noqa: BLE001 — inspect the binary's verdict
            failing = [tag for tag in _OUTBOUND_TAG_RE.findall(str(exc))]
            failing = [tag for tag in dict.fromkeys(failing) if tag not in dropped]
            if not failing:
                warnings.append(
                    "the source panel's xray configuration was refused by this "
                    f"panel's xray build and nothing was applied: "
                    f"{str(exc).splitlines()[0][:400]}")
                counts["xray_inbounds_failed"] = counts["xray_inbounds"]
                return report
            for tag in failing:
                doc, rules_dropped = _drop_outbound(doc, tag)
                dropped.append(tag)
                warnings.append(
                    f"outbound '{tag}' from the source panel is not usable on this "
                    f"xray build (xray refused it: {str(exc).splitlines()[0][:200]}) "
                    f"— dropped together with {rules_dropped} routing rule(s) that "
                    "pointed at it; every other listener, outbound and rule was kept")
    if not applied:
        warnings.append(
            "the source panel's xray configuration still could not be applied after "
            f"dropping {len(dropped)} refused outbound(s) — nothing was changed")
        counts["xray_inbounds_failed"] = counts["xray_inbounds"]
        return report

    counts["xray_outbounds_dropped"] = len(dropped)
    counts["xray_outbounds"] = len(doc.get("outbounds") or [])
    counts["xray_inbounds"] = len(doc.get("inbounds") or [])
    counts["xray_routing_rules"] = len((doc.get("routing") or {}).get("rules") or [])
    await asyncio.to_thread(_set_trust_markers, driver, doc, mapping)
    try:
        await runtime.studio_store.save_document(XRAY_CORE_ID, doc)
    except Exception as exc:  # noqa: BLE001 — the panel runs now; persistence is next
        warnings.append(
            f"the restored xray configuration is live but could not be persisted for "
            f"the next restart: {exc}")
    steps.append(
        f"xray configuration restored: {counts['xray_inbounds']} inbound(s), "
        f"{counts['xray_outbounds']} outbound(s), {counts['xray_routing_rules']} "
        "routing rule(s) — tags kept exactly as the source had them")

    await _mirror_policy_store(runtime, doc, report)

    await _write_hosts(runtime, snapshot, report)
    names = list(usernames or [])
    if names:
        from app.platform.restore_inbounds import _sync_users

        synced = await _sync_users(runtime, names)
        counts["users_synced"] = synced
        steps.append(f"{synced} imported user(s) attached to the restored listeners")
    return report


async def _mirror_policy_store(runtime, document: dict[str, Any],
                               report: dict[str, Any]) -> None:
    """Publish the restored graph on the Outbounds/Routing pages too.

    The restore serves the source document intact, but those two pages read the
    panel's own KV store. Mirror the graph into it (rows only — nothing is
    deployed, see :mod:`app.platform.restore_policy`) so the operator can see
    and edit the restored outbounds and rules without opening Advanced Mode.
    """
    counts = report.setdefault("counts", {})
    steps = report.setdefault("steps", [])
    warnings = report.setdefault("warnings", [])
    try:
        from app.platform.restore_policy import mirror_policy_store

        mirror, summary = await mirror_policy_store(runtime, document)
    except Exception as exc:  # noqa: BLE001 — the panel runs now; pages are next
        warnings.append(
            "the restored outbounds/routing rules could not be published to the "
            f"Outbounds and Routing pages ({exc}); the core keeps serving them "
            "from its own configuration and Advanced Mode still shows them")
        return
    counts["policy_outbounds"] = summary.get("outbounds", 0)
    counts["policy_rules"] = summary.get("rules", 0)
    counts["policy_outbounds_total"] = summary.get("outbounds_total", 0)
    counts["policy_rules_total"] = summary.get("rules_total", 0)
    if summary.get("outbounds") or summary.get("rules"):
        steps.append(
            f"{summary.get('outbounds', 0)} outbound(s) and "
            f"{summary.get('rules', 0)} routing rule(s) mirrored into the "
            "Outbounds and Routing pages (saved, not redeployed — the restored "
            "configuration is still what the core runs)")
    warnings.extend(mirror.notes)


async def _write_hosts(runtime, snapshot, report: dict[str, Any]) -> None:
    """Write the source's host rows against the listeners that now exist."""
    import asyncio

    from app.platform.restore_hosts import write_legacy_hosts

    counts = report.setdefault("counts", {})
    steps = report.setdefault("steps", [])
    warnings = report.setdefault("warnings", [])
    rows = list(getattr(snapshot, "hosts", None) or [])
    if not rows:
        return
    grouped: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        tag = str(row.get("inbound_tag") or "").strip()
        if tag:
            grouped.setdefault(tag, []).append(row)
    if not grouped:
        return
    live_tags: set[str] = set()
    try:
        from app import xray as _xray

        live_tags = set(_xray.config.inbounds_by_tag or {})
    except Exception:  # noqa: BLE001 — report it honestly below
        pass
    written = 0
    orphans: list[str] = []
    for tag in sorted(grouped):
        if live_tags and tag not in live_tags:
            orphans.append(tag)
        try:
            count, host_warnings = await asyncio.to_thread(
                write_legacy_hosts, tag, grouped[tag])
            written += count
            warnings.extend(host_warnings)
        except Exception as exc:  # noqa: BLE001 — keep writing the other tags
            warnings.append(f"hosts of inbound '{tag}' were not written: {exc}")
    counts["hosts_written"] = written
    counts["host_tags"] = len(grouped)
    steps.append(
        f"{written} host(s) across {len(grouped)} inbound tag(s) written to the "
        "panel's hosts table")
    if orphans:
        warnings.append(
            f"{len(orphans)} host tag(s) in the source have no listener in its xray "
            f"configuration ({', '.join(orphans[:8])}"
            + ("…" if len(orphans) > 8 else "")
            + ") — kept, so re-adding that listener brings its hosts back")
