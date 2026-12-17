"""Write an imported panel's HOSTS into the legacy ``hosts`` table.

A host row is not decoration: it is the entry point the subscription generator
puts in front of a listener (CDN address, real port, path, SNI, ALPN, TLS mode).
A restore that imports users and inbounds but leaves ``hosts`` empty hands every
client a link pointing at ``{SERVER_IP}`` on the inbound's raw port — which is
exactly the "restored, but nothing connects" report.

Why the editor API and not the ORM directly: ``crud.update_hosts`` is the one
code path that also keeps the ``inbounds`` FK row in place and refreshes the
relationship, so the panel's host editor and the xray delivery cache see the
same rows immediately. ``add_default_host`` must never be used here — it
invents a host the source never had.

Two honesty rules:

* enum-valued columns (``security``, ``alpn``, ``fingerprint``) are normalised
  to the values this panel can store; Marzban spelled some of them differently
  (``none`` for an empty ALPN, ``chrome`` fingerprints, …) and one unparsable
  row must not take the whole tag down;
* a column this panel cannot represent is REPORTED, never silently dropped.
"""
from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger(__name__)

#: Marzban's ALPN spellings → the keys ``ProxyHostALPN`` knows.
_ALPN_ALIASES: tuple[str, ...] = (
    "h3", "h2", "http/1.1", "h3,h2,http/1.1", "h3,h2", "h2,http/1.1",
)
_EMPTY_ALPN = {"", "none", "null"}
_SECURITY_VALUES = {"inbound_default", "none", "tls"}
_FINGERPRINTS = {
    "none", "chrome", "firefox", "safari", "ios", "android", "edge", "360",
    "qq", "random", "randomized",
}
#: Columns Zagros keeps on the legacy host row but the platform ``core_hosts``
#: mirror has no place for. They ARE carried (the xray delivery path reads the
#: legacy table); the report says so instead of pretending nothing was skipped.
MIRRORLESS_COLUMNS: tuple[str, ...] = (
    "mux_enable", "fragment_setting", "random_user_agent", "noise_setting",
    "use_sni_as_host",
)


def _norm_security(raw: Any) -> str:
    value = str(raw or "").strip().lower()
    return value if value in _SECURITY_VALUES else "inbound_default"


#: ``ProxyHostALPN``/``ProxyHostFingerprint`` are enum-by-VALUE: "none" is
#: spelled ``""`` in the column. Handing pydantic the NAME was the reason every
#: imported host row failed validation with two errors (alpn + fingerprint).
_EMPTY_ENUM = ""


def _norm_alpn(raw: Any) -> str:
    value = str(raw or "").strip().lower()
    if value in _EMPTY_ALPN:
        return _EMPTY_ENUM
    return value if value in _ALPN_ALIASES else _EMPTY_ENUM


def _norm_fingerprint(raw: Any) -> str:
    value = str(raw or "").strip().lower()
    if value in _EMPTY_ALPN:
        return _EMPTY_ENUM
    return value if value in _FINGERPRINTS else _EMPTY_ENUM


def _text(raw: Any, limit: int) -> str | None:
    if raw in (None, ""):
        return None
    text = str(raw).strip()
    return text[:limit] or None


def build_host_models(tag: str, rows: list[dict[str, Any]],
                      warnings: list[str] | None = None):
    """Source host rows → ``ProxyHostModify`` entries (order preserved)."""
    from app.models.proxy import ProxyHost as ProxyHostModify

    models = []
    seen_mirrorless: list[str] = []
    for row in rows or []:
        data: dict[str, Any] = {
            "remark": (str(row.get("remark") or tag))[:256] or tag,
            "address": (str(row.get("address") or "{SERVER_IP}"))[:256],
            "port": row.get("port"),
            "sni": _text(row.get("sni"), 1000),
            "host": _text(row.get("host"), 1000),
            "path": _text(row.get("path"), 256),
            "security": _norm_security(row.get("security")),
            "alpn": _norm_alpn(row.get("alpn")),
            "fingerprint": _norm_fingerprint(row.get("fingerprint")),
            "allowinsecure": bool(row.get("allowinsecure")),
            "is_disabled": bool(row.get("is_disabled")),
            "mux_enable": bool(row.get("mux_enable")),
            "random_user_agent": bool(row.get("random_user_agent")),
            "use_sni_as_host": bool(row.get("use_sni_as_host")),
            "fragment_setting": _text(row.get("fragment_setting"), 100),
            "noise_setting": _text(row.get("noise_setting"), 2000),
        }
        for column in MIRRORLESS_COLUMNS:
            value = row.get(column)
            if value not in (None, "", 0, False):
                seen_mirrorless.append(column)
        try:
            models.append(ProxyHostModify(**data))
        except Exception as exc:  # noqa: BLE001 — one bad row must not kill the tag
            logger.warning("restore: host row for %s dropped (%s): %s", tag, exc, data)
            if warnings is not None:
                warnings.append(
                    f"inbound '{tag}': one host entry could not be stored "
                    f"({str(exc).splitlines()[0][:160]}) — the others were kept")
    if warnings is not None and models and seen_mirrorless:
        dropped_columns = sorted(set(seen_mirrorless))
        warnings.append(
            f"inbound '{tag}': host options {', '.join(dropped_columns)} are kept "
            "in the panel's hosts table only — the platform host mirror has no "
            "column for them")
    return models


def write_legacy_hosts(tag: str, rows: list[dict[str, Any]],
                       session_factory=None) -> tuple[int, list[str]]:
    """Replace *tag*'s host rows with the imported ones (idempotent)."""
    from app.db import GetDB, crud

    warnings: list[str] = []
    models = build_host_models(tag, rows, warnings)
    if not models:
        return 0, warnings
    with (session_factory or GetDB)() as db:
        crud.update_hosts(db, tag, models)
    try:
        from app import xray as _xray

        _xray.hosts.update()
    except Exception:  # noqa: BLE001 — rows are persisted; cache refreshes on reload
        pass
    return len(models), warnings
