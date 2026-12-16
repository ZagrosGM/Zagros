"""XHTTP (SplitHTTP) share-link query params.

One source of truth for turning a listener's ``xhttpSettings`` (or the
legacy catalog's flat copy of the same keys) into the URL query params a
client can consume.  Mirrors 3x-ui's ``buildXhttpExtra`` /
``applyXhttpExtraParams`` / ``applyPathAndHostParams`` verbatim — verified
against its golden fixtures:

* ``path`` / ``host`` / ``mode`` are top-level params (xray's
  ``SplitHTTPConfig.Build`` lets them override anything inside ``extra``);
* ``x_padding_bytes`` is the flat param sing-box-family clients read;
* ``extra`` is the compact JSON blob of every BIDIRECTIONAL field xray
  enforces on both ends (mode, padding + obfs, session/seq/uplink
  placement+keys, size ranges), minus xray-core's own defaults
  (``scMaxEachPostBytes=1000000`` / ``scMinPostsIntervalMs=30`` — the
  literal 30 is a known DPI fingerprint);
* server-only knobs (``noSSEHeader``, ``scMaxBufferedPosts``,
  ``scStreamUpServerSecs``, ``serverMaxHeaderBytes``) are never emitted —
  a client would not read them;
* legacy pre-#6258 session aliases (``sessionPlacement`` / ``sessionKey``)
  are lifted onto the renamed keys AND emitted alongside them so older
  clients keep working;
* a ``Host`` header never enters ``extra.headers`` — the top-level host
  param always wins.

Pure stdlib; no side effects.
"""
from __future__ import annotations

import json
from typing import Any, Mapping

#: values matching xray-core's own defaults are redundant on the wire
_CORE_DEFAULTS = {
    "scMaxEachPostBytes": "1000000",
    "scMinPostsIntervalMs": "30",
}
_STRING_FIELDS = (
    "uplinkHTTPMethod",
    "sessionIDPlacement", "sessionIDKey", "sessionIDTable", "sessionIDLength",
    "seqPlacement", "seqKey",
    "uplinkDataPlacement", "uplinkDataKey",
    "scMaxEachPostBytes", "scMinPostsIntervalMs",
)
_LEGACY_SESSION_ALIASES = (
    ("sessionPlacement", "sessionIDPlacement"),
    ("sessionKey", "sessionIDKey"),
)
_TRUTHY = (True, "true", "True", "1", 1)


def _is_truthy(value: Any) -> bool:
    return value in _TRUTHY


def _text(value: Any) -> str:
    if isinstance(value, bool) or value is None:
        return ""
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, (int, float)):
        return str(int(value))
    return ""


def build_xhttp_extra(xhttp: Mapping[str, Any] | None) -> dict[str, Any] | None:
    """The JSON blob for the URL's ``extra`` param (None when empty)."""
    if not xhttp:
        return None
    extra: dict[str, Any] = {}

    mode = _text(xhttp.get("mode"))
    if mode:
        extra["mode"] = mode

    xpb = _text(xhttp.get("xPaddingBytes"))
    if xpb:
        extra["xPaddingBytes"] = xpb
    if _is_truthy(xhttp.get("xPaddingObfsMode")):
        extra["xPaddingObfsMode"] = True
        for field in ("xPaddingKey", "xPaddingHeader",
                      "xPaddingPlacement", "xPaddingMethod"):
            value = _text(xhttp.get(field))
            if value:
                extra[field] = value

    for field in _STRING_FIELDS:
        value = _text(xhttp.get(field))
        if value and value != _CORE_DEFAULTS.get(field):
            extra[field] = value

    # legacy pre-#6258 keys lifted onto the renamed names, then both
    # spellings emitted so old and new clients read the same link
    for legacy, renamed in _LEGACY_SESSION_ALIASES:
        if renamed not in extra:
            value = _text(xhttp.get(legacy))
            if value:
                extra[renamed] = value
    if "sessionIDPlacement" in extra:
        extra["sessionPlacement"] = extra["sessionIDPlacement"]
    if "sessionIDKey" in extra:
        extra["sessionKey"] = extra["sessionIDKey"]

    chunk = xhttp.get("uplinkChunkSize")
    if isinstance(chunk, str) and chunk.strip():
        extra["uplinkChunkSize"] = chunk.strip()
    elif isinstance(chunk, (int, float)) and not isinstance(chunk, bool) and chunk:
        extra["uplinkChunkSize"] = int(chunk)

    if _is_truthy(xhttp.get("noGRPCHeader")):
        extra["noGRPCHeader"] = True

    for field in ("xmux", "downloadSettings"):
        value = xhttp.get(field)
        if isinstance(value, Mapping) and value:
            extra[field] = dict(value)

    headers = xhttp.get("headers")
    if isinstance(headers, Mapping) and headers:
        kept = {str(k): v for k, v in headers.items()
                if str(k).lower() != "host"}
        if kept:
            extra["headers"] = kept

    return extra or None


def apply_xhttp_params(xhttp: Mapping[str, Any] | None,
                       params: dict[str, Any]) -> None:
    """Write every XHTTP query param into ``params`` (mutated in place)."""
    if not xhttp:
        return
    path = xhttp.get("path")
    if isinstance(path, str) and path:
        params["path"] = path
    host = xhttp.get("host")
    if isinstance(host, (list, tuple)):
        host = host[0] if host else ""
    if isinstance(host, str) and host:
        params["host"] = host
    mode = xhttp.get("mode")
    if isinstance(mode, str):
        params["mode"] = mode
    xpb = _text(xhttp.get("xPaddingBytes"))
    if xpb:
        params["x_padding_bytes"] = xpb
    extra = build_xhttp_extra(xhttp)
    if extra:
        params["extra"] = json.dumps(
            extra, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
