"""Dynamic inbound-wizard blueprints — ONE source of truth for the
Core → Protocol → Transport → Security → fields flow.

History: the first wizard hardcoded a single fixed protocol list in
the dashboard, so switching cores changed nothing and asking for e.g. VLESS
over HTTPUpgrade was impossible. This module turns the matrix into data the
dashboard stepper renders directly, per core ID, honoring what each engine
actually supports.

The matrix is EMPIRICALLY PINNED: every offered
protocol × transport × security cell on xray/sing-box was rendered by the
real driver translator and validated against the real binary
(``xray run -test`` Xray 26.3.27, ``sing-box check`` 1.12.4):

* Xray: transports tcp/ws/httpupgrade/grpc/xhttp/mkcp — HTTP/2 and QUIC
  transports were REMOVED upstream ("migrated to XHTTP stream-one H2 & H3",
  old mKCP header/seed gone); REALITY only accepts VLESS/Trojan over
  RAW/XHTTP/gRPC; ss-2022 ciphers are refused here (legacy account material
  cannot be 2022 uPSKs — the sing-box core carries verified ss-2022).
* sing-box: no xhttp (Xray-only), no wireguard inbound (outbound-only in
  sing-box); shadowsocks has NO transport/tls sections at all; socks/mixed
  carry no TLS; naive REQUIRES TLS; generic quic transport requires TLS;
  2022-blake3-chacha20-poly1305 is Xray-only.

Anything not offered here still works through Advanced Mode (raw JSON), but
no matrix cell offered here may produce an unbootable config.

Shape consumed by the dashboard (JSON)::

    {
      "core_id": "singbox",
      "protocols": [{
        "id": "vless", "label": "VLESS", "default_port": 443,
        "transports": [{
          "id": "ws", "label": "WebSocket",
          "securities": [{
            "id": "tls", "label": "TLS",
            "fields": [FieldSpec, ...]
          }]
        }]
      }]
    }

FieldSpec: {key, label, type, required, default, options, placeholder, help,
            section, depends_on}
with type ∈ string|int|bool|select|multiselect|password|textarea|file.
``depends_on`` = {key: [allowed values]} — the field only applies (is shown
AND submitted) while every listed sibling holds one of the allowed values;
the dashboard drops dependent fields from the spec when the condition is not
met, so a hidden default can never contradict the visible choice.
Secrets are write-only (apply keeps the stored value when left blank).
"""
from __future__ import annotations

import secrets

from typing import Any

Field = dict[str, Any]
Security = dict[str, Any]
Transport = dict[str, Any]
Protocol = dict[str, Any]

# --------------------------------------------------------------------- #
# field libraries (reused across the matrix)
# --------------------------------------------------------------------- #

def _f(key: str, label: str, type_: str = "string", **kw: Any) -> Field:
    f: Field = {"key": key, "label": label, "type": type_}
    f.update({k: v for k, v in kw.items() if v is not None})
    return f


_FINGERPRINTS = ["chrome", "firefox", "safari", "ios", "android", "edge", "random", "randomized"]
_ALPN = ["h2", "http/1.1", "h2,http/1.1", "h3"]

WS_FIELDS = [_f("path", "WebSocket path", placeholder="/ws", default="/ws", section="transport"),
             _f("host", "Host header", placeholder="cdn.example.com", section="transport"),
             _f("headers", "extra headers (one 'Name: value' per line)", "textarea",
                placeholder="X-Forwarded-For: 1.2.3.4\nSec-WebSocket-Protocol: chat",
                section="headers",
                help="merged into the ws handshake; the Host field above always "
                     "wins over a pasted Host line")]
HUP_FIELDS = [_f("path", "HTTPUpgrade path", placeholder="/up", default="/up", section="transport"),
              _f("host", "Host header", placeholder="cdn.example.com", section="transport")]
GRPC_FIELDS = [_f("service_name", "gRPC service name", placeholder="grpc-service", required=True, section="transport"),
               _f("authority", "authority (optional)", section="transport")]
GRPC_XRAY_EXTRA = [_f("multi_mode", "multiMode (separate up/down streams)", "bool",
                      default=False, section="transport",
                      help="xray grpcSettings.multiMode")]
# RAW/TCP HTTP camouflage (xray tcpSettings.header.type =
# "http"): a real request/response pair Xray serves, NOT decoration. Every
# HTTP fact depends on header_type = http: the dashboard shows and submits
# them only for that choice, and the translator treats the schema defaults
# (GET / 200 / OK / no headers) as "not set" under header_type = none, so a
# plain RAW inbound never trips over values it never asked for.
_TCP_HTTP_ONLY = {"header_type": ["http"]}
XRAY_TCP_HTTP_FIELDS = [
    _f("header_type", "RAW/TCP header", "select", options=["none", "http"],
       default="none", section="transport",
       help="'http' makes the listener camouflage as an HTTP server "
            "(tcpSettings.header.type)"),
    _f("path", "camouflage request path(s)", placeholder="/", default="/",
       section="transport", depends_on=_TCP_HTTP_ONLY,
       help="comma separated, each starting with '/'"),
    _f("host", "camouflage Host header", placeholder="www.example.com",
       section="transport", depends_on=_TCP_HTTP_ONLY,
       help="added to the request headers (a pasted Host line wins)"),
    _f("http_method", "camouflage request method", placeholder="GET", default="GET",
       section="headers", depends_on=_TCP_HTTP_ONLY),
    _f("request_headers", "request headers (one 'Name: value' per line)", "textarea",
       placeholder="Accept: */*\nUser-Agent: curl/8.0", section="headers",
       depends_on=_TCP_HTTP_ONLY,
       help="the Host field (if set) is added"),
    _f("response_status", "response status code", "int", default=200, placeholder="200",
       section="headers", depends_on=_TCP_HTTP_ONLY),
    _f("response_reason", "response reason phrase", placeholder="OK", default="OK",
       section="headers", depends_on=_TCP_HTTP_ONLY),
    _f("response_headers", "response headers (one 'Name: value' per line)", "textarea",
       placeholder="Server: nginx\nContent-Type: text/html", section="headers",
       depends_on=_TCP_HTTP_ONLY),
]
# schema defaults of the dependent HTTP facts — what a spec carries when the
# operator never touched the camouflage fields (used by the xray translator
# to tell "left at default" from "explicitly asked for").
XRAY_TCP_HTTP_DEFAULTS = {
    f["key"]: f.get("default") for f in XRAY_TCP_HTTP_FIELDS if f.get("depends_on")
}
# sing-box http transport verb + header map (its V2Ray-transport http struct
# carries method/host/path/headers; method/headers were missing here)
SINGBOX_HTTP_EXTRA = [
    _f("http_method", "HTTP method", placeholder="GET", section="transport"),
    _f("headers", "extra headers (one 'Name: value' per line)", "textarea",
       placeholder="Accept: */*", section="headers"),
]
# sing-box TCP (raw) HTTP camouflage — the same wizard as xray's RAW/TCP
# header (v1.0.3): sing-box has no tcpSettings.header; its equivalent is
# the V2Ray ``http`` transport (plain HTTP/1.1 without TLS, HTTP/2 under
# TLS), which verifies host/path/method and echoes the headers back. The
# fields therefore mirror the xray request side one-to-one and the
# translator emits ``transport: {type: http, host, path, method, headers}``
# for header_type = http. There is NO response side in sing-box (status /
# reason / response headers are xray-only) — those are deliberately not
# offered here rather than accepted and dropped.
SINGBOX_TCP_HTTP_FIELDS = [
    _f("header_type", "RAW/TCP header", "select", options=["none", "http"],
       default="none", section="transport",
       help="'http' makes the listener camouflage as an HTTP server "
            "(sing-box http transport: HTTP/1.1 without TLS, HTTP/2 under "
            "TLS). Reachable from sing-box based clients (mihomo too, under "
            "TLS); Xray-core clients removed this transport upstream."),
    _f("path", "camouflage request path", placeholder="/", default="/",
       section="transport", depends_on=_TCP_HTTP_ONLY,
       help="one path starting with '/' (sing-box verifies it)"),
    _f("host", "camouflage Host header", placeholder="www.example.com",
       section="transport", depends_on=_TCP_HTTP_ONLY,
       help="sing-box verifies the Host of every request when set"),
    _f("http_method", "camouflage request method (verified)", placeholder="any",
       section="headers", depends_on=_TCP_HTTP_ONLY,
       help="leave empty to accept any verb. sing-box REFUSES every other "
            "method (HTTP 404) once one is set, share links cannot carry the "
            "verb and sing-box/xray clients send PUT by default — set it only "
            "when every client uses the panel's sing-box profile"),
    _f("request_headers", "request headers (one 'Name: value' per line)", "textarea",
       placeholder="Accept: */*\nUser-Agent: curl/8.0", section="headers",
       depends_on=_TCP_HTTP_ONLY,
       help="sent by the client and written back into the response"),
]
SINGBOX_TCP_HTTP_DEFAULTS = {
    f["key"]: f.get("default") for f in SINGBOX_TCP_HTTP_FIELDS if f.get("depends_on")
}
# XHTTP (SplitHTTP) — the full field set xray-core's SplitHTTPConfig accepts
# (verified against Xray 26.3.27 + 26.11.9 `run -test`: every key below maps
# 1:1 into streamSettings.xhttpSettings; visibility follows the upstream
# panel's XhttpForm so a field is offered only in the mode/placement where
# xray actually honors it). Ranges are kept as strings ("100-1000") because
# xray's Int32Range parses either a range string or a plain integer.
_XHTTP_MODE = {"mode": ["auto", "packet-up"]}
_XHTTP_STREAM_UP = {"mode": ["stream-up"]}
_XHTTP_PACKET_UP = {"mode": ["packet-up"]}
_XHTTP_OBFS = {"xPaddingObfsMode": ["true"]}
_XHTTP_SESSION_NON_PATH = {"sessionIDPlacement": ["header", "cookie", "query"]}
_XHTTP_SEQ_NON_PATH = {"seqPlacement": ["header", "cookie", "query"]}
_XHTTP_UPLINK_NON_BODY = {"uplinkDataPlacement": ["auto", "header", "cookie"]}
XHTTP_FIELDS = [
    _f("path", "XHTTP path", placeholder="/xh", default="/xh", section="transport"),
    _f("host", "Host header", placeholder="cdn.example.com", section="transport"),
    _f("mode", "mode", "select", options=["auto", "packet-up", "stream-up", "stream-one"],
       default="auto", section="transport"),
    _f("headers", "extra headers (one 'Name: value' per line)", "textarea",
       placeholder="X-Token: abc\nX-Forwarded-For: 1.2.3.4", section="headers",
       help="client-side HTTP headers for the xhttp requests (the Host field above "
            "always wins; a Host line here is refused)"),
    # --- upload shaping (auto / packet-up / stream-up) ---
    _f("scMaxEachPostBytes", "max upload size per POST (bytes or range)",
       placeholder="1000000", section="transport", depends_on=_XHTTP_MODE,
       help="scMaxEachPostBytes — default 1000000"),
    _f("scMaxBufferedPosts", "max buffered upload posts", "int", placeholder="30",
       section="transport", depends_on={"mode": ["auto", "packet-up", "stream-up"]},
       help="scMaxBufferedPosts — upstream default 30"),
    _f("scMinPostsIntervalMs", "min upload interval (ms or range)",
       placeholder="e.g. 50-150", section="transport", depends_on=_XHTTP_MODE,
       help="scMinPostsIntervalMs — upstream default 30"),
    _f("scStreamUpServerSecs", "stream-up server keep-alive (secs or range)",
       placeholder="20-80", section="transport", depends_on=_XHTTP_STREAM_UP),
    _f("serverMaxHeaderBytes", "max header bytes (server)", "int", placeholder="0 (default)",
       section="transport", help="serverMaxHeaderBytes — must be >= 0"),
    _f("xPaddingBytes", "padding bytes (range or int)", placeholder="100-1000",
       default="100-1000", section="transport",
       help="xPaddingBytes — a zero/negative range is refused by xray"),
    # --- padding obfuscation ---
    _f("xPaddingObfsMode", "padding obfuscation mode", "bool", default=False,
       section="advanced", help="xPaddingObfsMode"),
    _f("xPaddingKey", "padding key", placeholder="x_padding", section="advanced",
       depends_on=_XHTTP_OBFS),
    _f("xPaddingHeader", "padding header", placeholder="X-Padding", section="advanced",
       depends_on=_XHTTP_OBFS),
    _f("xPaddingPlacement", "padding placement", "select",
       options=["", "queryInHeader", "header", "cookie", "query"], default="",
       section="advanced", depends_on=_XHTTP_OBFS,
       help="default queryInHeader"),
    _f("xPaddingMethod", "padding method", "select",
       options=["", "repeat-x", "tokenish"], default="", section="advanced",
       depends_on=_XHTTP_OBFS, help="default repeat-x"),
    # --- session / sequence placement ---
    _f("sessionIDPlacement", "session ID placement", "select",
       options=["", "path", "header", "cookie", "query"], default="",
       section="advanced", help="default path (xray #6258 renamed it from sessionPlacement)"),
    _f("sessionIDKey", "session ID key", placeholder="x_session", section="advanced",
       depends_on=_XHTTP_SESSION_NON_PATH, help="default x_session / X-Session"),
    _f("sessionIDTable", "session ID table", placeholder="Base62", section="advanced",
       help="predefined name (ALPHABET, Alphabet, BASE36, Base62, HEX, alphabet, "
            "base36, hex, number) or a literal ASCII charset"),
    _f("sessionIDLength", "session ID length (range)", placeholder="8-16", section="advanced",
       help="sessionIDLength — only honored with sessionIDTable (e.g. 8-16)"),
    _f("seqPlacement", "sequence placement", "select",
       options=["", "path", "header", "cookie", "query"], default="",
       section="advanced", help="default path"),
    _f("seqKey", "sequence key", placeholder="x_seq", section="advanced",
       depends_on=_XHTTP_SEQ_NON_PATH, help="default x_seq / X-Seq"),
    _f("uplinkDataPlacement", "uplink data placement", "select",
       options=["", "auto", "body", "header", "cookie"], default="",
       section="advanced",
       help="default auto; header/cookie only in packet-up mode"),
    _f("uplinkDataKey", "uplink data key", placeholder="x_data", section="advanced",
       depends_on=_XHTTP_UPLINK_NON_BODY, help="default x_data / X-Data"),
    _f("uplinkChunkSize", "uplink chunk size (range or int)", placeholder="512-1024",
       section="advanced", depends_on=_XHTTP_UPLINK_NON_BODY),
    _f("uplinkHTTPMethod", "uplink HTTP method", "select",
       options=["", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "GET", "HEAD"],
       default="", section="advanced",
       help="default POST; GET/HEAD only in packet-up mode"),
    _f("noSSEHeader", "no SSE header", "bool", default=False, section="advanced"),
    _f("noGRPCHeader", "no gRPC header", "bool", default=False, section="advanced",
       depends_on={"mode": ["auto", "stream-up", "stream-one"]}),
    # --- XMUX connection multiplexing ---
    _f("xmux_maxConcurrency", "XMUX max concurrency (range)", placeholder="16-32",
       section="advanced", help="xmux.maxConcurrency — conflicts with maxConnections"),
    _f("xmux_maxConnections", "XMUX max connections (range)", placeholder="0",
       section="advanced", help="xmux.maxConnections — conflicts with maxConcurrency"),
    _f("xmux_cMaxReuseTimes", "XMUX max reuse times (range)", placeholder="0",
       section="advanced"),
    _f("xmux_hMaxRequestTimes", "XMUX max request times (range)", placeholder="600-900",
       section="advanced"),
    _f("xmux_hMaxReusableSecs", "XMUX max reusable secs (range)", placeholder="1800-3000",
       section="advanced"),
    _f("xmux_hKeepAlivePeriod", "XMUX keep-alive period (secs)", "int", placeholder="0",
       section="advanced"),
]
H2_FIELDS = [_f("path", "HTTP/2 path", placeholder="/h2", default="/h2", section="transport"),
             _f("host", "HTTP/2 host", placeholder="cdn.example.com", section="transport")]
MKCP_FIELDS = [_f("mtu", "MTU", "int", default=1350, placeholder="1350", section="transport"),
               _f("tti", "TTI (ms)", "int", default=50, placeholder="50", section="transport"),
               _f("congestion", "congestion control", "bool", default=False, section="transport",
                  help="Header/seed were removed upstream (migrated to finalmask); "
                       "this is the pure mKCP UDP transport.")]

SNI_FIELD = _f("sni", "SNI / certificate name", placeholder="panel.example.com", required=True, section="tls")
ALPN_FIELD = _f("alpn", "ALPN", "multiselect", options=_ALPN, default=["h2", "http/1.1"], section="tls")
TLS_UPLOAD_FIELDS = [
    _f("certificate", "certificate (PEM)", "file", section="certificate",
       help="Paste a PEM certificate, or leave blank and the panel generates a "
            "self-signed one — upload a real pair for production domains."),
    _f("certificate_key", "private key (PEM)", "file", section="certificate",
       help="Paste the matching PEM private key (never stored in the studio "
            "document — written 0600 into the core's cert dir)."),
    # Mode B(path): reference PEM files on the panel host —
    # validated with the same rules as pasted content, never copied, never
    # registered in the Certificates store.
    _f("certificate_path", "certificate file path (on this server)", section="certificate",
       placeholder="/etc/letsencrypt/live/example.com/fullchain.pem",
       help="used with the key path below — takes precedence over pasted content"),
    _f("certificate_key_path", "private key file path (on this server)", section="certificate",
       placeholder="/etc/letsencrypt/live/example.com/privkey.pem",
       help="must match the certificate file (validated before applying)"),
]
REALITY_FIELDS = [
    _f("sni", "camouflage target (dest/SNI)", placeholder="www.microsoft.com", required=True, section="reality",
       help="The server masquerades as this TLS site; it must be TLSv1.3 + h2 capable."),
    _f("fingerprint", "client fingerprint", "select", options=_FINGERPRINTS, default="chrome", section="reality"),
    _f("public_key", "Reality public key (blank = auto-generated with the inbound)", section="reality"),
]
FLOW_FIELD = _f("flow", "flow", "select",
                options=["xtls-rprx-vision"], required=False, section="advanced",
                help="recommended for VLESS + TCP + TLS/REALITY")

# VLESS-native encryption (xray `vlessenc` / ML-KEM-768) — the inbound holds a
# PRIVATE "decryption" key, every client receives the matching PUBLIC
# "encryption" string (derived, never typed twice). Values are validated by
# app.studio.vlessenc against the real binary's grammar (verified on xray
# 26.11.9/26.3.27):
#   decryption: mlkem768x25519plus.<native|xorpub|random>.<600s|A-Bs>.<key>
#   encryption: mlkem768x25519plus.<native|xorpub|random>.0rtt.<pubkey>
# "none" (the default) means encryption is off. The inbound's settings may
# carry the client "encryption" mirror too (3x-ui stores it there and strips
# it before handing the config to xray — the binary refuses a per-client
# "encryption" inside an inbound: `"encryption" should not be in inbound
# settings`).
VLESS_DECRYPTION_FIELD = _f(
    "decryption", "VLESS decryption (server key)", section="advanced",
    default="none", placeholder="none — or mlkem768x25519plus.native.600s.<key>",
    help="VLESS-native encryption, server side: 'none' disables it. Use the "
         "generate button (x25519 / mlkem768): the matching client 'encryption' "
         "key is derived automatically.")
VLESS_ENCRYPTION_FIELD = _f(
    "encryption", "VLESS client encryption (derived mirror)", section="advanced",
    placeholder="mlkem768x25519plus.native.0rtt.<pubkey>",
    help="what clients put in their 'encryption' field — derived from the "
         "decryption key; blank / none = disabled")
TESTSEED_FIELD = _f(
    "testseed", "vision testseed (4 positive ints, comma separated)", section="advanced",
    placeholder="900,500,900,256",
    help="only for clients using the xtls-rprx-vision flow over TCP + "
         "TLS/REALITY; xray's built-in default is 900,500,900,256")
VLESS_ENCRYPTION_FIELDS = [VLESS_DECRYPTION_FIELD, VLESS_ENCRYPTION_FIELD]


def _xray_vless_transports() -> list[Transport]:
    """The xray VLESS matrix = the shared matrix + the VLESS-only fields.

    * every cell gains decryption/encryption (VLESS-native encryption works
      on any transport; 3x-ui's rule only excludes xdrive, which xray has
      no codec for anyway);
    * every cell gains the inbound-level `flow` (REALITY already carried it);
    * `testseed` only exists on TCP + TLS/REALITY (3x-ui renders it exactly
      there — the wizard CANNOT express "transport=+AND+security" through
      depends_on, so the cell matrix itself is the gate)."""
    transports = _xray_transports(reality=True)
    for t in transports:
        for s in t["securities"]:
            keys = {f["key"] for f in s["fields"]}
            extra: list[Field] = [
                f for f in VLESS_ENCRYPTION_FIELDS if f["key"] not in keys
            ]
            if "flow" not in keys:
                extra.append(FLOW_FIELD)
            if t["id"] == "tcp" and s["id"] in ("tls", "reality"):
                extra.append(TESTSEED_FIELD)
            if extra:
                s["fields"] = [*s["fields"], *extra]
    return transports


def _ss_field(*, allow_2022: bool) -> Field:
    options = ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
               "xchacha20-ietf-poly1305"]
    if allow_2022:
        options = ["2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", *options]
    return _f("method", "cipher", "select", required=True, options=options,
              default=options[0], section="general")


def _sec(id_: str, label: str, fields: list[Field]) -> Security:
    return {"id": id_, "label": label, "fields": fields}


def _tr(id_: str, label: str, securities: list[Security]) -> Transport:
    return {"id": id_, "label": label, "securities": securities}


def _proto(
    id_: str, label: str, default_port: int, transports: list[Transport],
    *, fixed_port: bool = False, availability: str = "supported",
    reason: str | None = None, security_class: str | None = None,
) -> Protocol:
    return {
        "id": id_, "label": label, "default_port": default_port,
        "fixed_port": fixed_port, "transports": transports,
        "availability": availability, "reason": reason,
        "security_class": security_class,
    }


def _none(extra: list[Field] | None = None) -> Security:
    return _sec("none", "None", list(extra or []))


def _tls(extra: list[Field] | None = None) -> Security:
    return _sec("tls", "TLS", [SNI_FIELD, ALPN_FIELD, *TLS_UPLOAD_FIELDS, *(extra or [])])


def _reality() -> Security:
    return _sec("reality", "REALITY", [*REALITY_FIELDS, FLOW_FIELD])


# --------------------------------------------------------------------- #
# transport builders per engine (the verified matrices)
# --------------------------------------------------------------------- #

def _xray_transports(*, reality: bool, tls_only: bool = False,
                     none_too: bool = True) -> list[Transport]:
    """Verified Xray matrix: REALITY only on RAW/XHTTP/gRPC."""
    out: list[Transport] = []
    for tid, label, fields in (
        ("tcp", "TCP (raw)", XRAY_TCP_HTTP_FIELDS),
        ("ws", "WebSocket", None),
        ("httpupgrade", "HTTPUpgrade", None),
        ("grpc", "gRPC", GRPC_XRAY_EXTRA),
        ("xhttp", "XHTTP", None),
        ("mkcp", "mKCP (UDP)", MKCP_FIELDS),
    ):
        secs: list[Security] = []
        if reality and tid in ("tcp", "xhttp", "grpc"):
            secs.append(_reality())
        if tls_only:
            secs.append(_tls())
        elif none_too:
            secs += [_tls(), _none()]
        else:
            secs.append(_none())
        if fields:
            for s in secs:
                s["fields"] = [*fields, *s["fields"]]
        out.append(_tr(tid, label, secs))
    return out


def _singbox_proxy_transports(*, reality: bool, none_too: bool = True) -> list[Transport]:
    """Verified sing-box matrix (vless/vmess/trojan): quic only under TLS/REALITY.
    TCP (raw) carries the same HTTP-camouflage wizard as xray (v1.0.3)."""
    out: list[Transport] = []
    for tid, label, extra in (
        ("tcp", "TCP (raw)", SINGBOX_TCP_HTTP_FIELDS),
        ("ws", "WebSocket", None),
        ("httpupgrade", "HTTPUpgrade", None),
        ("grpc", "gRPC", None),
        ("http", "HTTP/2", SINGBOX_HTTP_EXTRA),
    ):
        if reality:
            secs = [_reality(), _tls()] + ([_none()] if none_too else [])
        else:
            secs = [_tls()] + ([_none()] if none_too else [])
        if extra:
            for s in secs:
                s["fields"] = [*extra, *s["fields"]]
        out.append(_tr(tid, label, secs))
    # generic quic transport exists but REFUSES to boot without TLS
    secs_q = [_tls()] + ([_reality()] if reality else [])
    out.append(_tr("quic", "QUIC", secs_q))
    return out


# --------------------------------------------------------------------- #
# xray (Xray-core)
# --------------------------------------------------------------------- #

def _xray_blueprint() -> list[Protocol]:
    return [
        _proto("vless", "VLESS", 443, _xray_vless_transports()),
        _proto("vmess", "VMess", 8443, _xray_transports(reality=False)),
        _proto("trojan", "Trojan", 8443,
               [t for t in _xray_transports(reality=True, tls_only=True)]),
        _proto("shadowsocks", "Shadowsocks", 8388,
               [_tr(t["id"], t["label"],
                    [_tls([*(MKCP_FIELDS if t["id"] == "mkcp" else []),
                           _ss_field(allow_2022=False)]),
                     _none([*(MKCP_FIELDS if t["id"] == "mkcp" else []),
                            _ss_field(allow_2022=False)])])
                for t in _xray_transports(reality=False)]),
        _proto("socks", "SOCKS5 proxy", 1080, [
            _tr("tcp", "TCP (local proxy)", [
                _tls(), _none([
                    _f("auth", "authentication", "select",
                       options=["noauth", "password"], default="noauth"),
                    _f("username", "username (when password auth)"),
                    _f("password", "password (when password auth)", "password"),
                ]),
            ]),
        ]),
        _proto("http", "HTTP proxy", 8080, [
            _tr("tcp", "TCP (local proxy)", [
                _tls(), _none([
                    _f("username", "username (optional)"),
                    _f("password", "password (optional)", "password"),
                ]),
            ]),
        ]),
        _proto("dokodemo-door", "Dokodemo (port-forward · DNS relay)", 8053, [
            _tr("tcp", "TCP+UDP forward", [
                _tls(), _none([
                    _f("address", "target address", placeholder="1.1.1.1",
                       required=True,
                       help="For a DNS relay use a resolver IP with target port 53."),
                    _f("target_port", "target port", "int", default=53, required=True),
                ]),
            ]),
        ]),
    ]


# --------------------------------------------------------------------- #
# sing-box
# --------------------------------------------------------------------- #

def _proxy_user_fields(*, required: bool) -> list[Field]:
    """Wizard-level proxy credential pair. Real users are PANEL accounts
    assigned through core access (v1.0.3: every sing-box protocol accepts
    them); this pair is only a bootstrap identity for a listener nobody is
    assigned to yet — hence never required anymore (``required`` kept for
    the blueprint contract; ``True`` only tightens the label)."""
    hint = ("bootstrap identity while no panel user is assigned; assigned "
            "users authenticate with their own credentials")
    return [
        _f("username", "username (optional)", help=hint),
        _f("password", "password (optional)", "password", help=hint),
    ]


def _hy2_fields() -> list[Field]:
    return [
        _f("up_mbps", "up (Mbps)", "int", placeholder="0 = unlimited"),
        _f("down_mbps", "down (Mbps)", "int", placeholder="0 = unlimited"),
        _f("obfs", "obfs password", "password",
           help="salamander obfuscation; blank = disabled/unchanged"),
        _f("masquerade", "masquerade URL", placeholder="https://www.bing.com",
           help="non-hysteria traffic is answered like this site"),
    ]


def _hy2_protocol() -> Protocol:
    return _proto("hysteria2", "Hysteria 2", 4430, [
        _tr("quic", "QUIC (UDP)", [_tls(_hy2_fields())]),
    ])


def _tuic_protocol() -> Protocol:
    return _proto("tuic", "TUIC v5", 5443, [
        _tr("quic", "QUIC (UDP)", [_tls([
            _f("congestion_control", "congestion control", "select",
               options=["bbr", "cubic", "new_reno"], default="bbr"),
            _f("zero_rtt", "0-RTT handshake", "bool", default=False),
        ])]),
    ])


def _singbox_blueprint() -> list[Protocol]:
    return [
        _proto("vless", "VLESS", 443, _singbox_proxy_transports(reality=True)),
        _proto("vmess", "VMess", 8443, _singbox_proxy_transports(reality=False)),
        _proto("trojan", "Trojan", 8443,
               _singbox_proxy_transports(reality=True, none_too=False)),
        _proto("shadowsocks", "Shadowsocks", 8388, [
            _tr("tcp", "TCP+UDP (in-protocol)", [_none([_ss_field(allow_2022=True)])]),
        ]),
        _proto("socks", "SOCKS5 proxy", 1080, [
            _tr("tcp", "TCP (local proxy)", [_none(_proxy_user_fields(required=False))]),
        ]),
        _proto("http", "HTTP proxy", 8080, [
            _tr("tcp", "TCP (local proxy)", [
                _tls(_proxy_user_fields(required=False)),
                _none(_proxy_user_fields(required=False)),
            ]),
        ]),
        _proto("mixed", "Mixed (SOCKS+HTTP)", 1081, [
            _tr("tcp", "TCP (local proxy)", [_none(_proxy_user_fields(required=False))]),
        ]),
        _proto("naive", "NaiveProxy", 8446, [
            _tr("quic", "HTTPS/2 (implicit)", [_tls(_proxy_user_fields(required=False))]),
        ]),
        _proto("anytls", "AnyTLS", 8447, [
            _tr("tcp", "TCP", [_tls([
                _f("password", "listener password", "password", required=True,
                   help="keeps the listener bound while no panel user is "
                        "assigned (sing-box refuses an anytls inbound without "
                        "users); assigned users get their own passwords"),
                _f("padding_scheme", "padding scheme", "textarea",
                   placeholder="stop=8\n0=30-30\n1=100-400",
                   help="one per line, AnyTLS padding grammar (optional)"),
            ])]),
        ]),
        _hy2_protocol(),
        _tuic_protocol(),
    ]


# --------------------------------------------------------------------- #
# OS-level engines (single-listener studio contracts)
# --------------------------------------------------------------------- #

def _wireguard_blueprint() -> list[Protocol]:
    return [_proto("wireguard", "WireGuard", 51820, [
        _tr("udp", "UDP", [_none([
            _f("listen", "listen address", placeholder="0.0.0.0", default="0.0.0.0"),
            _f("mtu", "MTU (blank = kernel default)", "int", placeholder="1420"),
            _f("dns", "DNS servers (comma separated)", default="1.1.1.1",
               placeholder="1.1.1.1, 9.9.9.9"),
            _f("address", "tunnel subnet (Address)", default="10.66.66.0/24",
               placeholder="10.66.66.0/24", required=True),
            _f("endpoint", "public endpoint host", placeholder="vpn.example.com",
               help="written into delivered client configs (.conf / QR)"),
            _f("allowed_ips", "peer AllowedIPs default", default="0.0.0.0/0, ::/0",
               help="routed subnets on the client side"),
            _f("persistent_keepalive", "PersistentKeepalive (s)", "int", default=25),
            _f("preshared_keys", "per-peer preshared keys", "bool", default=True,
               help="recommended (post-quantum safety layer)"),
            _f("private_key", "server private key (blank = keep current)", "password",
               help="paste a base64 wireguard key ONLY to replace the server key; "
                    "the public key is derived and shown after applying"),
            _f("public_key", "server public key (derived — read only)", "string",
               help="filled automatically; clients authenticate the server with it"),
        ])]),
    ])]


def _openvpn_blueprint() -> list[Protocol]:
    return [_proto("ovpn", "OpenVPN", 1194, [
        _tr("udp", "UDP", [_none([
            _f("topology", "topology", "select",
               options=["subnet", "net30", "p2p"], default="subnet"),
            _f("subnet", "tunnel subnet (IPv4 network)", default="10.8.0.0",
               help="each inbound needs its OWN subnet (client routing)"),
            _f("netmask", "tunnel netmask", default="255.255.255.0"),
            _f("cipher", "data cipher", "select",
               options=["AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"],
               default="AES-256-GCM"),
            _f("cipher_fallback", "fallback cipher", "select",
               options=["AES-128-GCM", "AES-256-GCM", "CHACHA20-POLY1305"],
               default="AES-128-GCM"),
            _f("auth", "HMAC auth digest (blank = omit)", "select",
               options=["", "SHA256", "SHA384", "SHA512"], default="",
               help="ignored by AEAD data ciphers; only set for legacy CBC setups"),
            _f("compression", "compression", "select",
               options=["", "lz4-v2", "lzo"], default="",
               help="off is safest (VORACLE); enable only when you know why"),
            _f("dns", "pushed DNS servers (comma separated)",
               default="1.1.1.1, 8.8.8.8"),
            _f("redirect_gateway", "redirect default gateway", "bool", default=True),
            _f("auth_mode", "authentication", "select",
               options=["management", "static"], default="management",
               help="management = per-user panel credentials · static = one shared "
                    "username/password pair"),
            _f("username", "static username (auth=static)"),
            _f("password", "static password (auth=static)", "password"),
            _f("ca_certificate", "CA certificate (PEM, optional)", "file",
               help="bring-your-own PKI: replaces the panel-generated CA"),
            _f("certificate", "server certificate (PEM, optional)", "file",
               help="must match the uploaded private key (validated)"),
            _f("certificate_key", "server private key (PEM, optional)", "file"),
            _f("extra_directives", "extra server.conf directives", "textarea",
               placeholder="max-clients 512\nsndbuf 393216",
               help="advanced, appended verbatim — one directive per line"),
        ])]),
        _tr("tcp", "TCP", [_none([
            _f("topology", "topology", "select",
               options=["subnet", "net30", "p2p"], default="subnet"),
            _f("subnet", "tunnel subnet (IPv4 network)", default="10.9.0.0",
               help="each inbound needs its OWN subnet (client routing)"),
            _f("netmask", "tunnel netmask", default="255.255.255.0"),
            _f("cipher", "data cipher", "select",
               options=["AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"],
               default="AES-256-GCM"),
            _f("cipher_fallback", "fallback cipher", "select",
               options=["AES-128-GCM", "AES-256-GCM", "CHACHA20-POLY1305"],
               default="AES-128-GCM"),
            _f("auth", "HMAC auth digest (blank = omit)", "select",
               options=["", "SHA256", "SHA384", "SHA512"], default=""),
            _f("compression", "compression", "select",
               options=["", "lz4-v2", "lzo"], default=""),
            _f("dns", "pushed DNS servers (comma separated)",
               default="1.1.1.1, 8.8.8.8"),
            _f("redirect_gateway", "redirect default gateway", "bool", default=True),
            _f("auth_mode", "authentication", "select",
               options=["management", "static"], default="management"),
            _f("username", "static username (auth=static)"),
            _f("password", "static password (auth=static)", "password"),
            _f("ca_certificate", "CA certificate (PEM, optional)", "file"),
            _f("certificate", "server certificate (PEM, optional)", "file"),
            _f("certificate_key", "server private key (PEM, optional)", "file"),
            _f("extra_directives", "extra server.conf directives", "textarea",
               placeholder="max-clients 512"),
        ])]),
    ])]


def _ssh_blueprint() -> list[Protocol]:
    return [_proto("ssh", "SSH tunnel", 2022, [
        _tr("tcp", "TCP", [_none([
            _f("authentication", "authentication", "select",
               options=["both", "password", "publickey"], default="both",
               help="never lets you disable BOTH — the panel refuses an sshd "
                    "nobody could log into"),
            _f("password", "default account password (blank = keep)", "password",
               help="used for panel users provisioned without an own password"),
            _f("public_key", "default account public key (blank = keep)", "file",
               help="ssh-ed25519/ssh-rsa/… — installed for every tunnel account "
                    "via a panel-owned AuthorizedKeysFile"),
            _f("shell", "login shell", "select",
               options=["/bin/bash", "/bin/sh", "/bin/zsh", "/usr/sbin/nologin"],
               default="/bin/bash"),
            _f("sftp", "SFTP subsystem", "bool", default=True),
            _f("max_sessions", "max sessions per connection", "int", default=10),
            _f("banner", "login banner text (blank = keep)", "textarea",
               placeholder="Welcome to this server"),
        ])]),
    ])]


def _pptp_blueprint() -> list[Protocol]:
    """Independent ACCEL-PPP provider; never a SoftEther transport."""
    return [_proto(
        "pptp", "PPTP — Legacy / Insecure", 1723,
        [_tr("tcp", "TCP/1723 control + GRE/47 carrier", [_none([
            _f("subnet", "IPv4 client subnet", required=True,
               default="10.77.0.0/24", section="general",
               help="private IPv4 /24 through /29; must not overlap a live route"),
            _f("dns", "IPv4 DNS servers", default="1.1.1.1, 8.8.8.8",
               section="general"),
            _f("authentication", "authentication", "select",
               options=["MS-CHAPv2"], default="MS-CHAPv2", required=True,
               section="general"),
            _f("encryption", "encryption", "select", options=["MPPE128"],
               default="MPPE128", required=True, section="general"),
            _f("network", "network", "select", options=["IPv4"],
               default="IPv4", required=True, section="general"),
            _f("ipv6", "IPv6 (unsupported)", "bool", default=False,
               section="general", help="must remain off"),
            _f("legacy_risk_ack",
               "I accept that PPTP is Legacy / Insecure", "bool",
               default=False, required=True, section="general"),
            _f("internet_exposure_ack",
               "I explicitly allow Internet exposure on TCP/1723 and GRE/47",
               "bool", default=False, required=True, section="general"),
            _f("security_class", "security class", "select",
               options=["legacy_insecure"], default="legacy_insecure",
               required=True, section="general"),
        ])])], fixed_port=True, security_class="legacy_insecure",
        reason=(
            "Legacy/insecure protocol with known MS-CHAPv2 weaknesses. "
            "Use only for clients that cannot use a modern VPN."
        ),
    )]


def _softether_blueprint() -> list[Protocol]:
    """Capabilities of the supported SoftEther **stable** server line.

    Each selectable cell maps to a real vpncmd operation. PPTP is absent here:
    its unsupported SoftEther state remains in the runtime capability matrix,
    while the independent ``pptp`` provider owns its separate wizard. EtherIP is
    absent from the simple wizard because enabling the server bit alone is insufficient:
    every router needs an EtherIpClientAdd identity mapping. It remains an
    Advanced/runtime capability, not a fake one-click inbound.
    """
    # SoftEther recommends at most nine characters for broad built-in L2TP
    # client compatibility. Choice is CSPRNG-backed; ~53 bits from this
    # unambiguous 64-symbol alphabet, visible/copyable/editable in the UI.
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-_"
    # f-softpsk-1: the L2TP/IPsec PSK is shared by every L2TP user and sits
    # inside each subscription link — offline guessing once an IKE exchange
    # is captured is the threat model, so 9 random characters is not enough.
    # 24+ alphanumeric (~143 bits) per the installer report's floor.
    psk = "".join(secrets.choice(alphabet) for _ in range(24))
    return [
        _proto("softether", "Native SoftEther VPN", 5555, [
            _tr("tcp", "SoftEther VPN over HTTPS/TCP", [_none()]),
        ]),
        _proto("l2tp", "L2TP/IPsec", 1701, [
            _tr("udp", "UDP 500/4500/1701", [_none([
                _f("ipsec_psk", "IPsec pre-shared key", required=True,
                   default=psk, section="general",
                   help="secure random 24-character default; visible, copyable and editable"),
            ])]),
        ], fixed_port=True),
        _proto("l2tp_raw", "L2TP RAW (no IPsec)", 1701, [
            _tr("udp", "UDP 1701 (unencrypted)", [_none()]),
        ], fixed_port=True),
        _proto("sstp", "Microsoft SSTP compatibility", 443, [
            # SoftEther owns its server certificate. Generic Xray-style PEM
            # upload fields would be a lie here; certificate management is a
            # separate SoftEther server-certificate operation.
            _tr("tcp", "HTTPS/TCP 443", [_none()]),
        ], fixed_port=True),
        _proto("ovpn", "OpenVPN compatibility", 1194, [
            _tr("udp", "UDP", [_none()]),
        ]),
    ]


def _mtproto_blueprint() -> list[Protocol]:
    """MTProto proxy (vendored daemon). One TCP port serves every client
    mode at once — classic DD-plane, secure (RANDOM padding) and fake-TLS
    (secret<hex> / ee… links) are selected by the CLIENT's secret format,
    not by server config — so the wizard has exactly one transport and no
    security cells. Per-user ad tags ride the account, not the inbound."""
    return [_proto(
        "mtproto", "MTProto proxy (Telegram)", 8585,
        [_tr("tcp", "TCP — classic + secure + fake-TLS on the same port", [
            _none([
                _f("mode_classic", "Classic Mode (plain 32-hex secret)", "bool",
                   default=True, section="general",
                   help="serves the raw-secret client handshake"),
                _f("mode_secure", "Secure Mode (dd)", "bool",
                   default=True, section="general",
                   help="padded dd-prefixed secrets — beats DPI that classifies the classic header"),
                _f("mode_faketls", "FakeTLS Mode (ee)", "bool",
                   default=True, section="general",
                   help="secrets masked as TLS ClientHello towards censors"),
                _f("faketls_domain", "FakeTLS Domain", "string",
                   default="www.google.com", section="general",
                   placeholder="www.google.com",
                   help="SNI domain the fake-TLS handshake mimics — must be a real, "
                        "unblocked domain; core-wide (one daemon serves every port)"),
            ]),
        ])],
        reason=None,
    )]


# --------------------------------------------------------------------- #
# registry — keyed by the CORES' canonical ids (their `metadata.id`),
# with accepted aliases. Field-reported bug: this used
# to key the sing-box blueprint on "singbox" while the real core id (and
# the dashboard URL) is "sing-box" — every wizard-schema fetch for the
# panel's primary core 404'd with "the wizard blueprint could not be
# loaded". Ids now resolve through one canonical map.
# --------------------------------------------------------------------- #

_BLUEPRINTS = {
    "xray": _xray_blueprint,
    "sing-box": _singbox_blueprint,
    "wireguard": _wireguard_blueprint,
    "openvpn": _openvpn_blueprint,
    "ssh": _ssh_blueprint,
    "softether": _softether_blueprint,
    "pptp": _pptp_blueprint,
    "mtproto": _mtproto_blueprint,
}

_ALIASES = {
    "singbox": "sing-box",
}


def wizard_supported(core_id: str) -> bool:
    """True when an inbound-wizard blueprint exists for this core id."""
    cid = _ALIASES.get(core_id.lower(), core_id.lower())
    return cid in _BLUEPRINTS


def blueprint_for(core_id: str) -> dict[str, Any]:
    """The wizard blueprint for one core, built dynamically per call
    (never a cached static blob); KeyError on a genuinely wizardless engine.
    The returned ``core_id`` is always the canonical id."""
    cid = _ALIASES.get(core_id.lower(), core_id.lower())
    builder = _BLUEPRINTS.get(cid)
    if builder is None:
        raise KeyError(core_id)
    protocols = builder()
    # transport field libraries ride along every security of that transport
    for p in protocols:
        for t in p["transports"]:
            extra = _TRANSPORT_FIELDS.get(t["id"])
            if not extra:
                continue
            for s in t["securities"]:
                keys = {f["key"] for f in s["fields"]}
                merged = [f for f in extra if f["key"] not in keys]
                s["fields"] = [*merged, *s["fields"]]
    return {"core_id": cid, "protocols": protocols}


# transport/security specific field attachments (applied at merge time)
_TRANSPORT_FIELDS: dict[str, list[Field]] = {
    "ws": WS_FIELDS,
    "httpupgrade": HUP_FIELDS,
    "grpc": GRPC_FIELDS,
    "xhttp": XHTTP_FIELDS,
    "http": H2_FIELDS,
    "h2": H2_FIELDS,
}
