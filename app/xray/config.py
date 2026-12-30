from __future__ import annotations

import json
from collections import defaultdict
from copy import deepcopy
from pathlib import PosixPath
from typing import Union

import commentjson
from sqlalchemy import cast, func, String

from app.cores.shadowsocks import (
    ensure_ss2022_multi_user,
    is_ss2022_method,
    ss2022_user_client,
    validate_ss2022_server_key,
)
from app.db import GetDB
from app.db import models as db_models
from app.models.proxy import ProxyTypes
from app.models.user import UserStatus
from app.utils.crypto import get_cert_SANs
from config import DEBUG, XRAY_EXCLUDE_INBOUND_TAGS, XRAY_FALLBACKS_INBOUND_TAG


def merge_dicts(a, b):  # B will override A dictionary key and values
    for key, value in b.items():
        if isinstance(value, dict) and key in a and isinstance(a[key], dict):
            merge_dicts(a[key], value)  # Recursively merge nested dictionaries
        else:
            a[key] = value
    return a


class XRayConfig(dict):
    def __init__(self,
                 config: Union[dict, str, PosixPath] = {},
                 api_host: str = "127.0.0.1",
                 api_port: int = 8080):
        if isinstance(config, str):
            try:
                # considering string as json
                config = commentjson.loads(config)
            except (json.JSONDecodeError, ValueError):
                # considering string as file path
                with open(config, 'r') as file:
                    config = commentjson.loads(file.read())

        if isinstance(config, PosixPath):
            with open(config, 'r') as file:
                config = commentjson.loads(file.read())

        if isinstance(config, dict):
            config = deepcopy(config)

        self.api_host = api_host
        self.api_port = api_port
        # PlatformRuntime injects a username -> canonical platform-user-id
        # provider before ASGI startup. Xray client emails must keep legacy IDs
        # for compatibility, while SO_MARK must use the SAME canonical ID as
        # every non-Xray Core and the global tc actions.
        self.bandwidth_user_id_provider = None
        self.bandwidth_user_ids: set[int] = set()
        self.bandwidth_identity_map: dict[int, int] = {}

        super().__init__(config)
        self._validate()

        self.inbounds = []
        self.inbounds_by_protocol = {}
        self.inbounds_by_tag = {}
        self._fallbacks_inbound = self.get_inbound(XRAY_FALLBACKS_INBOUND_TAG)
        self._resolve_inbounds()

        self._apply_api()

    def _apply_api(self):
        api_inbound = self.get_inbound("API_INBOUND")
        if api_inbound:
            api_inbound["listen"] = self.api_host
            api_inbound["listen"]["address"] = self.api_host
            api_inbound["port"] = self.api_port
            return

        self["api"] = {
            "services": [
                "HandlerService",
                "StatsService",
                "LoggerService"
            ],
            "tag": "API"
        }
        self["stats"] = {}
        forced_policies = {
            "levels": {
                "0": {
                    "statsUserUplink": True,
                    "statsUserDownlink": True,
                    # Xray >= 24.11 tracks distinct active source IPs per
                    # email. Device Limit consumes that map; older binaries
                    # ignore the unsupported key and keep the delta fallback.
                    "statsUserOnline": True
                }
            },
            "system": {
                "statsInboundDownlink": False,
                "statsInboundUplink": False,
                "statsOutboundDownlink": True,
                "statsOutboundUplink": True
            }
        }
        if self.get("policy"):
            self["policy"] = merge_dicts(self.get("policy"), forced_policies)
        else:
            self["policy"] = forced_policies
        inbound = {
            "listen": self.api_host,
            "port": self.api_port,
            "protocol": "dokodemo-door",
            "settings": {
                "address": self.api_host
            },
            "tag": "API_INBOUND"
        }
        try:
            self["inbounds"].insert(0, inbound)
        except KeyError:
            self["inbounds"] = []
            self["inbounds"].insert(0, inbound)

        rule = {
            "inboundTag": [
                "API_INBOUND"
            ],
            "outboundTag": "API",
            "type": "field"
        }
        try:
            self["routing"]["rules"].insert(0, rule)
        except KeyError:
            self["routing"] = {"rules": []}
            self["routing"]["rules"].insert(0, rule)

    def _validate(self):
        if not self.get("inbounds"):
            raise ValueError("config doesn't have inbounds")

        if not self.get("outbounds"):
            raise ValueError("config doesn't have outbounds")

        for inbound in self['inbounds']:
            if not inbound.get("tag"):
                raise ValueError("all inbounds must have a unique tag")
            if ',' in inbound.get("tag"):
                raise ValueError("character «,» is not allowed in inbound tag")
        for outbound in self['outbounds']:
            if not outbound.get("tag"):
                raise ValueError("all outbounds must have a unique tag")

    def _resolve_inbounds(self):
        for inbound in self['inbounds']:
            if not inbound['protocol'] in ProxyTypes._value2member_map_:
                continue

            if inbound['tag'] in XRAY_EXCLUDE_INBOUND_TAGS:
                continue

            if not inbound.get('settings'):
                inbound['settings'] = {}
            native_settings = inbound['settings']
            ss2022_multi_user = False
            native_single_user_ss2022 = False
            listener_method = ""
            if inbound['protocol'] == 'shadowsocks':
                listener_method = str(
                    native_settings.get('method') or inbound.get('method') or ''
                ).strip().lower()
                if is_ss2022_method(listener_method):
                    if 'clients' in native_settings or 'users' in native_settings:
                        # An explicit list is the panel/native multi-user form.
                        # Empty lists need an internal account to keep Xray's
                        # gRPC UserManager available; a native listener with no
                        # list stays single-user and is not modified here.
                        ss2022_multi_user = True
                        ensure_ss2022_multi_user(inbound)
                    else:
                        native_single_user_ss2022 = True
            # Do not manufacture an empty SS-2022 clients key for the
            # native single-user form.  Besides being unnecessary, doing so
            # would make a later XRayConfig parse mistake it for an explicit
            # multi-user list and add a bootstrap account.
            if (not native_single_user_ss2022
                    and not native_settings.get('clients')):
                native_settings['clients'] = []

            settings = {
                "tag": inbound["tag"],
                "protocol": inbound["protocol"],
                "port": None,
                "network": "tcp",
                "tls": 'none',
                "sni": [],
                "host": [],
                "path": "",
                "header_type": "",
                "is_fallback": False
            }

            # port settings
            try:
                settings['port'] = inbound['port']
            except KeyError:
                if self._fallbacks_inbound:
                    try:
                        settings['port'] = self._fallbacks_inbound['port']
                        settings['is_fallback'] = True
                    except KeyError:
                        raise ValueError("fallbacks inbound doesn't have port")

            # stream settings
            if stream := inbound.get('streamSettings'):
                net = stream.get('network', 'tcp')
                net_settings = stream.get(f"{net}Settings", {})
                security = stream.get("security")
                tls_settings = stream.get(f"{security}Settings")

                if settings['is_fallback'] is True:
                    # probably this is a fallback
                    security = self._fallbacks_inbound.get(
                        'streamSettings', {}).get('security')
                    tls_settings = self._fallbacks_inbound.get(
                        'streamSettings', {}).get(f"{security}Settings", {})

                settings['network'] = net

                if security == 'tls':
                    # settings['fp']
                    # settings['alpn']
                    settings['tls'] = 'tls'
                    for certificate in tls_settings.get('certificates', []):

                        if certificate.get("certificateFile", None):
                            with open(certificate['certificateFile'], 'rb') as file:
                                cert = file.read()
                                settings['sni'].extend(get_cert_SANs(cert))

                        if certificate.get("certificate", None):
                            cert = certificate['certificate']
                            if isinstance(cert, list):
                                cert = '\n'.join(cert)
                            if isinstance(cert, str):
                                cert = cert.encode()
                            settings['sni'].extend(get_cert_SANs(cert))

                elif security == 'reality':
                    settings['fp'] = 'chrome'
                    settings['tls'] = 'reality'
                    settings['sni'] = tls_settings.get('serverNames', [])

                    try:
                        settings['pbk'] = tls_settings['publicKey']
                    except KeyError:
                        pvk = tls_settings.get('privateKey')
                        if not pvk:
                            raise ValueError(
                                f"You need to provide privateKey in realitySettings of {inbound['tag']}")

                        try:
                            from app.xray import core
                            x25519 = core.get_x25519(pvk)
                            settings['pbk'] = x25519['public_key']
                        except ImportError:
                            pass

                        if not settings.get('pbk'):
                            raise ValueError(
                                f"You need to provide publicKey in realitySettings of {inbound['tag']}")

                    try:
                        settings['sids'] = tls_settings.get('shortIds')
                        settings['sids'][0]  # check if there is any shortIds
                    except (IndexError, TypeError):
                        raise ValueError(
                            f"You need to define at least one shortID in realitySettings of {inbound['tag']}")
                    try:
                        settings['spx'] = tls_settings.get('SpiderX')
                    except:
                        settings['spx'] = ""

                if net in ('tcp', 'raw'):
                    header = net_settings.get('header', {})
                    request = header.get('request', {})
                    path = request.get('path')
                    host = request.get('headers', {}).get('Host')

                    settings['header_type'] = header.get('type', '')

                    if isinstance(path, str) or isinstance(host, str):
                        raise ValueError(f"Settings of {inbound['tag']} for path and host must be list, not str\n"
                                         "https://xtls.github.io/config/transports/tcp.html#httpheaderobject")

                    if path and isinstance(path, list):
                        settings['path'] = path[0]

                    if host and isinstance(host, list):
                        settings['host'] = host

                elif net == 'ws':
                    path = net_settings.get('path', '')
                    host = net_settings.get('host', '') or net_settings.get('headers', {}).get('Host')

                    settings['header_type'] = ''

                    if isinstance(path, list) or isinstance(host, list):
                        raise ValueError(f"Settings of {inbound['tag']} for path and host must be str, not list\n"
                                         "https://xtls.github.io/config/transports/websocket.html#websocketobject")

                    if isinstance(path, str):
                        settings['path'] = path

                    if isinstance(host, str):
                        settings['host'] = [host]

                    settings["heartbeatPeriod"] = net_settings.get('heartbeatPeriod', 0)
                elif net == 'grpc' or net == 'gun':
                    settings['header_type'] = ''
                    settings['path'] = net_settings.get('serviceName', '')
                    host = net_settings.get('authority', '')
                    settings['host'] = [host]
                    settings['multiMode'] = net_settings.get('multiMode', False)

                elif net == 'quic':
                    settings['header_type'] = net_settings.get('header', {}).get('type', '')
                    settings['path'] = net_settings.get('key', '')
                    settings['host'] = [net_settings.get('security', '')]

                elif net == 'httpupgrade':
                    settings['path'] = net_settings.get('path', '')
                    host = net_settings.get('host', '')
                    settings['host'] = [host]

                elif net in ('splithttp', 'xhttp'):
                    settings['path'] = net_settings.get('path', '')
                    host = net_settings.get('host', '')
                    settings['host'] = [host]
                    settings['scMaxEachPostBytes'] = net_settings.get('scMaxEachPostBytes', 1000000)
                    settings['scMaxConcurrentPosts'] = net_settings.get('scMaxConcurrentPosts', 100)
                    settings['scMinPostsIntervalMs'] = net_settings.get('scMinPostsIntervalMs', 30)
                    settings['xPaddingBytes'] = net_settings.get('xPaddingBytes', "100-1000")
                    settings['xmux'] = net_settings.get('xmux', {})
                    settings["mode"] = net_settings.get("mode", "auto")
                    settings["noGRPCHeader"] = net_settings.get("noGRPCHeader", False)
                    settings["keepAlivePeriod"] = net_settings.get("keepAlivePeriod", 0)
                    # full XHTTP knob matrix as authored in xhttpSettings —
                    # the share-link builder (app.utils.xhttp_link) needs the
                    # complete bidirectional field set, not the historical
                    # five-key projection.
                    settings['xhttp'] = dict(net_settings)

                elif net == 'kcp':
                    header = net_settings.get('header', {})

                    settings['header_type'] = header.get('type', '')
                    settings['host'] = header.get('domain', '')
                    settings['path'] = net_settings.get('seed', '')
                    # mKCP tuning authored in the wizard: the share link must
                    # carry the same MTU/TTI the server listens with, otherwise
                    # a client keeps xray's defaults and fragments differently
                    for key in ('mtu', 'tti', 'congestion', 'uplinkCapacity',
                                'downlinkCapacity', 'readBufferSize',
                                'writeBufferSize'):
                        if net_settings.get(key) not in (None, ''):
                            settings[key] = net_settings[key]

                elif net in ("http", "h2", "h3"):
                    net_settings = stream.get("httpSettings", {})

                    settings['host'] = net_settings.get('host') or net_settings.get('Host', '')
                    settings['path'] = net_settings.get('path', '')

                else:
                    settings['path'] = net_settings.get('path', '')
                    host = net_settings.get(
                        'host', {}) or net_settings.get('Host', {})
                    if host and isinstance(host, str):
                        settings['host'] = host
                    elif host and isinstance(host, list):
                        settings['host'] = host[0]

            # VLESS-native encryption (vlessenc / ML-KEM-768): the inbound
            # holds `decryption`; the client-side `encryption` mirror is
            # stored on the wizard row (xray tolerates-but-ignores it, 3x-ui
            # strips it before the wire) and the derived value is what every
            # share link must carry. `flow` here is the inbound-level default
            # flow; `testseed` rides the vision transport tuning.
            if inbound['protocol'] == 'vless':
                in_settings = inbound.get('settings') or {}
                settings['decryption'] = in_settings.get('decryption', 'none')
                settings['encryption'] = in_settings.get('encryption', 'none')
                if in_settings.get('flow'):
                    settings['flow'] = in_settings.get('flow')
                if in_settings.get('testseed'):
                    settings['testseed'] = in_settings.get('testseed')
                settings['vless_encryption'] = (
                    settings['encryption'] not in ('', 'none')
                    or settings['decryption'] not in ('', 'none')
                )

            if inbound['protocol'] == 'shadowsocks':
                # Keep the listener cipher and, for SS-2022, its server iPSK
                # in the catalog.  Delivery and legacy subscriptions need the
                # same values as the native document; looking only at the
                # per-user row would silently emit a classic password.
                native_settings = inbound.get('settings') or {}
                method = str(native_settings.get('method') or '').strip().lower()
                if not method and native_settings.get('clients'):
                    method = str(native_settings['clients'][0].get('method') or '').strip().lower()
                if method:
                    settings['method'] = method
                if is_ss2022_method(method):
                    server_key = (native_settings.get('password')
                                  or native_settings.get('key')
                                  or native_settings.get('ipsk'))
                    if server_key:
                        settings['password'] = server_key
                    settings['ss2022_multi_user'] = ss2022_multi_user
                settings['ss_network'] = native_settings.get('network', 'tcp,udp')

            self.inbounds.append(settings)
            self.inbounds_by_tag[inbound['tag']] = settings

            try:
                self.inbounds_by_protocol[inbound['protocol']].append(settings)
            except KeyError:
                self.inbounds_by_protocol[inbound['protocol']] = [settings]

    def get_inbound(self, tag) -> dict:
        for inbound in self['inbounds']:
            if inbound['tag'] == tag:
                return inbound

    def get_outbound(self, tag) -> dict:
        for outbound in self['outbounds']:
            if outbound['tag'] == tag:
                return outbound

    def to_json(self, **json_kwargs):
        return json.dumps(self, **json_kwargs)

    def copy(self):
        # A bound runtime provider owns SQLAlchemy engines/modules and is not
        # pickleable. Clone config/data attributes deeply, but intentionally
        # retain that read-only callable by reference.
        clone = self.__class__.__new__(self.__class__)
        dict.__init__(clone, deepcopy(dict(self)))
        for name, value in self.__dict__.items():
            setattr(
                clone, name,
                value if name == "bandwidth_user_id_provider" else deepcopy(value),
            )
        return clone

    def include_db_users(self) -> XRayConfig:
        config = self.copy()

        with GetDB() as db:
            # f-dialect-2: keep this query portable across sqlite/MySQL/PostgreSQL.
            # PostgreSQL has no group_concat (string_agg instead), lower()
            # rejects enum columns (cast to text first) and a JSON column may
            # not appear in GROUP BY (grouping by the proxy PK covers the
            # selected columns via functional dependency on every backend).
            _bind = (db.get_bind() if hasattr(db, "get_bind")
                     else getattr(db, "bind", None))
            is_pg = _bind is not None and _bind.dialect.name == "postgresql"
            excluded_tag = db_models.excluded_inbounds_association.c.inbound_tag
            excluded_agg = (func.string_agg(excluded_tag, ",") if is_pg
                            else func.group_concat(excluded_tag))
            query = db.query(
                db_models.User.id,
                db_models.User.username,
                func.lower(cast(db_models.Proxy.type, String)).label('type'),
                db_models.Proxy.settings,
                excluded_agg.label('excluded_inbound_tags')
            ).join(
                db_models.Proxy, db_models.User.id == db_models.Proxy.user_id
            ).outerjoin(
                db_models.excluded_inbounds_association,
                db_models.Proxy.id == db_models.excluded_inbounds_association.c.proxy_id
            ).filter(
                db_models.User.status.in_([UserStatus.active, UserStatus.on_hold])
            ).group_by(
                db_models.Proxy.id,
                db_models.User.id,
                db_models.User.username,
            )
            result = query.all()

            grouped_data = defaultdict(list)

            for row in result:
                grouped_data[row.type].append((
                    row.id,
                    row.username,
                    row.settings,
                    [i for i in row.excluded_inbound_tags.split(',') if i] if row.excluded_inbound_tags else None
                ))

            for proxy_type, rows in grouped_data.items():

                inbounds = self.inbounds_by_protocol.get(proxy_type)
                if not inbounds:
                    continue

                for inbound in inbounds:
                    native_inbound = config.get_inbound(inbound['tag'])
                    native_settings = native_inbound.setdefault('settings', {})
                    listener_method = str(
                        native_settings.get('method') or inbound.get('method') or ''
                    ).strip().lower()
                    server_key = (
                        native_settings.get('password')
                        or native_settings.get('key')
                        or inbound.get('password')
                    )

                    if (proxy_type == 'shadowsocks'
                            and is_ss2022_method(listener_method)
                            and not inbound.get('ss2022_multi_user', False)):
                        # A native single-user SS-2022 listener has one iPSK,
                        # not a panel-managed set of per-user uPSKs.  Do not
                        # turn it into a multi-user handler during DB merge,
                        # and do not even add an empty clients list here.
                        continue

                    clients = native_settings.setdefault('clients', [])
                    for row in rows:
                        user_id, username, settings, excluded_inbound_tags = row

                        if excluded_inbound_tags and inbound['tag'] in excluded_inbound_tags:
                            continue

                        client = {
                            "email": f"{user_id}.{username}",
                            **settings
                        }
                        if proxy_type == 'shadowsocks':
                            if is_ss2022_method(listener_method):
                                if not server_key:
                                    raise ValueError(
                                        f"SS-2022 inbound '{inbound['tag']}' has no server iPSK"
                                    )
                                validate_ss2022_server_key(server_key, listener_method)
                                client = ss2022_user_client(
                                    client, listener_method, server_key
                                )
                            elif (is_ss2022_method(client.get('method'))
                                  and listener_method):
                                # The same stored account can be granted a
                                # classic and a 2022 listener.  A classic
                                # listener must receive its classic method,
                                # not the account's 2022 default.
                                client['method'] = listener_method
                            elif is_ss2022_method(client.get('method')):
                                raise ValueError(
                                    f"SS-2022 user '{client.get('email')}' needs an SS-2022 listener"
                                )

                        # XTLS Vision requires raw TCP/mKCP + TLS/REALITY, OR
                        # the VLESS-native encryption layer (vlessenc) on any
                        # transport but xdrive (runtime: the flow branch
                        # accepts a connection wrapped in CommonConn — the
                        # encryption handshake — on every transport).
                        enc_on = str(inbound.get('decryption') or 'none') not in ('', 'none')
                        if client.get('flow') and not enc_on and (
                                inbound.get('network', 'tcp') not in ('tcp', 'raw', 'kcp')
                                or
                                (
                                    inbound.get('network', 'tcp') in ('tcp', 'raw', 'kcp')
                                    and
                                    inbound.get('tls') not in ('tls', 'reality')
                                )
                                or
                                inbound.get('header_type') == 'http'
                        ):
                            del client['flow']

                        clients.append(client)

            # Stable per-user SO_MARK identity for the shared kernel bandwidth
            # limiter. Routes exist for every user (including unlimited), so
            # changing 0 -> limited is a tc/nft-only dynamic update.
            from app.platform.bandwidth import mark_for_user

            legacy_identities = sorted({
                (int(row.id), str(row.username)) for row in result
            })
            provider = getattr(self, "bandwidth_user_id_provider", None)
            canonical_by_username = (
                dict(provider([username for _legacy_id, username
                               in legacy_identities]))
                if callable(provider) else {}
            )
            routing = config.setdefault("routing", {}).setdefault("rules", [])
            outbounds = config.setdefault("outbounds", [])
            known_tags = {str(item.get("tag")) for item in outbounds}
            rules = []
            identity_map: dict[int, int] = {}
            for legacy_id, username in legacy_identities:
                # Legacy email stays immutable; only the outbound's kernel
                # identity uses the canonical platform ID shared by all Cores.
                user_id = int(canonical_by_username.get(username, legacy_id))
                identity_map[legacy_id] = user_id
                tag = f"zg-bw-u{user_id}"
                if tag not in known_tags:
                    outbounds.append({
                        "tag": tag,
                        "protocol": "freedom",
                        "settings": {},
                        "streamSettings": {
                            "sockopt": {"mark": mark_for_user(user_id)}
                        },
                    })
                    known_tags.add(tag)
                rules.append({
                    "type": "field",
                    "user": [f"{legacy_id}.{username}"],
                    "outboundTag": tag,
                })
            # f-policyfirst-1: keep the per-user bandwidth identities in the
            # tail of the rule list. Xray is first-match-wins, so hoisting
            # these ``user`` rules to the front made every panel Routing
            # rule unreachable for real users (they were sent to the
            # freedom+SO_MARK outbound instead of the chosen outbound).
            routing.extend(rules)
            config.bandwidth_identity_map = identity_map
            config.bandwidth_user_ids = set(identity_map.values())

        # f-routingfix-3: re-apply panel-managed routing + outbounds. Every
        # restart rebuilds the config from the DB, which used to silently
        # drop whatever the Routing/Outbounds pages deployed (the rules only
        # lived in the in-memory dict until LegacyXrayBackend mutated it).
        # The persisted native form is merged back here, so a restart — or a
        # panel reboot — keeps routing live with zero re-deploys.
        try:
            from app.xray import managed as _managed
            managed_state = _managed.load()
            managed_outbounds = managed_state.get("outbounds") or []
            managed_rules = managed_state.get("rules") or []
            if managed_outbounds or managed_rules:
                def _fingerprint(item: dict) -> str:
                    return json.dumps(item, sort_keys=True, ensure_ascii=False)

                outbounds = config.setdefault("outbounds", [])
                managed_tags = {str(ob.get("tag")) for ob in managed_outbounds}
                # Replace previously-managed tags (a re-deploy changed them),
                # keep everything else; never touch the first (default)
                # outbound position, xray's default egress.
                outbounds[:] = (
                    [ob for ob in outbounds
                     if str(ob.get("tag")) not in managed_tags
                     and _fingerprint(ob) not in {_fingerprint(x) for x in managed_outbounds}]
                    + [deepcopy(ob) for ob in managed_outbounds]
                )
                routing = config.setdefault("routing", {}).setdefault("rules", [])
                managed_fps = {_fingerprint(r) for r in managed_rules}
                # Drop stale copies of these exact rules, keep API + bandwidth
                # + base-file rules, then re-insert managed rules right after
                # the API control-plane rule (first-match-wins: admin rules
                # must see traffic before generic base-file rules).
                routing[:] = [r for r in routing
                              if _fingerprint(r) not in managed_fps]
                insert_at = 0
                for index, rule in enumerate(routing):
                    if ("API_INBOUND" in (rule.get("inboundTag") or [])
                            and rule.get("outboundTag") == "API"):
                        insert_at = index + 1
                        break
                routing[insert_at:insert_at] = deepcopy(managed_rules)
        except Exception as exc:  # noqa: BLE001 - never break config rebuilds
            import logging
            logging.getLogger("uvicorn.error").warning(
                "xray managed-state merge skipped (%s)", exc)

        if DEBUG:
            with open('generated_config-debug.json', 'w') as f:
                f.write(config.to_json(indent=4))

        return config
