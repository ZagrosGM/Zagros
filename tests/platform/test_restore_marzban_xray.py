"""Marzban restore: the xray CONFIGURATION has to come across too.

The reported bug: restoring a Marzban backup produced users, traffic and
subscription links, and **zero inbounds** — every user existed and could
connect to nothing. Marzban keeps its listeners, outbounds and routing rules in
``marzban_data/xray_config.json``, outside the database the importer read.

These tests pin the four things that make the difference:

* the document is found in the archive and its certificate material is taken
  along (a path under ``/var/lib/marzban/certs`` does not exist here, and xray
  refuses to boot on a certificate it cannot open);
* the paths are rewritten to this panel's cert dir and the PEMs really land
  on disk;
* the document is applied as ONE studio transaction and persisted, with tags
  untouched — including the lowercase ``blocked`` routing target;
* an outbound the installed binary REFUSES is dropped with the rules that
  point at it, reported by tag, and the rest of the document still applies.

Run: pytest tests/platform/test_restore_marzban_xray.py -q
"""
from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import pytest  # noqa: E402

from app.platform import restore_hosts, restore_xray  # noqa: E402

CERT_PEM = (
    "-----BEGIN CERTIFICATE-----\nMIIBcertificate\n-----END CERTIFICATE-----\n")
KEY_PEM = "-----BEGIN PRIVATE KEY-----\nMIIBprivatekey\n-----END PRIVATE KEY-----\n"


def _document() -> dict:
    return {
        "log": {"loglevel": "warning"},
        "dns": {"servers": ["https://1.1.1.1/dns-query"]},
        "routing": {"rules": [
            {"type": "field", "inboundTag": ["VMESS+WS+NONE+5001"], "outboundTag": "AL"},
            {"type": "field", "outboundTag": "blocked", "ip": ["geoip:private"]},
            {"type": "field", "inboundTag": ["VMESS+WS+NONE+5000"], "outboundTag": "DE"},
        ]},
        "inbounds": [
            {"tag": "VLESS + WS + TLS", "protocol": "vless", "port": 2083,
             "settings": {"clients": [], "decryption": "none"},
             "streamSettings": {"network": "ws", "security": "tls",
                                "wsSettings": {"path": "/portal"},
                                "tlsSettings": {"certificates": [{
                                    "certificateFile":
                                        "/var/lib/marzban/certs/cdn.example/fullchain.pem",
                                    "keyFile":
                                        "/var/lib/marzban/certs/cdn.example/privkey.pem",
                                }]}}},
            {"tag": "VMESS+WS+NONE+5000", "protocol": "vmess", "port": 5000,
             "settings": {"clients": []},
             "streamSettings": {"network": "ws"}},
        ],
        "outbounds": [
            {"tag": "DIRECT", "protocol": "freedom", "settings": {}},
            {"tag": "BLOCK", "protocol": "blackhole", "settings": {}},
            {"tag": "DE", "protocol": "socks",
             "settings": {"servers": [{"address": "127.0.0.1", "port": 1094}]}},
            {"tag": "AL", "protocol": "vless",
             "settings": {"vnext": [{"address": "78.159.131.57", "port": 10004}]}},
        ],
    }


@pytest.fixture()
def archive_tree(tmp_path):
    root = tmp_path / ".extract"
    (root / "marzban_data" / "certs" / "cdn.example").mkdir(parents=True)
    (root / "marzban_data" / "xray_config.json").write_text(
        json.dumps(_document()), encoding="utf-8")
    (root / "marzban_data" / "certs" / "cdn.example" / "fullchain.pem").write_text(
        CERT_PEM, encoding="utf-8")
    (root / "marzban_data" / "certs" / "cdn.example" / "privkey.pem").write_text(
        KEY_PEM, encoding="utf-8")
    (root / "db_backup.sql").write_text("-- mysql dump\n", encoding="utf-8")
    return root


# --------------------------------------------------------------------- #
# reading the archive
# --------------------------------------------------------------------- #
def test_document_and_certificates_are_taken_from_the_archive(archive_tree):
    payload = restore_xray.read_payload(archive_tree)

    assert payload.document is not None
    assert payload.counts["xray_inbounds"] == 2
    assert payload.counts["xray_outbounds"] == 4
    assert payload.counts["xray_routing_rules"] == 3
    assert payload.counts["xray_certificates"] == 1
    pair = payload.certificates[0]
    # the panel path does not exist here; the archive copy is what is carried
    assert pair["certificate_pem"].startswith("-----BEGIN CERTIFICATE-----")
    assert pair["key_pem"].startswith("-----BEGIN PRIVATE KEY-----")
    assert pair["certificate_source"].startswith("/var/lib/marzban/certs/")
    assert payload.warnings == []


def test_a_referenced_certificate_missing_from_the_archive_is_reported(archive_tree):
    (archive_tree / "marzban_data" / "certs" / "cdn.example" / "privkey.pem").unlink()
    payload = restore_xray.read_payload(archive_tree)
    assert payload.document is not None
    assert payload.certificates == []
    assert any("private key" in w and "NOT in the archive" in w
               for w in payload.warnings)


def test_an_archive_without_a_document_simply_carries_none(tmp_path):
    root = tmp_path / ".extract"
    root.mkdir()
    (root / "x-ui.db").write_bytes(b"SQLite format 3\x00")
    payload = restore_xray.read_payload(root)
    assert payload.document is None
    assert payload.counts["xray_inbounds"] == 0


# --------------------------------------------------------------------- #
# certificate materialization
# --------------------------------------------------------------------- #
def test_certificates_are_written_and_the_paths_repointed(archive_tree, tmp_path):
    payload = restore_xray.read_payload(archive_tree)
    cert_dir = tmp_path / "cores" / "xray" / "certs"
    doc, mapping, steps, warnings = restore_xray.materialize_certificates(
        payload.document, payload.certificates, str(cert_dir))

    assert warnings == []
    assert len(mapping) == 2
    written = list(cert_dir.iterdir())
    assert sorted(p.name for p in written) == [
        "cdn.example-fullchain.crt", "cdn.example-fullchain.key"]
    cert_entry = doc["inbounds"][0]["streamSettings"]["tlsSettings"]["certificates"][0]
    assert cert_entry["certificateFile"] == str(cert_dir / "cdn.example-fullchain.crt")
    assert cert_entry["keyFile"] == str(cert_dir / "cdn.example-fullchain.key")
    assert (cert_dir / "cdn.example-fullchain.crt").read_text() == CERT_PEM
    # every other part of the document is untouched
    assert doc["inbounds"][0]["tag"] == "VLESS + WS + TLS"
    assert doc["routing"]["rules"][1]["outboundTag"] == "blocked"


# --------------------------------------------------------------------- #
# applying it
# --------------------------------------------------------------------- #
class _Manager:
    def __init__(self, driver, *, refuse=("AL",)):
        self.driver = driver
        self.refuse = set(refuse)
        self.applied: list[dict] = []

    def get(self, core_id):
        if core_id != "xray":
            raise KeyError(core_id)
        return self.driver

    async def apply_studio_document(self, core_id, document):
        if self.applied == []:
            for outbound in document.get("outbounds") or []:
                if outbound.get("tag") in self.refuse:
                    raise RuntimeError(
                        "xray runtime rejected the studio document (nothing was "
                        "applied): Failed to start: main: failed to load config "
                        "files: [stdin:] > infra/conf: failed to build outbound "
                        f"config with tag {outbound['tag']} > infra/conf: vless "
                        "without TLS or other encryption is prohibited")
        self.applied.append(document)


class _Store:
    def __init__(self):
        self.saved: dict | None = None

    async def get_document(self, core_id):
        return self.saved

    async def save_document(self, core_id, document):
        self.saved = document


class _KV:
    """Minimal KV store: the restore now also mirrors rows into the policy keys."""

    def __init__(self):
        self.values: dict = {}
        self.writes: list[str] = []

    async def get_value(self, key):
        return self.values.get(key)

    async def set_value(self, key, value):
        self.values[key] = value
        self.writes.append(key)


class _Registry:
    """Stand-in for OutboundManager (register/unregister/list)."""

    def __init__(self):
        self._rows: dict = {}

    def list(self):
        return list(self._rows.values())

    def register(self, outbound):
        self._rows[outbound.name] = outbound

    def unregister(self, name):
        self._rows.pop(name, None)


class _Rules:
    def validate(self, rules):
        return list(rules)


def _runtime(tmp_path, *, refuse=("AL",)):
    driver = SimpleNamespace(settings={"cert_dir": str(tmp_path / "certs")})
    return SimpleNamespace(core_manager=_Manager(driver, refuse=refuse),
                           studio_store=_Store(), kv=_KV(), cipher=None,
                           outbound_manager=_Registry(),
                           routing_engine=_Rules()), driver


def test_the_document_applies_whole_and_persists(archive_tree, tmp_path, monkeypatch):
    payload = restore_xray.read_payload(archive_tree)
    written: list[tuple[str, int]] = []

    def _fake_write(tag, rows, session_factory=None):
        written.append((tag, len(rows)))
        return len(rows), []

    monkeypatch.setattr(restore_hosts, "write_legacy_hosts", _fake_write)
    runtime, _driver = _runtime(tmp_path, refuse=())
    snapshot = SimpleNamespace(
        xray_document=payload.document,
        xray_certificates=payload.certificates,
        hosts=[{"inbound_tag": "VLESS + WS + TLS", "remark": "CDN",
                "address": "cdn.example", "port": 443, "security": "tls"},
               {"inbound_tag": "VMESS+WS+NONE+5000", "remark": "direct",
                "address": "{SERVER_IP}", "port": 5000}])
    report: dict = {"counts": {}, "steps": [], "warnings": []}

    report = asyncio.run(restore_xray.materialize_imported_xray_config(
        runtime, snapshot, report))

    applied = runtime.core_manager.applied[0]
    assert [ob["tag"] for ob in applied["outbounds"]] == ["DIRECT", "BLOCK", "DE", "AL"]
    # the "blocked" routing target is NOT rewritten — the binary accepts it
    assert applied["routing"]["rules"][1]["outboundTag"] == "blocked"
    assert report["counts"]["xray_inbounds"] == 2
    assert report["counts"]["xray_outbounds"] == 4
    assert report["counts"]["xray_outbounds_dropped"] == 0
    assert runtime.studio_store.saved is not None            # survives a restart
    assert sorted(tag for tag, _ in written) == [
        "VLESS + WS + TLS", "VMESS+WS+NONE+5000"]
    assert report["counts"]["hosts_written"] == 2
    # the restored graph is ALSO published on the Outbounds/Routing pages
    # (rows only — the core keeps running the document itself)
    assert report["counts"]["policy_outbounds"] == 1      # DE (direct/block are built-ins)
    assert report["counts"]["policy_rules"] == 2          # DE rule + private-IP block
    from app.cores.outbounds import OUTBOUNDS_KV_KEY
    from app.cores.routing import RULES_KV_KEY
    assert OUTBOUNDS_KV_KEY in runtime.kv.writes
    assert RULES_KV_KEY in runtime.kv.writes
    from app.cores.outbounds.repository import OutboundSecretCodec
    mirrored = OutboundSecretCodec(None).decode(runtime.kv.values[OUTBOUNDS_KV_KEY])
    assert [ob.name for ob in mirrored] == ["zg-DE"]
    assert mirrored[0].settings["server_port"] == 1094
    assert [row["action"] for row in runtime.kv.values[RULES_KV_KEY]] == [
        "block", "route_to"]


def test_a_refused_outbound_is_dropped_with_its_rules(archive_tree, tmp_path, monkeypatch):
    payload = restore_xray.read_payload(archive_tree)
    monkeypatch.setattr(restore_hosts, "write_legacy_hosts",
                        lambda tag, rows, session_factory=None: (len(rows), []))
    runtime, _driver = _runtime(tmp_path, refuse=("AL",))
    snapshot = SimpleNamespace(xray_document=payload.document,
                               xray_certificates=payload.certificates, hosts=[])
    report: dict = {"counts": {}, "steps": [], "warnings": []}

    report = asyncio.run(restore_xray.materialize_imported_xray_config(
        runtime, snapshot, report))

    applied = runtime.core_manager.applied[0]
    assert "AL" not in [ob["tag"] for ob in applied["outbounds"]]
    assert all(rule.get("outboundTag") != "AL" for rule in applied["routing"]["rules"])
    # everything else stayed: DIRECT/BLOCK/DE and the private-IP block rule
    assert {ob["tag"] for ob in applied["outbounds"]} == {"DIRECT", "BLOCK", "DE"}
    assert len(applied["routing"]["rules"]) == 2
    assert report["counts"]["xray_outbounds_dropped"] == 1
    assert any("outbound 'AL'" in w for w in report["warnings"])
    assert report["counts"]["xray_inbounds"] == 2      # listeners were NOT lost


def test_an_unexplainable_rejection_changes_nothing(archive_tree, tmp_path):
    payload = restore_xray.read_payload(archive_tree)
    runtime, _driver = _runtime(tmp_path, refuse=())
    runtime.core_manager.apply_studio_document = _boom
    report: dict = {"counts": {}, "steps": [], "warnings": []}
    snapshot = SimpleNamespace(xray_document=payload.document,
                               xray_certificates=payload.certificates, hosts=[])

    report = asyncio.run(restore_xray.materialize_imported_xray_config(
        runtime, snapshot, report))

    assert report["counts"]["xray_inbounds_failed"] == 2
    assert runtime.studio_store.saved is None
    assert any("refused" in w for w in report["warnings"])


async def _boom(core_id, document):
    raise RuntimeError("xray runtime rejected the studio document: something else")


def test_no_core_available_is_reported_not_swallowed(archive_tree, tmp_path):
    payload = restore_xray.read_payload(archive_tree)
    runtime = SimpleNamespace(core_manager=SimpleNamespace(
        get=lambda core_id: (_ for _ in ()).throw(KeyError(core_id))),
        studio_store=_Store())
    report: dict = {"counts": {}, "steps": [], "warnings": []}
    snapshot = SimpleNamespace(xray_document=payload.document,
                               xray_certificates=payload.certificates, hosts=[])

    report = asyncio.run(restore_xray.materialize_imported_xray_config(
        runtime, snapshot, report))

    assert report["counts"]["xray_inbounds_failed"] == 2
    assert any("Advanced Mode" in w for w in report["warnings"])


# --------------------------------------------------------------------- #
# hosts
# --------------------------------------------------------------------- #
def test_host_rows_normalise_marzban_enums():
    rows = [
        {"remark": "🚀 Marz ({USERNAME}) [{PROTOCOL} - {TRANSPORT}]",
         "address": "{SERVER_IP}", "port": None, "inbound_tag": "t1",
         "security": "inbound_default", "alpn": "none", "fingerprint": "none",
         "is_disabled": 0, "allowinsecure": None, "path": "",
         "mux_enable": 0, "random_user_agent": 0, "use_sni_as_host": 0,
         "fragment_setting": "", "noise_setting": None},
        {"remark": "CDN", "address": "abrone.example", "port": 80, "path": "/meli/portal",
         "inbound_tag": "t1", "security": "tls", "alpn": "http/1.1",
         "fingerprint": "chrome"},
        {"remark": "odd", "address": "{SERVER_IP}", "inbound_tag": "t1",
         "security": "weird", "alpn": "spdy/9", "fingerprint": "netscape"},
    ]
    warnings: list[str] = []
    models = restore_hosts.build_host_models("t1", rows, warnings)

    assert len(models) == 3
    # enum-by-value: "none" is the empty string in the column, never the name
    assert models[0].alpn.value == "" and models[0].fingerprint.value == ""
    assert models[1].alpn.value == "http/1.1" and models[1].fingerprint.value == "chrome"
    assert models[1].security.value == "tls"
    # an unknown value degrades to the neutral default instead of killing the tag
    assert models[2].alpn.value == "" and models[2].security.value == "inbound_default"
    # a neutralised value is not a lost row: nothing to warn about here
    assert warnings == []


def test_host_options_without_a_platform_column_are_reported():
    rows = [{"remark": "r", "address": "{SERVER_IP}", "inbound_tag": "t2",
             "mux_enable": 1, "fragment_setting": "1-3,10-20,tlshello"}]
    warnings: list[str] = []
    models = restore_hosts.build_host_models("t2", rows, warnings)
    assert models[0].mux_enable is True
    assert models[0].fragment_setting == "1-3,10-20,tlshello"
    assert any("mux_enable" in w and "fragment_setting" in w for w in warnings)
