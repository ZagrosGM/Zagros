"""REALITY keys must survive a studio apply for inbounds that already exist.

Regression: every apply re-translated all flat wizard entries and generated a
fresh x25519 keypair + shortId, silently breaking every existing client link.
"""
from __future__ import annotations

import asyncio
import json

from app.cores.drivers.xray.driver import XrayDriver


class _Backend:
    def __init__(self):
        self.document = None

    def apply_config_document(self, document):
        self.document = document


def _flat_reality(tag, port, sni="play.google.com"):
    return {"tag": tag, "protocol": "vless", "listen": "0.0.0.0", "port": port,
            "transport": "tcp", "security": "reality", "sni": sni}


def _reality(inbound):
    return inbound["streamSettings"]["realitySettings"]


def test_existing_reality_keys_survive_apply(tmp_path):
    cfg = tmp_path / "xray_config.json"
    first_backend = _Backend()
    driver = XrayDriver(settings={"_runtime_mode": "node", "config_path": str(cfg),
                                  "cert_dir": str(tmp_path / "c")},
                        backend=first_backend)
    # first apply: creates keys for vless-3300 and vless-3311
    entries = [_flat_reality("vless-3300", 3300), _flat_reality("vless-3311", 3311)]
    asyncio.run(driver.apply_studio_document({"inbounds": entries}))
    cfg.write_text(json.dumps(first_backend.document))
    before = {ib["tag"]: _reality(ib) for ib in first_backend.document["inbounds"]}

    # second apply: a NEW inbound is added, the old ones are re-sent as-is
    second_backend = _Backend()
    driver._backend = second_backend
    new = _flat_reality("vless-3322", 3322)
    asyncio.run(driver.apply_studio_document({"inbounds": entries + [new]}))
    after = {ib["tag"]: _reality(ib) for ib in second_backend.document["inbounds"]}

    for tag in ("vless-3300", "vless-3311"):
        assert after[tag]["privateKey"] == before[tag]["privateKey"]
        assert after[tag]["publicKey"] == before[tag]["publicKey"]
        assert after[tag]["shortIds"] == before[tag]["shortIds"]
    # the brand-new inbound still gets its own material
    assert after["vless-3322"]["privateKey"]
    assert after["vless-3322"]["privateKey"] != before["vless-3300"]["privateKey"]


def test_sni_change_keeps_keys(tmp_path):
    cfg = tmp_path / "xray_config.json"
    b1 = _Backend()
    driver = XrayDriver(settings={"_runtime_mode": "node", "config_path": str(cfg),
                                  "cert_dir": str(tmp_path / "c")}, backend=b1)
    asyncio.run(driver.apply_studio_document({"inbounds": [_flat_reality("vless-3300", 3300)]}))
    cfg.write_text(json.dumps(b1.document))
    key_before = _reality(b1.document["inbounds"][0])["privateKey"]

    b2 = _Backend()
    driver._backend = b2
    asyncio.run(driver.apply_studio_document(
        {"inbounds": [_flat_reality("vless-3300", 3300, sni="www.microsoft.com")]}))
    r = _reality(b2.document["inbounds"][0])
    assert r["privateKey"] == key_before
    assert r["serverNames"] == ["www.microsoft.com"]
    assert r["dest"] == "www.microsoft.com:443"
