"""Legacy xray mirror accounts must carry their inbound tags.

Regression: usage pricing reads settings["inbound_tags"]; the legacy mirror
never wrote it, so per-inbound coefficients (e.g. x3 on vless-1551) were
silently ignored and traffic was billed at 1.0.
"""
from __future__ import annotations

from types import SimpleNamespace as NS

from app.platform.provisioning import legacy_inbound_tags


def _group():
    return NS(inbounds=[
        NS(tag="vless-3300", protocol="vless"),
        NS(tag="vless-1551", protocol="vless"),
        NS(tag="shadowsocks-6600", protocol="shadowsocks"),
    ])


def test_protocol_filter_and_exclusions():
    g = _group()
    assert legacy_inbound_tags(g, "vless", []) == ["vless-3300", "vless-1551"]
    assert legacy_inbound_tags(g, "vless", ["vless-3300"]) == ["vless-1551"]
    assert legacy_inbound_tags(g, "shadowsocks", []) == ["shadowsocks-6600"]


def test_missing_group_yields_no_tags():
    assert legacy_inbound_tags(None, "vless", []) == []
