"""Telegram MTProto/WEB deep links are host-overridable, not parse errors.

The subscription screenshot reported ``unsupported protocol 'tg'`` while the
link itself was valid.  These regressions pin the query-string endpoint
semantics and ensure credentials are never placed in warning text.
"""
from __future__ import annotations

from urllib.parse import parse_qs, urlsplit

from app.cores.delivery import (
    ArtifactKind,
    DeliveryArtifact,
    DeliveryField,
    DeliveryProfile,
    DeliverySection,
)
from app.portal.hostengine import HostEntry, HostSettingsEngine


RAW_SECRET = "0123456789abcdef0123456789abcdef"
WEB_LINK = (
    "tg://webproxy?secret=dd" + RAW_SECRET
    + "&server=web.azbarfilm.ir"
)
CLASSIC_LINK = (
    "tg://proxy?server=old.example.com&port=8585&secret=" + RAW_SECRET
    + "&client_hint=a%20b"
)


def _profile(content: str, *, protocol: str = "webproxy", tag: str = "web"):
    return DeliveryProfile(core_id="mtproto", sections=[DeliverySection(
        core_id="mtproto", protocol=protocol, title="Telegram", engine="mtproto",
        inbound_tag=tag,
        artifacts=[DeliveryArtifact(
            kind=ArtifactKind.LINK, label="Open in Telegram", content=content,
            qr=True,
        )],
    )])


def _query(content: str) -> dict[str, list[str]]:
    return parse_qs(urlsplit(content).query, keep_blank_values=True)


def test_webproxy_default_host_override_has_no_unsupported_protocol_warning():
    engine = HostSettingsEngine()
    out = engine.expand(
        _profile(WEB_LINK),
        {"web": [HostEntry(remark="Open in Telegram", address="{SERVER_IP}")]},
        {"USERNAME": "alice"},
    )
    notes = [a for a in out.sections[0].artifacts if a.kind is ArtifactKind.NOTE]
    links = [a for a in out.sections[0].artifacts if a.kind is ArtifactKind.LINK]
    assert notes == []
    assert len(links) == 1
    link = links[0].content
    assert link.startswith("tg://webproxy?")
    assert _query(link)["server"] == ["web.azbarfilm.ir"]
    assert _query(link)["secret"] == ["dd" + RAW_SECRET]
    assert urlsplit(link).fragment == "Open%20in%20Telegram"
    assert links[0].qr is True


def test_classic_mtproto_rewrites_server_and_port_and_preserves_credentials():
    engine = HostSettingsEngine()
    out = engine.expand(
        _profile(CLASSIC_LINK, protocol="mtproto", tag="mtproto"),
        {"mtproto": [HostEntry(
            remark="relay", address="new.example.com", port=443,
        )]},
        {},
    )
    link = next(
        a.content for a in out.sections[0].artifacts
        if a.kind is ArtifactKind.LINK
    )
    query = _query(link)
    assert link.startswith("tg://proxy?")
    assert query["server"] == ["new.example.com"]
    assert query["port"] == ["443"]
    assert query["secret"] == [RAW_SECRET]
    assert query["client_hint"] == ["a b"]
    assert urlsplit(link).fragment == "relay"


def test_webproxy_does_not_invent_a_port_and_reports_the_override():
    engine = HostSettingsEngine()
    notes: list[str] = []
    out = engine._expand_link(
        DeliveryArtifact(
            kind=ArtifactKind.LINK, label="Open in Telegram", content=WEB_LINK,
        ),
        [HostEntry(remark="relay", address="new.example.com", port=443)],
        {}, notes, section_proto="webproxy",
    )
    assert len(out) == 1
    query = _query(out[0].content)
    assert query["server"] == ["new.example.com"]
    assert "port" not in query
    assert query["secret"] == ["dd" + RAW_SECRET]
    assert any("port has no meaning" in note for note in notes)
    assert RAW_SECRET not in " ".join(notes)


def test_incomplete_telegram_link_is_kept_with_an_honest_note():
    engine = HostSettingsEngine()
    content = "tg://webproxy?server=web.example.com"
    notes: list[str] = []
    out = engine._expand_link(
        DeliveryArtifact(kind=ArtifactKind.LINK, label="broken", content=content),
        [HostEntry(address="new.example.com")], {}, notes,
    )
    assert [a.content for a in out] == [content]
    assert notes and "missing the Telegram server or secret" in notes[0]


def test_webproxy_fields_hostname_follows_the_same_override():
    engine = HostSettingsEngine()
    profile = _profile(WEB_LINK)
    profile.sections[0].artifacts.insert(0, DeliveryArtifact(
        kind=ArtifactKind.FIELDS, label="WEB proxy connection",
        fields=[
            DeliveryField(key="hostname", label="Hostname", value="web.azbarfilm.ir"),
            DeliveryField(key="secret", label="dd secret", value="dd" + RAW_SECRET,
                          secret=True),
        ],
    ))
    out = engine.expand(
        profile, {"web": [HostEntry(address="new.example.com")]}, {},
    )
    fields = next(
        a for a in out.sections[0].artifacts if a.kind is ArtifactKind.FIELDS
    ).fields
    assert {f.key: f.value for f in fields} == {
        "hostname": "new.example.com", "secret": "dd" + RAW_SECRET,
    }
