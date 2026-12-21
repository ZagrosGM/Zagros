"""Issue #10/#17 — the subscription portal must follow the operator brand.

The report: after setting ``app_name``/``panel_name`` and
``show_powered_by=false`` (white label), the /sub/<token> page still rendered
``<title>Zagros · …</title>``, ``<h1>Zagros</h1>`` and the "Powered by
Zagros" footer. Root causes pinned here:

* ``PortalSettings.brand`` defaulted to the stock "Zagros" and had no input;
* the white-label branding row (Settings → General) never reached the portal;
* the footer always printed "powered by <brand>".

Run: pytest tests/portal/test_portal_brand.py -v
"""
from __future__ import annotations

# sync tests driving coroutines through asyncio.run (suite convention: no
# pytest-asyncio dependency).
import asyncio
import tempfile
from pathlib import Path

from app.cores.delivery import (
    ArtifactKind,
    DeliveryArtifact,
    DeliveryProfile,
    DeliverySection,
)
from app.cores.types import UserAccount
from app.portal.models import PortalSettings, PortalUserView
from app.portal.render import render_page_html
from app.portal.service import PortalService, SubscriptionContext
from app.portal.settings_store import InMemorySettingsStore


# --------------------------------------------------------------------- #
# fixtures
# --------------------------------------------------------------------- #

class _Driver:
    class _Meta:
        id = "fakebox"
        name = "FakeBox"
    metadata = _Meta()

    async def describe_delivery(self, account, context=None) -> DeliveryProfile:
        return DeliveryProfile(
            core_id="fakebox",
            sections=[DeliverySection(
                protocol="vless", title="VLESS", engine="sing-box",
                artifacts=[DeliveryArtifact(
                    kind=ArtifactKind.LINK, label="Main link",
                    content="vless://uuid@h.example.com:443?security=tls#x",
                    qr=True)],
            )],
        )


class _Provider:
    async def get_subscription_context(self, user_id: int):
        user = PortalUserView(user_id=user_id, username="alice", status="active")
        account = UserAccount(user_id=user_id, username="alice",
                              account_id="7.alice", protocol="vless")
        return SubscriptionContext(user=user, accounts=[(_Driver(), account)])


def _build(settings: PortalSettings, lang: str = "en"):
    service = PortalService(_Provider(), InMemorySettingsStore(settings))
    return asyncio.run(service.build_page(7, lang=lang))


# --------------------------------------------------------------------- #
# effective_brand precedence
# --------------------------------------------------------------------- #

def test_stock_default_is_zagros():
    assert PortalSettings().effective_brand() == "Zagros"


def test_explicit_portal_brand_wins():
    s = PortalSettings(brand="MyPortal", derived_brand="Acme VPN")
    assert s.effective_brand() == "MyPortal"


def test_stock_default_follows_white_label_panel_name():
    # an upgraded install has brand="Zagros" persisted from before the fix —
    # it must still follow the white-label name, not mask it.
    s = PortalSettings(brand="Zagros", derived_brand="Acme VPN")
    assert s.effective_brand() == "Acme VPN"


def test_app_name_used_when_panel_name_is_absent():
    s = PortalSettings(brand="Zagros", app_name="QABrandApp")
    assert s.effective_brand() == "QABrandApp"


def test_derived_fields_are_never_persisted():
    s = PortalSettings(brand="Zagros", derived_brand="Acme", powered_by=False)
    dump = s.model_dump()
    assert "derived_brand" not in dump and "powered_by" not in dump
    assert s.model_dump(mode="json").get("brand") == "Zagros"


def test_normalize_keeps_brand_trimmed():
    s = PortalSettings(brand="  Acme  ").normalize()
    assert s.brand == "Acme"


# --------------------------------------------------------------------- #
# page + renderer: the report's exact assertions
# --------------------------------------------------------------------- #

def test_build_page_uses_effective_brand_not_vendor_default():
    page = _build(PortalSettings(brand="Zagros", derived_brand="QABrandApp"))
    assert page.brand == "QABrandApp"
    html = render_page_html(page)
    assert "<title>QABrandApp ·" in html
    assert "<h1>QABrandApp</h1>" in html
    assert "Zagros" not in html


def test_white_label_footer_is_removed_when_powered_by_is_false():
    page = _build(PortalSettings(derived_brand="Acme", powered_by=False))
    assert page.powered_by is False
    html = render_page_html(page)
    assert "Powered by" not in html
    assert "Zagros" not in html and "Acme" in html


def test_default_footer_is_still_rendered():
    page = _build(PortalSettings())
    assert page.powered_by is True
    html = render_page_html(page)
    assert "Powered by" in html and "Zagros" in html


def test_white_label_keeps_support_link_in_footer():
    page = _build(PortalSettings(derived_brand="Acme", powered_by=False,
                                 support_url="https://t.me/acmesupport"))
    html = render_page_html(page)
    assert "Powered by" not in html
    assert "https://t.me/acmesupport" in html


def test_section_titles_are_prefixed_with_the_effective_brand():
    page = _build(PortalSettings(derived_brand="Acme"))
    assert page.sections and page.sections[0].title.startswith("Acme ·")


# --------------------------------------------------------------------- #
# SQL store: the white-label branding row reaches portal settings
# --------------------------------------------------------------------- #

def test_sql_store_merges_branding_row_into_portal_settings():
    from app.persistence import create_schema, create_session_factory
    from app.persistence.repositories import SQLPortalSettingsStore
    from app.platform import branding

    path = Path(tempfile.mkdtemp(prefix="zg-brand-")) / "settings.db"
    sf = create_session_factory(f"sqlite:///{path}")
    create_schema(sf)

    store = SQLPortalSettingsStore(sf)
    # stock before any white-label row
    first = asyncio.run(store.get_portal_settings())
    assert first.effective_brand() == "Zagros" and first.powered_by is None

    branding.save(sf, branding.Branding(panel_name="Acme VPN",
                                        show_powered_by=False))
    got = asyncio.run(store.get_portal_settings())
    assert got.effective_brand() == "Acme VPN"
    assert got.powered_by is False


def test_sql_store_explicit_portal_brand_beats_panel_name():
    from app.persistence import create_schema, create_session_factory
    from app.persistence.repositories import SQLPortalSettingsStore
    from app.platform import branding

    path = Path(tempfile.mkdtemp(prefix="zg-brand2-")) / "settings.db"
    sf = create_session_factory(f"sqlite:///{path}")
    create_schema(sf)
    branding.save(sf, branding.Branding(panel_name="Acme VPN"))
    store = SQLPortalSettingsStore(sf)
    asyncio.run(store.save_portal_settings(PortalSettings(brand="PortalX")))
    got = asyncio.run(store.get_portal_settings())
    assert got.brand == "PortalX" and got.effective_brand() == "PortalX"


# --------------------------------------------------------------------- #
# clash-meta comment carries the brand
# --------------------------------------------------------------------- #

def test_clash_meta_comment_uses_brand():
    from app.platform.sub_formats import to_clash_meta

    body, _notes = to_clash_meta([], brand="Acme")
    assert body.startswith("# generated by Acme ")
    body, _notes = to_clash_meta([])
    assert body.startswith("# generated by Zagros ")
