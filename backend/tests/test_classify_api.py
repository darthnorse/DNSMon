"""End-to-end tests for /api/classify (user-defined classification)."""
from httpx import AsyncClient
from sqlalchemy import select, func

from backend.models import AppDefinition, AppDomain


async def test_classify_requires_admin(async_readonly_client: AsyncClient):
    r = await async_readonly_client.post("/api/classify",
                                         json={"domain": "foo.com", "category": "CDN"})
    assert r.status_code == 403


async def test_classify_requires_a_label(async_admin_client: AsyncClient):
    r = await async_admin_client.post("/api/classify", json={"domain": "foo.com"})
    assert r.status_code == 422  # neither app_name nor category


async def test_classify_app_registrable(async_admin_client: AsyncClient, db_session):
    r = await async_admin_client.post("/api/classify", json={
        "domain": "dev-nat20.lumasurveillance.com", "app_name": "Luma",
        "category": "Security Cameras", "scope": "registrable"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["domain"] == "lumasurveillance.com"  # resolved to registrable parent
    ad = await db_session.scalar(select(AppDefinition).where(
        AppDefinition.source == 'manual', AppDefinition.name == 'Luma'))
    assert ad is not None and ad.is_category_only is False
    assert ad.category == "Security Cameras"
    dom = await db_session.scalar(select(AppDomain).where(
        AppDomain.app_id == ad.id, AppDomain.domain == "lumasurveillance.com"))
    assert dom is not None


async def test_classify_category_only_bucket(async_admin_client: AsyncClient, db_session):
    r = await async_admin_client.post("/api/classify", json={
        "domain": "cdn.example.com", "category": "CDN", "scope": "exact"})
    assert r.status_code == 200, r.text
    assert r.json()["domain"] == "cdn.example.com"
    ad = await db_session.scalar(select(AppDefinition).where(
        AppDefinition.source == 'manual', AppDefinition.is_category_only == True,
        AppDefinition.category == 'CDN'))
    assert ad is not None
    assert ad.slug == "manual-cat-cdn"


async def test_classify_appends_to_existing_app(async_admin_client: AsyncClient, db_session):
    await async_admin_client.post("/api/classify", json={
        "domain": "notion.so", "app_name": "Notion", "category": "Productivity", "scope": "exact"})
    await async_admin_client.post("/api/classify", json={
        "domain": "notion.com", "app_name": "Notion", "category": "Productivity", "scope": "exact"})
    defs = (await db_session.execute(select(AppDefinition).where(
        AppDefinition.source == 'manual', AppDefinition.name == 'Notion'))).scalars().all()
    assert len(defs) == 1  # one Notion def, not two
    cnt = await db_session.scalar(select(func.count()).select_from(AppDomain).where(
        AppDomain.app_id == defs[0].id))
    assert cnt == 2


async def test_unclassify_removes_and_empties(async_admin_client: AsyncClient, db_session):
    await async_admin_client.post("/api/classify", json={
        "domain": "solo.example.org", "category": "CDN", "scope": "exact"})
    # one category-only bucket now holds solo.example.org
    r = await async_admin_client.delete("/api/classify",
                                        params={"domain": "solo.example.org", "scope": "exact"})
    assert r.status_code == 200, r.text
    dom = await db_session.scalar(select(AppDomain).where(AppDomain.domain == "solo.example.org"))
    assert dom is None  # mapping removed
    # the bucket had only that domain -> def deleted
    ad = await db_session.scalar(select(AppDefinition).where(AppDefinition.slug == "manual-cat-cdn"))
    assert ad is None


async def test_unclassify_keeps_def_with_other_domains(async_admin_client: AsyncClient, db_session):
    await async_admin_client.post("/api/classify", json={
        "domain": "a.example.net", "app_name": "Acme", "scope": "exact"})
    await async_admin_client.post("/api/classify", json={
        "domain": "b.example.net", "app_name": "Acme", "scope": "exact"})
    await async_admin_client.delete("/api/classify",
                                    params={"domain": "a.example.net", "scope": "exact"})
    ad = await db_session.scalar(select(AppDefinition).where(
        AppDefinition.source == 'manual', AppDefinition.name == 'Acme'))
    assert ad is not None  # still has b.example.net
    cnt = await db_session.scalar(select(func.count()).select_from(AppDomain).where(
        AppDomain.app_id == ad.id))
    assert cnt == 1


async def test_classify_moves_domain_between_category_buckets(async_admin_client: AsyncClient, db_session):
    await async_admin_client.post("/api/classify", json={
        "domain": "move.example.com", "category": "CDN", "scope": "exact"})
    await async_admin_client.post("/api/classify", json={
        "domain": "move.example.com", "category": "Analytics", "scope": "exact"})
    rows = (await db_session.execute(select(AppDomain).where(
        AppDomain.domain == "move.example.com"))).scalars().all()
    assert len(rows) == 1  # exactly one manual mapping, not two
    ad = await db_session.scalar(select(AppDefinition).where(AppDefinition.id == rows[0].app_id))
    assert ad.category == "Analytics" and ad.is_category_only is True
    # old CDN bucket held only this domain -> pruned
    old = await db_session.scalar(select(AppDefinition).where(AppDefinition.slug == "manual-cat-cdn"))
    assert old is None


async def test_classify_moves_domain_from_one_app_to_another(async_admin_client: AsyncClient, db_session):
    await async_admin_client.post("/api/classify", json={
        "domain": "switch.example.com", "app_name": "AppA", "scope": "exact"})
    await async_admin_client.post("/api/classify", json={
        "domain": "switch.example.com", "app_name": "AppB", "scope": "exact"})
    rows = (await db_session.execute(select(AppDomain).where(
        AppDomain.domain == "switch.example.com"))).scalars().all()
    assert len(rows) == 1
    ad = await db_session.scalar(select(AppDefinition).where(AppDefinition.id == rows[0].app_id))
    assert ad.name == "AppB"
    appa = await db_session.scalar(select(AppDefinition).where(
        AppDefinition.source == 'manual', AppDefinition.name == 'AppA'))
    assert appa is None  # AppA emptied -> pruned


async def test_label_unlabeled_returns_registrable(async_admin_client: AsyncClient):
    r = await async_admin_client.get("/api/classify/label",
                                     params={"domain": "sub.unknownhost.com"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["registrable"] == "unknownhost.com"
    assert body["matched"] is False


async def test_label_reflects_manual_classification(async_admin_client: AsyncClient):
    await async_admin_client.post("/api/classify", json={
        "domain": "mapped.example.com", "app_name": "Mapped", "category": "Tools", "scope": "exact"})
    # reclassify runs in the background after POST; force it deterministically.
    # reclassify only labels domains observed in domain_stats_hourly, so seed one.
    from backend.service import get_service
    from backend.database import async_session_maker
    from backend.models import DomainStatsHourly, utcnow
    async with async_session_maker() as s:
        s.add(DomainStatsHourly(hour=utcnow(), server="t", domain="mapped.example.com",
                                total=1, blocked=0))
        await s.commit()
        await get_service().classification_service.reclassify(s)
    r = await async_admin_client.get("/api/classify/label", params={"domain": "mapped.example.com"})
    body = r.json()
    assert body["matched"] is True
    assert body["app_name"] == "Mapped"
    assert body["matched_source"] == "manual"


async def test_unclassify_rejects_overlong_domain(async_admin_client: AsyncClient):
    long_domain = "a" * 256 + ".com"
    r = await async_admin_client.delete("/api/classify",
                                        params={"domain": long_domain, "scope": "exact"})
    assert r.status_code == 422  # query param length cap, mirroring POST's 255 limit


async def test_label_rejects_overlong_domain(async_admin_client: AsyncClient):
    long_domain = "a" * 256 + ".com"
    r = await async_admin_client.get("/api/classify/label", params={"domain": long_domain})
    assert r.status_code == 422


async def test_suggestions_requires_auth(async_client: AsyncClient):
    r = await async_client.get("/api/classify/suggestions")
    assert r.status_code == 401


async def test_suggestions_readonly_allowed(async_readonly_client: AsyncClient):
    r = await async_readonly_client.get("/api/classify/suggestions")
    assert r.status_code == 200


async def test_suggestions_returns_apps_and_categories(async_admin_client: AsyncClient, db_session):
    db_session.add_all([
        AppDefinition(slug="app-notion", name="Notion", category="Productivity",
                      source="manual", enabled=True, is_category_only=False),
        AppDefinition(slug="manual-cat-cdn", name="CDN", category="CDN",
                      source="manual", enabled=True, is_category_only=True),
        AppDefinition(slug="adg-netflix", name="Netflix", category="Streaming",
                      source="adguard", enabled=True, is_category_only=False),
    ])
    await db_session.commit()
    r = await async_admin_client.get("/api/classify/suggestions")
    assert r.status_code == 200, r.text
    body = r.json()
    assert "Notion" in body["app_names"]
    assert "Netflix" in body["app_names"]
    assert "CDN" not in body["app_names"]
    assert set(["Productivity", "Streaming", "CDN"]).issubset(set(body["categories"]))


async def test_classify_reenables_disabled_manual_app(async_admin_client: AsyncClient, db_session):
    ad = AppDefinition(slug="app-notion", name="Notion", category="Productivity",
                       source="manual", enabled=False, is_category_only=False)
    db_session.add(ad)
    await db_session.commit()
    r = await async_admin_client.post("/api/classify", json={
        "domain": "notion.so", "app_name": "Notion", "scope": "exact"})
    assert r.status_code == 200, r.text
    await db_session.refresh(ad)
    assert ad.enabled is True  # matcher is enabled-only; a reused def must be re-enabled


async def test_classify_reenables_disabled_category_bucket(async_admin_client: AsyncClient, db_session):
    ad = AppDefinition(slug="manual-cat-cdn", name="CDN", category="CDN",
                       source="manual", enabled=False, is_category_only=True)
    db_session.add(ad)
    await db_session.commit()
    r = await async_admin_client.post("/api/classify", json={
        "domain": "cdn.example.com", "category": "CDN", "scope": "exact"})
    assert r.status_code == 200, r.text
    await db_session.refresh(ad)
    assert ad.enabled is True


async def test_threat_pseudo_app_is_not_suggested(async_admin_client, db_session):
    from backend.models import AppDefinition

    db_session.add(AppDefinition(slug='malware', name='Malware', category=None,
                                 source='qfeeds', enabled=True, is_category_only=False))
    await db_session.commit()

    r = await async_admin_client.get("/api/classify/suggestions")
    assert r.status_code == 200
    assert 'Malware' not in r.json()['app_names']


async def _feed_category(db_session, category: str) -> None:
    db_session.add(AppDefinition(slug="feed-app", name="Feed App", category=category, source="v2fly"))
    await db_session.commit()


async def test_classify_reuses_existing_category_spelling(async_admin_client: AsyncClient, db_session):
    await _feed_category(db_session, "Adult")

    r = await async_admin_client.post("/api/classify", json={
        "domain": "x.example.com", "app_name": "X", "category": " adult ", "scope": "exact"})

    assert r.json()["category"] == "Adult"
    ad = await db_session.scalar(select(AppDefinition).where(AppDefinition.name == "X"))
    assert ad.category == "Adult"


async def test_classify_category_only_reuses_existing_spelling(async_admin_client: AsyncClient, db_session):
    await _feed_category(db_session, "Adult")

    await async_admin_client.post("/api/classify", json={
        "domain": "y.example.com", "category": "ADULT", "scope": "exact"})

    ad = await db_session.scalar(select(AppDefinition).where(AppDefinition.is_category_only == True))  # noqa: E712
    assert (ad.name, ad.category) == ("Adult", "Adult")


async def test_classify_keeps_a_new_category_as_typed(async_admin_client: AsyncClient, db_session):
    await _feed_category(db_session, "Adult")

    r = await async_admin_client.post("/api/classify", json={
        "domain": "z.example.com", "category": "Home Lab", "scope": "exact"})

    assert r.json()["category"] == "Home Lab"
