"""Per-batch category lookup the alert engine and notifier use."""

from backend import classification_service as cs
from backend.classification_service import ClassificationService
from backend.models import AppDefinition, AppDomain


async def _define(db, domains, category, source='blocklist', name=None,
                  category_only=True, enabled=True, wildcard=False):
    ad = AppDefinition(slug=name or f"{source}-{category}", name=name or str(category),
                       category=category, source=source, enabled=enabled,
                       is_category_only=category_only)
    db.add(ad)
    await db.flush()
    for d in domains:
        db.add(AppDomain(domain=d, app_id=ad.id, is_wildcard=wildcard))
    await db.commit()
    return ad


async def test_resolves_by_parent_suffix(db_session):
    await _define(db_session, ['example.com'], 'Adult')
    got = await ClassificationService().resolve_categories(db_session, ['cdn.example.com'])
    assert got == {'cdn.example.com': 'Adult'}


async def test_unmatched_domain_absent(db_session):
    await _define(db_session, ['example.com'], 'Adult')
    assert await ClassificationService().resolve_categories(db_session, ['nothing.test']) == {}


async def test_empty_input_returns_empty(db_session):
    assert await ClassificationService().resolve_categories(db_session, []) == {}


async def test_mixed_case_and_trailing_dot(db_session):
    await _define(db_session, ['example.com'], 'Adult')
    got = await ClassificationService().resolve_categories(db_session, ['Cdn.Example.COM.'])
    assert got == {'Cdn.Example.COM.': 'Adult'}


async def test_ranking_matches_domain_matcher(db_session):
    await _define(db_session, ['example.com'], 'Streaming', source='adguard',
                  name='ExampleTV', category_only=False)
    await _define(db_session, ['example.com'], 'Adult')
    got = await ClassificationService().resolve_categories(db_session, ['example.com'])
    assert got == {'example.com': 'Streaming'}


async def test_more_specific_suffix_wins_same_tier(db_session):
    await _define(db_session, ['example.com'], 'Adult')
    await _define(db_session, ['a.example.com'], 'Gambling')
    got = await ClassificationService().resolve_categories(db_session, ['a.example.com'])
    assert got == {'a.example.com': 'Gambling'}


async def test_ignores_threat_disabled_and_wildcard(db_session):
    await _define(db_session, ['threat.com'], 'Malware', source='qfeeds')
    await _define(db_session, ['off.com'], 'Adult', enabled=False)
    await _define(db_session, ['wild.com'], 'Gambling', wildcard=True)
    got = await ClassificationService().resolve_categories(
        db_session, ['threat.com', 'off.com', 'wild.com'])
    assert got == {}


async def test_null_category_absent(db_session):
    await _define(db_session, ['example.com'], None, source='adguard',
                  name='NoCat', category_only=False)
    assert await ClassificationService().resolve_categories(db_session, ['example.com']) == {}


async def test_chunking_resolves_all(db_session, monkeypatch):
    monkeypatch.setattr(cs, '_CATEGORY_LOOKUP_CHUNK', 2)
    parents = [f"p{i}.com" for i in range(5)]
    await _define(db_session, parents, 'Adult')
    domains = [f"www.{p}" for p in parents]
    got = await ClassificationService().resolve_categories(db_session, domains)
    assert got == {d: 'Adult' for d in domains}


async def test_duplicate_domains_matched_once(db_session, monkeypatch):
    await _define(db_session, ['example.com'], 'Adult')
    matched = []
    original = cs.DomainMatcher.match

    def spy(self, fqdn):
        matched.append(fqdn)
        return original(self, fqdn)
    monkeypatch.setattr(cs.DomainMatcher, 'match', spy)

    got = await ClassificationService().resolve_categories(
        db_session, iter(['a.example.com', 'a.example.com']))
    assert got == {'a.example.com': 'Adult'}
    assert matched == ['a.example.com']
