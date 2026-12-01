"""Tests for backend.alerts.AlertEngine."""

from datetime import datetime, timezone

from sqlalchemy.ext.asyncio import AsyncSession

from backend.alerts import AlertEngine
from backend.ingestion import IngestedQuery
from backend.models import AlertRule, Query
from backend.tests.classifier_helpers import FakeClassifier


def _q(domain="example.com", status="OK", client_ip="192.168.1.10",
       client_hostname="laptop", server="pihole1",
       timestamp=None, answer_countries=None, answer_ips=None) -> IngestedQuery:
    return IngestedQuery(
        id=0,
        domain=domain,
        client_ip=client_ip,
        client_hostname=client_hostname,
        timestamp=timestamp or datetime.now(timezone.utc),
        query_type="A",
        status=status,
        server=server,
        answer_countries=answer_countries,
        answer_ips=answer_ips,
    )


def _rule(id=1, name="r", domain_pattern=None, client_ip_pattern=None,
          client_hostname_pattern=None, exclude_domains=None,
          exclude_client_ips=None,
          match_status="any", match_threat=False, match_countries=None,
          match_categories=None, cooldown_minutes=5, enabled=True) -> AlertRule:
    return AlertRule(
        id=id, name=name,
        domain_pattern=domain_pattern,
        client_ip_pattern=client_ip_pattern,
        client_hostname_pattern=client_hostname_pattern,
        exclude_domains=exclude_domains,
        exclude_client_ips=exclude_client_ips,
        cooldown_minutes=cooldown_minutes,
        match_status=match_status,
        match_threat=match_threat,
        match_countries=match_countries,
        match_categories=match_categories,
        enabled=enabled,
    )


# ---------------------------------------------------------------------------
# Pattern normalization & compilation
# ---------------------------------------------------------------------------

def test_pattern_normalization_adds_wildcards_for_bare_keyword():
    e = AlertEngine()
    assert e._normalize_pattern("google") == "*google*"


def test_pattern_normalization_leaves_explicit_wildcards():
    e = AlertEngine()
    assert e._normalize_pattern("*.adult.*") == "*.adult.*"
    assert e._normalize_pattern("*google") == "*google"  # already has wildcard, untouched


def test_compile_patterns_redos_protection_too_many_wildcards():
    # >10 wildcards must be rejected (logged + skipped).
    e = AlertEngine()
    nasty = "*" * 11 + "x"
    compiled = e._compile_patterns(nasty)
    assert compiled == []


def test_compile_patterns_empty_returns_empty():
    assert AlertEngine()._compile_patterns(None) == []
    assert AlertEngine()._compile_patterns("") == []
    assert AlertEngine()._compile_patterns("   ") == []


def test_compile_patterns_comma_separated_produces_multiple():
    e = AlertEngine()
    compiled = e._compile_patterns("google, facebook")
    assert len(compiled) == 2


# ---------------------------------------------------------------------------
# Match logic (pure — no DB)
# ---------------------------------------------------------------------------

async def test_domain_pattern_matches():
    e = AlertEngine()
    rule = _rule(domain_pattern="google")
    cached = {rule.id: await e._get_cached_patterns(rule)}
    matches = e._evaluate_query_against_rules(_q(domain="ads.google.com"), [rule], cached)
    assert matches == [rule.id]


async def test_domain_pattern_no_match():
    e = AlertEngine()
    rule = _rule(domain_pattern="google")
    cached = {rule.id: await e._get_cached_patterns(rule)}
    matches = e._evaluate_query_against_rules(_q(domain="example.com"), [rule], cached)
    assert matches == []


async def test_client_ip_pattern_match():
    e = AlertEngine()
    rule = _rule(client_ip_pattern="192.168.1.*", domain_pattern=None)
    cached = {rule.id: await e._get_cached_patterns(rule)}
    matches = e._evaluate_query_against_rules(_q(client_ip="192.168.1.42"), [rule], cached)
    assert matches == [rule.id]


async def test_all_patterns_must_match_when_set():
    # Combined: rule has all three patterns. AND across them.
    e = AlertEngine()
    rule = _rule(domain_pattern="google", client_ip_pattern="192.168.1.*",
                 client_hostname_pattern="laptop")
    cached = {rule.id: await e._get_cached_patterns(rule)}

    # All three match
    assert e._evaluate_query_against_rules(
        _q(domain="ads.google.com", client_ip="192.168.1.10", client_hostname="my-laptop"),
        [rule], cached) == [rule.id]

    # Hostname mismatches → no match
    assert e._evaluate_query_against_rules(
        _q(domain="ads.google.com", client_ip="192.168.1.10", client_hostname="desktop"),
        [rule], cached) == []


async def test_exclusion_patterns_comma_separated():
    e = AlertEngine()
    rule = _rule(domain_pattern="ads", exclude_domains="trusted.com, partner.com")
    cached = {rule.id: await e._get_cached_patterns(rule)}
    # Domain matches "ads" but is excluded → no match
    assert e._evaluate_query_against_rules(_q(domain="ads.partner.com"), [rule], cached) == []
    # Different domain, still matches
    assert e._evaluate_query_against_rules(_q(domain="ads.example.org"), [rule], cached) == [rule.id]


async def test_exclusion_patterns_legacy_json():
    # Backwards-compat: older rules may have JSON-array exclude_domains.
    import json
    e = AlertEngine()
    rule = _rule(domain_pattern="ads", exclude_domains=json.dumps(["trusted.com"]))
    cached = {rule.id: await e._get_cached_patterns(rule)}
    assert e._evaluate_query_against_rules(_q(domain="ads.trusted.com"), [rule], cached) == []


# ---------------------------------------------------------------------------
# match_status filter (the feature this whole arc was built around)
# ---------------------------------------------------------------------------

async def test_match_status_blocked_skips_allowed_queries():
    e = AlertEngine()
    rule = _rule(domain_pattern="google", match_status="blocked")
    cached = {rule.id: await e._get_cached_patterns(rule)}
    # status="OK" is not in BLOCKED_STATUSES → treated as allowed → skipped
    assert e._evaluate_query_against_rules(
        _q(domain="google.com", status="OK"), [rule], cached) == []


async def test_match_status_blocked_matches_blocked_queries():
    e = AlertEngine()
    rule = _rule(domain_pattern="google", match_status="blocked")
    cached = {rule.id: await e._get_cached_patterns(rule)}
    for blocked_status in ("GRAVITY", "BLOCKED", "REGEX", "EXTERNAL_BLOCKED_NULL"):
        assert e._evaluate_query_against_rules(
            _q(domain="google.com", status=blocked_status), [rule], cached) == [rule.id]


async def test_status_only_rule_matches_every_blocked_query():
    e = AlertEngine()
    rule = _rule(match_status="blocked")
    cached = {rule.id: await e._get_cached_patterns(rule)}
    assert e._evaluate_query_against_rules(
        _q(domain="ads.example.net", status="BLOCKED"), [rule], cached) == [rule.id]
    assert e._evaluate_query_against_rules(
        _q(domain="ads.example.net", status="OK"), [rule], cached) == []


async def test_match_status_allowed_skips_blocked_queries():
    e = AlertEngine()
    rule = _rule(domain_pattern="google", match_status="allowed")
    cached = {rule.id: await e._get_cached_patterns(rule)}
    assert e._evaluate_query_against_rules(
        _q(domain="google.com", status="GRAVITY"), [rule], cached) == []


async def test_match_status_allowed_matches_unknown_status():
    # Unknown status codes (any string not in BLOCKED_STATUSES) count as allowed.
    e = AlertEngine()
    rule = _rule(domain_pattern="google", match_status="allowed")
    cached = {rule.id: await e._get_cached_patterns(rule)}
    assert e._evaluate_query_against_rules(
        _q(domain="google.com", status="WEIRD_FUTURE_STATUS"), [rule], cached) == [rule.id]


async def test_match_status_any_ignores_status():
    e = AlertEngine()
    rule = _rule(domain_pattern="google", match_status="any")
    cached = {rule.id: await e._get_cached_patterns(rule)}
    for status in ("OK", "GRAVITY", "REGEX", "anything"):
        assert e._evaluate_query_against_rules(
            _q(domain="google.com", status=status), [rule], cached) == [rule.id]


# ---------------------------------------------------------------------------
# LRU cache eviction
# ---------------------------------------------------------------------------

async def test_pattern_cache_lru_eviction():
    e = AlertEngine()
    e._max_pattern_cache = 3  # shrink for the test
    rules = [_rule(id=i, domain_pattern=f"d{i}") for i in range(1, 5)]
    # Prime 4 rules → cache should hold only 3, oldest evicted.
    for r in rules:
        await e._get_cached_patterns(r)
    assert len(e._pattern_cache) == 3
    assert 1 not in e._pattern_cache  # oldest evicted
    assert {2, 3, 4} <= set(e._pattern_cache.keys())


async def test_pattern_cache_lru_promotes_on_reuse():
    e = AlertEngine()
    e._max_pattern_cache = 3
    rules = [_rule(id=i, domain_pattern=f"d{i}") for i in range(1, 4)]
    for r in rules:
        await e._get_cached_patterns(r)
    # Access rule 1 again → moves to MRU end.
    await e._get_cached_patterns(rules[0])
    # Now add rule 4 → rule 2 should be evicted (was now the LRU).
    await e._get_cached_patterns(_rule(id=4, domain_pattern="d4"))
    assert 2 not in e._pattern_cache
    assert 1 in e._pattern_cache


async def test_rule_lock_lru_eviction():
    e = AlertEngine()
    e._max_locks = 2
    await e._get_rule_lock(1)
    await e._get_rule_lock(2)
    await e._get_rule_lock(3)
    assert len(e._rule_locks) == 2
    assert 1 not in e._rule_locks


async def test_invalidate_cache_clears_specific_rule():
    e = AlertEngine()
    rule = _rule(domain_pattern="google")
    await e._get_cached_patterns(rule)
    assert rule.id in e._pattern_cache
    await e.invalidate_cache(rule.id)
    assert rule.id not in e._pattern_cache


async def test_invalidate_cache_clears_all():
    e = AlertEngine()
    for r in (_rule(id=1, domain_pattern="a"), _rule(id=2, domain_pattern="b")):
        await e._get_cached_patterns(r)
    await e.invalidate_cache()
    assert len(e._pattern_cache) == 0


# ---------------------------------------------------------------------------
# DB-bound: cooldown via try_record_alert
# ---------------------------------------------------------------------------

async def test_try_record_alert_respects_cooldown(db_session: AsyncSession):
    """First call records the alert; immediate second call returns None (cooldown)."""
    # Persist a query so query_id FK is satisfied
    q = Query(
        timestamp=datetime.now(timezone.utc),
        domain="ads.google.com",
        client_ip="192.168.1.10",
        server="pihole1",
        status="GRAVITY",
    )
    db_session.add(q)
    await db_session.commit()
    await db_session.refresh(q)

    e = AlertEngine()
    first = await e.try_record_alert(query_id=q.id, rule_id=1, cooldown_minutes=5)
    assert first is not None

    second = await e.try_record_alert(query_id=q.id, rule_id=1, cooldown_minutes=5)
    assert second is None  # in cooldown


async def test_try_record_alert_no_cooldown_always_records(db_session: AsyncSession):
    q = Query(
        timestamp=datetime.now(timezone.utc),
        domain="x", client_ip="1.1.1.1", server="s", status="OK",
    )
    db_session.add(q)
    await db_session.commit()
    await db_session.refresh(q)

    e = AlertEngine()
    a = await e.try_record_alert(query_id=q.id, rule_id=99, cooldown_minutes=0)
    b = await e.try_record_alert(query_id=q.id, rule_id=99, cooldown_minutes=0)
    assert a is not None and b is not None and a != b


async def test_evaluate_queries_empty_list():
    e = AlertEngine()
    assert await e.evaluate_queries([]) == []


async def test_broad_rule_hitting_its_cap_does_not_starve_other_rules(db_session):
    broad = AlertRule(name="every allowed", match_status="allowed", cooldown_minutes=5, enabled=True)
    narrow = AlertRule(name="tracker", domain_pattern="tracker.example", cooldown_minutes=5, enabled=True)
    db_session.add_all([broad, narrow])
    await db_session.commit()

    # More allowed queries than the cap, then one the narrow rule wants at the very end.
    queries = [_q(domain=f"site{i}.example.com") for i in range(1005)] + [_q(domain="tracker.example")]
    matches = await AlertEngine().evaluate_queries(queries)

    matched_by_rule: dict[int, list[str]] = {}
    for query, rule_ids in matches:
        for rid in rule_ids:
            matched_by_rule.setdefault(rid, []).append(query.domain)
    assert len(matched_by_rule[broad.id]) == 1000
    assert matched_by_rule[narrow.id] == ["tracker.example"]


# ---------------------------------------------------------------------------
# Client-IP exclusion matcher (pure)
# ---------------------------------------------------------------------------

def test_ip_exclude_exact_match_only():
    e = AlertEngine()
    m = e._compile_ip_excludes("10.0.0.5")
    assert m.matches("10.0.0.5")
    assert not m.matches("10.0.0.55")   # bare IP is exact, not substring
    assert not m.matches("110.0.0.5")


def test_ip_exclude_wildcard_match():
    e = AlertEngine()
    m = e._compile_ip_excludes("172.16.*")
    assert m.matches("172.16.4.9")
    assert not m.matches("172.17.0.1")


def test_ip_exclude_cidr_match():
    e = AlertEngine()
    m = e._compile_ip_excludes("192.168.1.0/24")
    assert m.matches("192.168.1.42")
    assert not m.matches("192.168.2.42")


def test_ip_exclude_ipv6_exact_and_cidr():
    e = AlertEngine()
    m = e._compile_ip_excludes("::1, fd00::/8")
    assert m.matches("::1")
    assert m.matches("fd12:3456::1")
    assert not m.matches("2001:db8::1")


def test_ip_exclude_ipv6_equivalent_textual_forms_match():
    # An exact IPv6 entry and the client IP may use different valid spellings of
    # the same address; both are canonicalized so they still match either way.
    e = AlertEngine()
    m = e._compile_ip_excludes("2001:0db8:0:0:0:0:0:1")  # expanded entry
    assert m.matches("2001:db8::1")                      # compressed client IP
    m2 = e._compile_ip_excludes("2001:db8::1")           # compressed entry
    assert m2.matches("2001:0db8:0:0:0:0:0:1")           # expanded client IP
    assert not m2.matches("2001:db8::2")                 # different address


def test_ip_exclude_mixed_list():
    e = AlertEngine()
    m = e._compile_ip_excludes("192.168.1.0/24, 10.0.0.5, 172.16.*")
    assert m.matches("192.168.1.7")
    assert m.matches("10.0.0.5")
    assert m.matches("172.16.9.9")
    assert not m.matches("8.8.8.8")


def test_ip_exclude_empty_is_noop():
    e = AlertEngine()
    assert e._compile_ip_excludes(None).is_empty
    assert e._compile_ip_excludes("").is_empty
    assert e._compile_ip_excludes("  ,  ").is_empty
    assert not e._compile_ip_excludes(None).matches("1.2.3.4")


def test_ip_exclude_malformed_entry_skipped_not_fatal():
    e = AlertEngine()
    # Bad CIDR is skipped; the valid exact entry still works (rule not disabled).
    m = e._compile_ip_excludes("not-an-ip/33, 10.0.0.5")
    assert m.matches("10.0.0.5")
    assert not m.matches("0.0.0.0")


def test_ip_exclude_unparseable_client_ip_no_match():
    e = AlertEngine()
    m = e._compile_ip_excludes("192.168.1.0/24")
    assert not m.matches("not-an-ip")
    assert not m.matches(None)
    assert not m.matches("")


# ---------------------------------------------------------------------------
# Client-IP exclusion — engine integration
# ---------------------------------------------------------------------------

async def test_exclude_client_ip_suppresses_match():
    e = AlertEngine()
    rule = _rule(domain_pattern="ads", exclude_client_ips="10.0.0.5")
    cached = {rule.id: await e._get_cached_patterns(rule)}
    assert e._evaluate_query_against_rules(
        _q(domain="ads.example.com", client_ip="10.0.0.5"), [rule], cached) == []
    assert e._evaluate_query_against_rules(
        _q(domain="ads.example.com", client_ip="10.0.0.6"), [rule], cached) == [rule.id]


async def test_exclude_client_ip_cidr_suppresses():
    e = AlertEngine()
    rule = _rule(domain_pattern="ads", exclude_client_ips="192.168.1.0/24")
    cached = {rule.id: await e._get_cached_patterns(rule)}
    assert e._evaluate_query_against_rules(
        _q(domain="ads.x.com", client_ip="192.168.1.99"), [rule], cached) == []
    assert e._evaluate_query_against_rules(
        _q(domain="ads.x.com", client_ip="192.168.2.99"), [rule], cached) == [rule.id]


async def test_exclude_client_ip_overrides_include_pattern():
    # Include client_ip_pattern matches, but the exclusion wins.
    e = AlertEngine()
    rule = _rule(domain_pattern=None, client_ip_pattern="10.0.0.*",
                 exclude_client_ips="10.0.0.5")
    cached = {rule.id: await e._get_cached_patterns(rule)}
    assert e._evaluate_query_against_rules(
        _q(client_ip="10.0.0.5"), [rule], cached) == []
    assert e._evaluate_query_against_rules(
        _q(client_ip="10.0.0.9"), [rule], cached) == [rule.id]


async def test_exclude_client_ip_none_is_noop():
    e = AlertEngine()
    rule = _rule(domain_pattern="ads", exclude_client_ips=None)
    cached = {rule.id: await e._get_cached_patterns(rule)}
    assert e._evaluate_query_against_rules(
        _q(domain="ads.example.com", client_ip="10.0.0.5"), [rule], cached) == [rule.id]


class _FakeClassificationService:
    def __init__(self, flagged):
        self.flagged = flagged
        self.calls = 0

    def match_threat(self, fqdn):
        self.calls += 1
        return ('malware', 'qfeeds') if fqdn in self.flagged else None


async def test_match_threat_fires_on_a_flagged_domain():
    engine = AlertEngine()
    rule = _rule(id=1, match_threat=True)
    patterns = {1: await engine._get_cached_patterns(rule)}
    assert engine._evaluate_query_against_rules(
        _q(domain='cdn.evil.com'), [rule], patterns, {'cdn.evil.com': 'malware'}) == [1]


async def test_match_threat_ignores_a_clean_domain():
    engine = AlertEngine()
    rule = _rule(id=1, match_threat=True)
    patterns = {1: await engine._get_cached_patterns(rule)}
    assert engine._evaluate_query_against_rules(
        _q(domain='good.com'), [rule], patterns, {}) == []


async def test_match_threat_composes_with_a_client_ip_pattern():
    engine = AlertEngine()
    rule = _rule(id=1, match_threat=True, client_ip_pattern='10.0.0.5')
    patterns = {1: await engine._get_cached_patterns(rule)}
    threats = {'evil.com': 'malware'}
    assert engine._evaluate_query_against_rules(
        _q(domain='evil.com', client_ip='10.0.0.5'), [rule], patterns, threats) == [1]
    assert engine._evaluate_query_against_rules(
        _q(domain='evil.com', client_ip='10.0.0.9'), [rule], patterns, threats) == []


async def test_match_threat_respects_exclude_domains():
    engine = AlertEngine()
    rule = _rule(id=1, match_threat=True, exclude_domains='["evil.com"]')
    patterns = {1: await engine._get_cached_patterns(rule)}
    assert engine._evaluate_query_against_rules(
        _q(domain='evil.com'), [rule], patterns, {'evil.com': 'malware'}) == []


async def test_match_threat_respects_exclude_client_ips():
    engine = AlertEngine()
    rule = _rule(id=1, match_threat=True, exclude_client_ips='10.0.0.5')
    patterns = {1: await engine._get_cached_patterns(rule)}
    assert engine._evaluate_query_against_rules(
        _q(domain='evil.com', client_ip='10.0.0.5'), [rule], patterns,
        {'evil.com': 'malware'}) == []


async def test_match_threat_respects_match_status():
    engine = AlertEngine()
    rule = _rule(id=1, match_threat=True, match_status='blocked')
    patterns = {1: await engine._get_cached_patterns(rule)}
    threats = {'evil.com': 'malware'}
    assert engine._evaluate_query_against_rules(
        _q(domain='evil.com', status='GRAVITY'), [rule], patterns, threats) == [1]
    assert engine._evaluate_query_against_rules(
        _q(domain='evil.com', status='OK'), [rule], patterns, threats) == []


async def test_non_threat_rule_is_unaffected_by_threat_data():
    engine = AlertEngine()
    rule = _rule(id=1, domain_pattern='good')
    patterns = {1: await engine._get_cached_patterns(rule)}
    assert engine._evaluate_query_against_rules(
        _q(domain='good.com'), [rule], patterns, {}) == [1]


async def test_match_threat_fails_closed_when_the_arg_is_omitted():
    """The default exists so the ~20 pre-existing direct calls keep working; it
    must make a threat rule match NOTHING, never everything."""
    engine = AlertEngine()
    rule = _rule(id=1, match_threat=True)
    patterns = {1: await engine._get_cached_patterns(rule)}
    assert engine._evaluate_query_against_rules(_q(domain='evil.com'), [rule], patterns) == []


def test_resolve_threats_maps_flagged_domains():
    svc = _FakeClassificationService({'evil.com'})
    engine = AlertEngine(svc)
    out = engine._resolve_threats([_rule(id=1, match_threat=True)],
                                  [_q(domain='evil.com'), _q(domain='good.com')])
    assert out == {'evil.com': 'malware'}


def test_resolve_threats_skips_the_matcher_when_no_rule_wants_it():
    svc = _FakeClassificationService({'evil.com'})
    engine = AlertEngine(svc)
    assert engine._resolve_threats([_rule(id=1)], [_q(domain='evil.com')]) == {}
    assert svc.calls == 0


def test_resolve_threats_without_an_injected_service():
    engine = AlertEngine()
    assert engine._resolve_threats([_rule(id=1, match_threat=True)],
                                   [_q(domain='evil.com')]) == {}


def test_resolve_threats_deduplicates_domains():
    svc = _FakeClassificationService({'evil.com'})
    engine = AlertEngine(svc)
    engine._resolve_threats([_rule(id=1, match_threat=True)], [_q(domain='evil.com')] * 5)
    assert svc.calls == 1


async def _countries_match(rule, query):
    engine = AlertEngine()
    patterns = {rule.id: await engine._get_cached_patterns(rule)}
    return engine._evaluate_query_against_rules(query, [rule], patterns)


async def test_match_countries_fires_when_an_answer_is_in_a_listed_country():
    rule = _rule(id=1, match_countries="CN")
    assert await _countries_match(rule, _q(answer_countries=["US", "CN"])) == [1]


async def test_match_countries_ignores_other_countries_and_unknown():
    rule = _rule(id=1, match_countries="CN,RU")
    assert await _countries_match(rule, _q(answer_countries=["US"])) == []
    assert await _countries_match(rule, _q(answer_countries=[])) == []
    assert await _countries_match(rule, _q(answer_countries=None)) == []


async def test_match_countries_composes_with_a_domain_pattern():
    rule = _rule(id=1, domain_pattern="shop", match_countries="CN")
    assert await _countries_match(rule, _q(domain="shop.example.com", answer_countries=["CN"])) == [1]
    assert await _countries_match(rule, _q(domain="other.example.com", answer_countries=["CN"])) == []


async def test_match_countries_respects_exclude_domains():
    rule = _rule(id=1, match_countries="CN", exclude_domains='["example.com"]')
    assert await _countries_match(rule, _q(domain="example.com", answer_countries=["CN"])) == []


async def test_match_countries_applies_to_stored_query_rows():
    rule = _rule(id=1, match_countries="CN")
    row = Query(domain="a.com", client_ip="10.0.0.1", server="s", status="OK",
                answer_countries=["CN"])
    assert await _countries_match(rule, row) == [1]
    row.answer_countries = ["US"]
    assert await _countries_match(rule, row) == []


async def test_editing_match_countries_takes_effect_after_invalidation():
    engine = AlertEngine()
    rule = _rule(id=1, match_countries="CN")
    await engine._get_cached_patterns(rule)
    rule.match_countries = "RU"
    await engine.invalidate_cache(1)
    patterns = {1: await engine._get_cached_patterns(rule)}
    assert patterns[1]["countries"] == {"RU"}
    assert engine._evaluate_query_against_rules(_q(answer_countries=["CN"]), [rule], patterns) == []


# ---------------------------------------------------------------------------
# Category matching: (category OR keyword), exclusions first
# ---------------------------------------------------------------------------

async def _eval(rule, query, categories):
    e = AlertEngine()
    cached = {rule.id: await e._get_cached_patterns(rule)}
    return e._evaluate_query_against_rules(query, [rule], cached, domain_categories=categories)


async def test_category_only_rule_matches_category():
    rule = _rule(match_categories="Adult")
    assert await _eval(rule, _q(domain="x.com"), {"x.com": "Adult"}) == [rule.id]


async def test_category_only_rule_ignores_other_category_and_unknown():
    rule = _rule(match_categories="Adult")
    assert await _eval(rule, _q(domain="x.com"), {"x.com": "Gambling"}) == []
    assert await _eval(rule, _q(domain="x.com"), {}) == []


async def test_category_or_keyword_either_fires():
    rule = _rule(match_categories="Adult", domain_pattern="porn")
    assert await _eval(rule, _q(domain="x.com"), {"x.com": "Adult"}) == [rule.id]
    assert await _eval(rule, _q(domain="porn.test"), {}) == [rule.id]
    assert await _eval(rule, _q(domain="news.test"), {"news.test": "News"}) == []


async def test_category_case_insensitive():
    rule = _rule(match_categories="adult")
    assert await _eval(rule, _q(domain="x.com"), {"x.com": "Adult"}) == [rule.id]


async def test_exclude_keyword_beats_category():
    rule = _rule(match_categories="Adult", exclude_domains="safe")
    assert await _eval(rule, _q(domain="safe.x.com"), {"safe.x.com": "Adult"}) == []


async def test_excluded_client_beats_category():
    rule = _rule(match_categories="Adult", exclude_client_ips="192.168.1.10")
    assert await _eval(rule, _q(domain="x.com"), {"x.com": "Adult"}) == []


async def test_category_ands_with_status_and_client():
    blocked_only = _rule(match_categories="Adult", match_status="blocked")
    assert await _eval(blocked_only, _q(domain="x.com", status="OK"), {"x.com": "Adult"}) == []
    one_client = _rule(match_categories="Adult", client_ip_pattern="10.0.0.5")
    assert await _eval(one_client, _q(domain="x.com"), {"x.com": "Adult"}) == []


async def test_no_categories_map_fails_closed():
    category_rule = _rule(id=1, match_categories="Adult")
    keyword_rule = _rule(id=2, domain_pattern="x")
    e = AlertEngine()
    cached = {r.id: await e._get_cached_patterns(r) for r in (category_rule, keyword_rule)}
    matches = e._evaluate_query_against_rules(
        _q(domain="x.com"), [category_rule, keyword_rule], cached, domain_categories=None)
    assert matches == [keyword_rule.id]


async def test_resolve_categories_skipped_without_category_rules():
    fake = FakeClassifier({"x.com": "Adult"})
    e = AlertEngine(fake)
    got = await e._resolve_categories([_rule(domain_pattern="x")], [_q(domain="x.com")])
    assert got == {}
    assert fake.calls == []


async def test_resolve_categories_looks_up_batch_in_one_call():
    fake = FakeClassifier({"x.com": "Adult"})
    e = AlertEngine(fake)
    got = await e._resolve_categories(
        [_rule(match_categories="Adult")], [_q(domain="x.com"), _q(domain="y.com")])
    assert got == {"x.com": "Adult"}
    assert fake.calls == [["x.com", "y.com"]]


async def test_resolve_categories_error_returns_empty(caplog):
    e = AlertEngine(FakeClassifier(error=RuntimeError("db down")))
    got = await e._resolve_categories([_rule(match_categories="Adult")], [_q(domain="x.com")])
    assert got == {}
    assert "db down" in caplog.text


async def test_evaluate_queries_fires_category_rule_from_live_definitions(db_session):
    from backend.classification_service import ClassificationService
    from backend.models import AppDefinition, AppDomain
    ad = AppDefinition(slug="adult", name="Adult", category="Adult", source="blocklist",
                       is_category_only=True)
    db_session.add(ad)
    await db_session.flush()
    db_session.add(AppDomain(domain="example.com", app_id=ad.id, is_wildcard=False))
    rule = AlertRule(name="cat", match_categories="adult", match_status="any", enabled=True)
    db_session.add(rule)
    await db_session.commit()

    e = AlertEngine(ClassificationService())
    matches = await e.evaluate_queries([_q(domain="cdn.example.com"), _q(domain="other.test")])
    assert [(q.domain, ids) for q, ids in matches] == [("cdn.example.com", [rule.id])]


class _DbFailingClassifier:
    """Fails inside the database, which aborts the transaction of the session it was given."""

    async def resolve_categories(self, db, domains):
        from sqlalchemy import text
        await db.execute(text("SELECT 1/0"))


async def test_failed_category_lookup_keeps_keyword_matches_in_recent_scan(db_session):
    db_session.add_all([
        AlertRule(name="kw", domain_pattern="needle", match_status="any", enabled=True),
        AlertRule(name="cat", match_categories="Adult", match_status="any", enabled=True),
        Query(timestamp=datetime.now(timezone.utc), domain="needle.test", client_ip="10.0.0.1",
              server="s", status="OK"),
    ])
    await db_session.commit()

    matches = await AlertEngine(_DbFailingClassifier()).check_recent_queries(minutes=5)
    assert [q.domain for q, _ in matches] == ["needle.test"]
