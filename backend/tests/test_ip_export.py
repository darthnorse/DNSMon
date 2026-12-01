from datetime import datetime, timedelta, timezone

from backend.ip_export import canonical_category, collect_export_ips, format_entries, known_categories
from backend.models import AppDefinition, DomainLabel, Query

NOW = datetime.now(timezone.utc).replace(microsecond=0)


async def _label(db_session, domain: str, category: str | None = "Adult") -> None:
    db_session.add(DomainLabel(domain=domain, category=category))
    await db_session.commit()


async def _lookup(db_session, domain: str, answers: list[str] | None, age: timedelta = timedelta(0)) -> None:
    _lookup.n += 1
    db_session.add(Query(timestamp=NOW - age - timedelta(seconds=_lookup.n), domain=domain,
                         client_ip="192.168.1.20", server="adguard1", answer_ips=answers))
    await db_session.commit()


_lookup.n = 0


async def _collect(db_session, category: str = "Adult", exclude: list[str] | None = None,
                   prefix24: bool = False, days: int = 30) -> list[str]:
    return await collect_export_ips(db_session, category, exclude or [], prefix24, days)


async def test_distinct_answer_ips_of_category(db_session):
    await _label(db_session, "a.example")
    await _label(db_session, "b.example")
    await _label(db_session, "social.example", "Social")
    await _lookup(db_session, "a.example", ["1.1.1.1"])
    await _lookup(db_session, "b.example", ["1.1.1.1", "8.8.8.8"])
    await _lookup(db_session, "social.example", ["9.9.9.9"])

    assert await _collect(db_session) == ["1.1.1.1", "8.8.8.8"]


async def test_category_match_ignores_case(db_session):
    await _label(db_session, "a.example", "Adult")
    await _lookup(db_session, "a.example", ["1.1.1.1"])

    assert await _collect(db_session, "adult") == ["1.1.1.1"]


async def test_exclusion_is_per_lookup(db_session):
    for domain in ("img.cdn-adult.example", "cdn.adult.example", "www.adult.example"):
        await _label(db_session, domain)
    await _lookup(db_session, "img.cdn-adult.example", ["1.1.1.1"])
    await _lookup(db_session, "cdn.adult.example", ["8.8.8.8"])
    await _lookup(db_session, "www.adult.example", ["1.1.1.1"])

    assert await _collect(db_session, exclude=["cdn"]) == ["1.1.1.1"]


async def test_exclusion_escapes_like_wildcards(db_session):
    await _label(db_session, "axb.example")
    await _label(db_session, "a_b.example")
    await _lookup(db_session, "axb.example", ["1.1.1.1"])
    await _lookup(db_session, "a_b.example", ["8.8.8.8"])

    assert await _collect(db_session, exclude=["a_b"]) == ["1.1.1.1"]


async def test_prefix24_merges_and_keeps_ipv6(db_session):
    await _label(db_session, "a.example")
    await _lookup(db_session, "a.example", ["152.233.100.1", "152.233.100.15", "2606:4700::1111"])

    assert await _collect(db_session, prefix24=True) == ["152.233.100.0/24", "2606:4700::1111"]


async def test_sorted_ipv4_numeric_then_ipv6(db_session):
    await _label(db_session, "a.example")
    await _lookup(db_session, "a.example", ["9.9.9.9", "80.1.1.1", "2606:4700::1111", "8.8.8.8"])

    assert await _collect(db_session) == ["8.8.8.8", "9.9.9.9", "80.1.1.1", "2606:4700::1111"]


async def test_non_global_addresses_dropped(db_session):
    await _label(db_session, "a.example")
    await _lookup(db_session, "a.example", ["127.0.0.1", "192.168.1.10", "100.64.0.1", "169.254.1.1",
                                            "fd00::1", "::ffff:192.168.1.10", "8.8.8.8"])

    assert await _collect(db_session, prefix24=True) == ["8.8.8.0/24"]


async def test_days_window(db_session):
    await _label(db_session, "a.example")
    await _lookup(db_session, "a.example", ["1.1.1.1"], age=timedelta(days=3))

    assert await _collect(db_session, days=2) == []
    assert await _collect(db_session, days=4) == ["1.1.1.1"]


async def test_blocked_and_unanswered_contribute_nothing(db_session):
    await _label(db_session, "a.example")
    await _lookup(db_session, "a.example", None)
    await _lookup(db_session, "a.example", [])

    assert await _collect(db_session) == []


async def test_known_categories_come_from_labels_only(db_session):
    await _label(db_session, "a.example", "Adult")
    await _label(db_session, "x.example", None)
    db_session.add(AppDefinition(slug="g", name="G", category="Gaming", source="manual", enabled=False))
    await db_session.commit()

    assert await known_categories(db_session) == ["Adult"]


async def test_known_categories_list_case_variants_once(db_session):
    await _label(db_session, "a.example", "Adult")
    await _label(db_session, "b.example", "Adult")
    await _label(db_session, "c.example", "adult")

    assert await known_categories(db_session) == ["Adult"]
    assert await canonical_category(db_session, "ADULT") == "Adult"


async def test_canonical_category(db_session):
    await _label(db_session, "a.example", "Adult")

    assert await canonical_category(db_session, "ADULT") == "Adult"
    assert await canonical_category(db_session, "nope") is None


def test_format_entries():
    assert format_entries([]) == ""
    assert format_entries(["a", "b"]) == "a\nb\n"


async def test_exclusion_drops_a_domain_matching_any_keyword(db_session):
    await _label(db_session, "thumb.example")
    await _label(db_session, "www.example")
    await _lookup(db_session, "thumb.example", ["8.8.8.8"])
    await _lookup(db_session, "www.example", ["1.1.1.1"])

    assert await _collect(db_session, exclude=["cdn", "thumb"]) == ["1.1.1.1"]


async def test_category_matches_when_python_and_postgres_lowercase_differently(db_session):
    await _label(db_session, "a.example", "İzmir")
    await _lookup(db_session, "a.example", ["1.1.1.1"])

    assert await _collect(db_session, "İzmir") == ["1.1.1.1"]


async def test_multicast_and_site_local_dropped(db_session):
    await _label(db_session, "a.example")
    await _lookup(db_session, "a.example", ["224.0.0.1", "239.1.2.3", "ff02::1", "ff0e::1", "fec0::1", "8.8.8.8"])

    assert await _collect(db_session, prefix24=True) == ["8.8.8.0/24"]


async def test_canonical_category_ignores_app_definition_only_categories(db_session):
    db_session.add(AppDefinition(slug="g", name="G", category="Gaming", source="manual", enabled=False))
    await db_session.commit()

    assert await canonical_category(db_session, "Gaming") is None
