"""Tests for backend.database — migration runner and cleanup helpers."""

from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database import (
    _run_migrations,
    cleanup_old_queries,
    engine as production_engine,
)
from backend.models import InsightSource, Query


async def test_run_migrations_is_idempotent():
    """Running migrations twice must not error or duplicate columns."""
    async with production_engine.begin() as conn:
        await _run_migrations(conn)
    async with production_engine.begin() as conn:
        await _run_migrations(conn)


async def test_run_migrations_actually_adds_missing_column():
    """Drop the migrated column, run the migration, verify it comes back
    with the documented NOT NULL + DEFAULT.

    This is the only test that exercises the migration's add-column branch.
    create_all() builds the table from models.py with `default='any'` (a
    Python-side INSERT-time default, NOT a SQL DEFAULT clause), so we can't
    rely on the fresh test DB to prove the migration sets the server default.
    """
    async with production_engine.begin() as conn:
        # Drop and re-add to simulate an older DB that predates the migration.
        await conn.execute(text("ALTER TABLE alert_rules DROP COLUMN match_status"))

        # Sanity: column is really gone before the migration runs.
        result = await conn.execute(text(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_name = 'alert_rules' AND column_name = 'match_status'"
        ))
        assert result.fetchone() is None

        await _run_migrations(conn)

        result = await conn.execute(text(
            "SELECT is_nullable, column_default FROM information_schema.columns "
            "WHERE table_name = 'alert_rules' AND column_name = 'match_status'"
        ))
        row = result.fetchone()
        assert row is not None, "_run_migrations did not add match_status back"
        is_nullable, default = row
        assert is_nullable == "NO", "migration must set NOT NULL"
        assert "'any'" in (default or ""), f"migration must set DEFAULT 'any', got {default!r}"


async def test_cleanup_old_queries_deletes_old_preserves_recent(db_session: AsyncSession):
    now = datetime.now(timezone.utc)
    old = Query(
        timestamp=now - timedelta(days=90),
        domain="old.example.com", client_ip="1.1.1.1", server="s", status="OK",
    )
    recent = Query(
        timestamp=now - timedelta(days=5),
        domain="recent.example.com", client_ip="2.2.2.2", server="s", status="OK",
    )
    db_session.add_all([old, recent])
    await db_session.commit()

    deleted = await cleanup_old_queries(days=60)
    assert deleted == 1

    # Verify recent row survived
    from sqlalchemy import select
    remaining = (await db_session.execute(select(Query.domain))).scalars().all()
    assert "recent.example.com" in remaining
    assert "old.example.com" not in remaining


async def test_cleanup_old_queries_zero_when_all_recent(db_session: AsyncSession):
    db_session.add(Query(
        timestamp=datetime.now(timezone.utc),
        domain="x", client_ip="1.1.1.1", server="s", status="OK",
    ))
    await db_session.commit()
    assert await cleanup_old_queries(days=60) == 0


async def test_cleanup_old_queries_empty_table():
    assert await cleanup_old_queries(days=60) == 0


async def test_blocklist_source_to_dict(db_session):
    src = InsightSource(
        name="L", url="https://e.com/l.txt", kind="hosts", category="Ads & Tracking",
        format="domains", license="GPL-3.0", enabled=True,
    )
    db_session.add(src)
    await db_session.commit()
    await db_session.refresh(src)
    d = src.to_dict()
    assert d["name"] == "L"
    assert d["category"] == "Ads & Tracking"
    assert d["format"] == "domains"
    assert d["enabled"] is True
    assert d["last_fetched_at"] is None
    assert d["domain_count"] is None
    assert d["created_at"] is not None and d["updated_at"] is not None


async def test_ensure_insight_sources_idempotent(db_session):
    from backend.database import ensure_insight_sources
    from backend.constants import DEFAULT_INSIGHT_SOURCES
    from backend.models import InsightSource

    expected = len(DEFAULT_INSIGHT_SOURCES)
    n1 = await ensure_insight_sources()
    assert n1 == expected
    n2 = await ensure_insight_sources()
    assert n2 == 0  # insert-if-missing keyed on url

    cnt = await db_session.scalar(select(func.count()).select_from(InsightSource))
    assert cnt == expected
    kinds = set((await db_session.execute(select(InsightSource.kind))).scalars())
    assert kinds == {"adguard", "dnsmon", "hosts", "v2fly", "qfeeds"}


async def test_ensure_insight_sources_no_duplicate_singleton_on_url_change(db_session):
    from backend.database import ensure_insight_sources
    from backend.models import InsightSource
    from sqlalchemy import update

    await ensure_insight_sources()  # seeds AdGuard/DNSMon/Hagezi
    # Simulate an admin editing the AdGuard URL via the panel.
    await db_session.execute(update(InsightSource)
                             .where(InsightSource.kind == 'adguard')
                             .values(url='https://example.com/my-custom-feed.json'))
    await db_session.commit()

    added = await ensure_insight_sources()  # must NOT insert a 2nd adguard row
    assert added == 0
    cnt = await db_session.scalar(select(func.count()).select_from(InsightSource)
                                  .where(InsightSource.kind == 'adguard'))
    assert cnt == 1


async def test_ensure_insight_sources_seeds_v2fly_once(db_session):
    from sqlalchemy import select
    from backend.database import ensure_insight_sources
    from backend.models import InsightSource

    await ensure_insight_sources()
    await ensure_insight_sources()  # second run must not duplicate the singleton

    rows = (await db_session.execute(
        select(InsightSource).where(InsightSource.kind == 'v2fly'))).scalars().all()
    assert len(rows) == 1
    assert rows[0].enabled is True
    assert rows[0].license == 'MIT'


async def test_threat_migrations_add_missing_columns():
    """Drop each new column, re-run migrations, verify each comes back.

    Asserting the columns merely exist would pass vacuously: create_all() builds
    them from models.py whether or not the Migration entries are present.
    """
    columns = [
        ('domain_labels', 'threat_type', 'YES'),
        ('domain_labels', 'threat_source', 'YES'),
        ('insight_sources', 'api_key', 'YES'),
        ('insight_sources', 'last_error', 'YES'),
        ('insight_sources', 'domain_count_high_water', 'YES'),
        ('alert_rules', 'match_threat', 'NO'),
        ('alert_rules', 'match_countries', 'YES'),
        ('alert_rules', 'match_categories', 'YES'),
        ('insight_sources', 'shrink_candidate_count', 'YES'),
        ('insight_sources', 'shrink_streak', 'YES'),
        ('insight_sources', 'shrink_candidate_since', 'YES'),
    ]
    async with production_engine.begin() as conn:
        for table, column, _ in columns:
            await conn.execute(text(f"ALTER TABLE {table} DROP COLUMN {column}"))
            gone = await conn.execute(text(
                "SELECT 1 FROM information_schema.columns "
                "WHERE table_name = :t AND column_name = :c"), {'t': table, 'c': column})
            assert gone.fetchone() is None, f"{table}.{column} should be dropped"

        await _run_migrations(conn)

        for table, column, nullable in columns:
            back = await conn.execute(text(
                "SELECT is_nullable FROM information_schema.columns "
                "WHERE table_name = :t AND column_name = :c"), {'t': table, 'c': column})
            row = back.fetchone()
            assert row is not None, f"migration did not add {table}.{column}"
            assert row[0] == nullable, f"{table}.{column} nullability drifted"


async def test_migration_repoints_the_stale_hagezi_url():
    """Upstream deleted domains/; hosts rows key on url, so a plain reseed would
    add a second row instead of fixing the existing one.

    Seeds its own row: the suite truncates between tests, so it cannot assume
    the seeded Hagezi row is present."""
    from backend.constants import HAGEZI_FEED_URL
    stale = ("https://raw.githubusercontent.com/hagezi/dns-blocklists"
             "/main/domains/pro.plus.txt")
    async with production_engine.begin() as conn:
        # url is uniquely indexed and this test does not use db_session, so it
        # must not depend on an earlier test having truncated the table.
        await conn.execute(text(
            "DELETE FROM insight_sources WHERE url IN (:old, :new)"),
            {'old': stale, 'new': HAGEZI_FEED_URL})
        await conn.execute(text(
            "INSERT INTO insight_sources (name, url, kind, category, format, enabled) "
            "VALUES ('stale-hagezi', :u, 'hosts', 'Ads & Tracking', 'domains', true)"),
            {'u': stale})
        await _run_migrations(conn)
        url = (await conn.execute(text(
            "SELECT url FROM insight_sources WHERE name = 'stale-hagezi'"))).scalar()
        await conn.execute(text(
            "DELETE FROM insight_sources WHERE name = 'stale-hagezi'"))
    assert url == HAGEZI_FEED_URL


async def test_hagezi_migration_survives_a_duplicate_new_url():
    """url is uniquely indexed and this runs inside init_db's transaction, so a
    blind UPDATE would raise and leave the app unable to start.

    Where both urls exist the OPERATOR's row must win: the new-url row is the
    machine-seeded default, while theirs may carry a deliberate enabled=false.
    """
    from backend.constants import HAGEZI_FEED_URL
    stale = ("https://raw.githubusercontent.com/hagezi/dns-blocklists"
             "/main/domains/pro.plus.txt")
    async with production_engine.begin() as conn:
        await conn.execute(text(
            "DELETE FROM insight_sources WHERE url IN (:old, :new)"),
            {'old': stale, 'new': HAGEZI_FEED_URL})
        # seeded default (enabled) vs the operator's row (deliberately disabled)
        for name, url, enabled in [('seeded', HAGEZI_FEED_URL, True),
                                   ('operator', stale, False)]:
            await conn.execute(text(
                "INSERT INTO insight_sources (name, url, kind, category, format, enabled) "
                "VALUES (:n, :u, 'hosts', 'Ads & Tracking', 'domains', :e)"),
                {'n': name, 'u': url, 'e': enabled})

        await _run_migrations(conn)          # must not raise

        rows = (await conn.execute(text(
            "SELECT name, enabled FROM insight_sources WHERE url = :u"),
            {'u': HAGEZI_FEED_URL})).all()
        stale_left = (await conn.execute(text(
            "SELECT count(*) FROM insight_sources WHERE url = :u"), {'u': stale})).scalar()
        await conn.execute(text(
            "DELETE FROM insight_sources WHERE name IN ('seeded', 'operator')"))

    assert rows == [('operator', False)], "the operator's row and its settings must survive"
    assert stale_left == 0
