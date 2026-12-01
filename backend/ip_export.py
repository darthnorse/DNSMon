import ipaddress
from datetime import timedelta

from sqlalchemy import Text, and_, func, literal, select
from sqlalchemy.dialects.postgresql import ARRAY, INET
from sqlalchemy.ext.asyncio import AsyncSession

from .geoip import get_geoip
from .models import DomainLabel, Query, utcnow
from .utils import escape_sql_like, public_address

# Categories come from domain_labels only, not app_definitions: a category whose definitions are
# disabled has no labelled domains, and calling it "known" would turn its export into an empty 200.
# Case folding happens in Postgres on both sides so it agrees with collect_export_ips; case variants
# are one category, shown in the spelling most labels use.


def _most_used_spelling():
    return func.mode().within_group(DomainLabel.category)


async def known_categories(db: AsyncSession) -> list[str]:
    stmt = (select(_most_used_spelling())
            .where(DomainLabel.category.isnot(None))
            .group_by(func.lower(DomainLabel.category)))
    return sorted((await db.execute(stmt)).scalars())


async def canonical_category(db: AsyncSession, category: str) -> str | None:
    stmt = select(_most_used_spelling()).where(func.lower(DomainLabel.category) == func.lower(literal(category)))
    return (await db.execute(stmt)).scalar_one_or_none()


OTHER_DOMAIN_LIMIT = 20
DESCRIBE_HOST_LIMIT = 8192

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def _sort_key(net: Network) -> tuple[int, int]:
    return net.version, int(net.network_address)


def _entry_network(value: str, prefix24: bool) -> Network | None:
    ip = public_address(value)
    if ip is None:
        return None
    if prefix24 and ip.version == 4:
        return ipaddress.ip_network(f'{ip}/24', strict=False)
    return ipaddress.ip_network(ip)


def _entry_text(net: Network) -> str:
    return str(net) if net.prefixlen != net.max_prefixlen else str(net.network_address)


def _window_start(days: int):
    return utcnow() - timedelta(days=days)


def _text_array(values):
    # One array parameter instead of an expanding IN list, which binds one parameter per value
    # and fails past asyncpg's 32767 limit.
    return func.any(literal(list(values), ARRAY(Text)))


def _exclude_patterns(exclude: list[str]) -> list[str]:
    return [f'%{escape_sql_like(k.lower())}%' for k in exclude]


def _is_excluded(domain: str, exclude: list[str]) -> bool:
    """The same rule as the NOT LIKE '%keyword%' filter in _collect, for domains already in Python."""
    return any(k.lower() in domain.lower() for k in exclude)


def _entries_hit(answers, prefix24: bool) -> set[str]:
    return {_entry_text(net) for value in answers if (net := _entry_network(str(value), prefix24)) is not None}


async def _collect(db: AsyncSession, category: str, exclude: list[str], prefix24: bool, since) -> list[str]:
    # Driving from the category's domains keeps Postgres on ix_queries_domain; a plain
    # join to domain_labels seq-scans every query in the window.
    category_domains = select(DomainLabel.domain).where(
        func.lower(DomainLabel.category) == func.lower(literal(category))).scalar_subquery()
    patterns = _exclude_patterns(exclude)
    conditions = [
        Query.domain == func.any(func.array(category_domains)),
        Query.timestamp >= since,
        Query.answer_ips.isnot(None),
    ]
    if patterns:
        # NOT LIKE ALL = matches none of the patterns (NOT LIKE ANY would keep a domain missing just one).
        # Postgres rejects ESCAPE with ALL/ANY; backslash is already its default LIKE escape.
        conditions.append(func.lower(Query.domain).notlike(func.all(literal(patterns, ARRAY(Text)))))
    stmt = select(func.unnest(Query.answer_ips)).where(and_(*conditions)).distinct()

    networks = {net for value in (await db.execute(stmt)).scalars()
                if (net := _entry_network(str(value), prefix24)) is not None}
    return [_entry_text(net) for net in sorted(networks, key=_sort_key)]


async def collect_export_ips(db: AsyncSession, category: str, exclude: list[str],
                             prefix24: bool, days: int) -> list[str]:
    return await _collect(db, category, exclude, prefix24, _window_start(days))


async def describe_entries(db: AsyncSession, category: str, exclude: list[str], prefix24: bool, days: int,
                           max_hosts: int = DESCRIBE_HOST_LIMIT) -> dict:
    """For each export entry, the domains that resolved into it within the window: the category's own
    (marked when an exclusion drops them) and every other domain, so a shared range shows up."""
    since = _window_start(days)
    all_entries = await _collect(db, category, exclude, prefix24, since)
    # The lookup's cost follows the number of addresses checked: 32 /24s take about a second on dev,
    # 332 took 100 s. Later entries are left undescribed and the response says so.
    networks: dict[str, Network] = {}
    host_count = 0
    for entry in all_entries:
        net = ipaddress.ip_network(entry)
        if host_count + net.num_addresses > max_hosts:
            break
        networks[entry] = net
        host_count += net.num_addresses
    entries = list(networks)
    truncated = len(entries) < len(all_entries)
    hosts = [str(host) for net in networks.values() for host in net]

    counts: dict[str, dict[str, int]] = {entry: {} for entry in entries}
    if hosts:
        # Expanding each range to its host addresses lets the GIN index on answer_ips do the work;
        # matching ranges with << would scan every query in the window. The array sits in a subquery
        # because a visible array of thousands of addresses makes the planner pick a seq scan that
        # compares every row against all of them (minutes instead of about two seconds on 8M rows).
        host_array = select(literal(hosts, ARRAY(INET))).scalar_subquery()
        stmt = (select(Query.domain, Query.answer_ips, func.count())
                .where(Query.answer_ips.overlap(host_array), Query.timestamp >= since)
                .group_by(Query.domain, Query.answer_ips))
        for domain, answers, n in (await db.execute(stmt)).all():
            for entry in _entries_hit(answers, prefix24) & counts.keys():
                counts[entry][domain] = counts[entry].get(domain, 0) + n

    domains = {d for per_entry in counts.values() for d in per_entry}
    labels: dict[str, tuple[str | None, bool]] = {}
    if domains:
        is_own = func.lower(DomainLabel.category) == func.lower(literal(category))
        stmt = select(DomainLabel.domain, DomainLabel.category, is_own).where(
            DomainLabel.domain == _text_array(domains))
        labels = {d: (cat, bool(own)) for d, cat, own in (await db.execute(stmt)).all()}

    own_domains = {d for d, (_, own) in labels.items() if own}
    # A CDN's own hostname (thumb.site.example CNAME 123.rsc.cdn.example) is the same service, so it
    # counts with the category, but only on the ranges an exported lookup of its alias resolved into.
    cname_entries: dict[str, set[str]] = {}
    aliases = [d for d in own_domains if not _is_excluded(d, exclude)]
    if aliases:
        stmt = (select(Query.answer_cnames, Query.answer_ips).distinct()
                .where(Query.domain == _text_array(aliases), Query.answer_cnames.isnot(None),
                       Query.answer_ips.isnot(None), Query.timestamp >= since))
        for cnames, answers in (await db.execute(stmt)).all():
            hit = _entries_hit(answers, prefix24) & counts.keys()
            for target in cnames:
                cname_entries.setdefault(target, set()).update(hit)

    geoip = get_geoip()
    described = []
    for entry in entries:
        by_lookups = sorted(counts[entry].items(), key=lambda item: (-item[1], item[0]))
        via_cname = {d for d, _ in by_lookups if d not in own_domains and entry in cname_entries.get(d, ())}
        own = [{'domain': d, 'lookups': n, 'excluded': _is_excluded(d, exclude), 'via_cname': False}
               for d, n in by_lookups if d in own_domains]
        own += [{'domain': d, 'lookups': n, 'excluded': False, 'via_cname': True}
                for d, n in by_lookups if d in via_cname]
        other = [{'domain': d, 'category': labels.get(d, (None, False))[0], 'lookups': n}
                 for d, n in by_lookups if d not in own_domains and d not in via_cname]
        info = geoip.lookup(str(networks[entry].network_address))
        described.append({'entry': entry, 'org': info.org if info else None, 'own': own,
                          'other': other[:OTHER_DOMAIN_LIMIT], 'other_total': len(other)})
    return {'entries': described, 'truncated': truncated}


def format_entries(entries: list[str]) -> str:
    return ''.join(f'{entry}\n' for entry in entries)
