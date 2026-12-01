import ipaddress
from datetime import timedelta

from sqlalchemy import Text, and_, func, literal, select, union
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.ext.asyncio import AsyncSession

from .models import AppDefinition, DomainLabel, Query, utcnow


async def known_categories(db: AsyncSession) -> list[str]:
    stmt = union(
        select(DomainLabel.category).where(DomainLabel.category.isnot(None)),
        select(AppDefinition.category).where(AppDefinition.category.isnot(None)),
    )
    return sorted((await db.execute(stmt)).scalars())


async def canonical_category(db: AsyncSession, category: str) -> str | None:
    wanted = category.lower()
    return next((c for c in await known_categories(db) if c.lower() == wanted), None)


def _like_pattern(keyword: str) -> str:
    escaped = keyword.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')
    return f'%{escaped}%'


def _sort_key(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> tuple[int, int]:
    return net.version, int(net.network_address)


async def collect_export_ips(db: AsyncSession, category: str, exclude: list[str],
                             prefix24: bool, days: int) -> list[str]:
    # Driving from the category's domains keeps Postgres on ix_queries_domain; a plain
    # join to domain_labels seq-scans every query in the window.
    category_domains = select(DomainLabel.domain).where(
        func.lower(DomainLabel.category) == func.lower(literal(category))).scalar_subquery()
    patterns = [_like_pattern(k.lower()) for k in exclude]
    conditions = [
        Query.domain == func.any(func.array(category_domains)),
        Query.timestamp >= utcnow() - timedelta(days=days),
        Query.answer_ips.isnot(None),
    ]
    if patterns:
        # NOT LIKE ALL = matches none of the patterns (NOT LIKE ANY would keep a domain missing just one).
        # Postgres rejects ESCAPE with ALL/ANY; backslash is already its default LIKE escape.
        conditions.append(func.lower(Query.domain).notlike(func.all(literal(patterns, ARRAY(Text)))))
    stmt = select(func.unnest(Query.answer_ips)).where(and_(*conditions)).distinct()

    networks = set()
    for value in (await db.execute(stmt)).scalars():
        ip = ipaddress.ip_address(str(value))
        if not ip.is_global:
            continue
        if prefix24 and ip.version == 4:
            networks.add(ipaddress.ip_network(f'{ip}/24', strict=False))
        else:
            networks.add(ipaddress.ip_network(ip))

    return [str(net) if net.prefixlen != net.max_prefixlen else str(net.network_address)
            for net in sorted(networks, key=_sort_key)]


def format_entries(entries: list[str]) -> str:
    return ''.join(f'{entry}\n' for entry in entries)
