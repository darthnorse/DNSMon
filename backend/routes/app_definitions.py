from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select, func, delete, insert, literal
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from ..database import get_db
from ..models import User, AppDefinition, AppDomain, DomainLabel
from ..schemas import AppDefinitionCreate, AppDefinitionUpdate, AppDefinitionResponse, FeedStatusResponse
from ..auth import get_current_user, require_admin
from ..service import get_service
from ..constants import VALID_SOURCES, HIDDEN_APP_SOURCES
from ._background import run_in_background as _run_in_background

router = APIRouter(prefix="/api/app-definitions", tags=["app-definitions"])

# Sources listable via ?source= — VALID_SOURCES plus engine-only 'v2fly', whose
# rows appear in the list and should be filterable. 'blocklist' stays excluded:
# its pseudo-app carries ~546k domains.
LISTABLE_SOURCES = VALID_SOURCES | {'v2fly'}

# Feed tiers (v2fly especially) can carry thousands of domains per app; the list
# response previews a few and reports the true total in domain_count. Manual
# apps keep their full domain list — the UI edits them from this response.
_DOMAIN_PREVIEW_LIMIT = 5


async def _domains_for(db: AsyncSession, app_id: int) -> List[str]:
    rows = await db.execute(select(AppDomain.domain).where(AppDomain.app_id == app_id))
    return list(rows.scalars())


async def _slugify_unique(db: AsyncSession, name: str) -> str:
    base = ''.join(c if c.isalnum() else '-' for c in name.lower()).strip('-')[:90] or 'app'
    slug = base
    n = 1
    while await db.scalar(select(AppDefinition.id).where(
            AppDefinition.source == 'manual', AppDefinition.slug == slug)):
        n += 1
        slug = f"{base}-{n}"
    return slug


async def existing_category_spelling(db: AsyncSession, category: str | None,
                                     exclude_id: int | None = None) -> str | None:
    """Return the spelling a category already has, ignoring case, so a hand-typed "adult"
    joins "Adult" instead of starting a second category. A new category is kept as typed."""
    category = (category or '').strip() or None
    if category is None:
        return None
    stmt = select(func.mode().within_group(AppDefinition.category)).where(
        func.lower(AppDefinition.category) == func.lower(literal(category)))
    if exclude_id is not None:
        stmt = stmt.where(AppDefinition.id != exclude_id)
    return await db.scalar(stmt) or category


async def _reclassify_async():
    """Rebuild domain_labels after a definition change."""
    from ..database import async_session_maker
    svc = get_service().classification_service
    async with async_session_maker() as db:
        await svc.reclassify(db)


@router.get("", response_model=List[AppDefinitionResponse])
async def list_definitions(source: Optional[str] = None,
                           db: AsyncSession = Depends(get_db),
                           _: User = Depends(get_current_user)):
    if source and source not in LISTABLE_SOURCES:
        raise HTTPException(status_code=400, detail=f"Invalid source. Must be one of: {sorted(LISTABLE_SOURCES)}")
    # 'blocklist' is engine-only (absent from LISTABLE_SOURCES, so ?source=blocklist is
    # rejected above) and its pseudo-app carries ~546k domains — keep it out of this list.
    stmt = select(AppDefinition).where(
        AppDefinition.source.notin_(HIDDEN_APP_SOURCES)).order_by(AppDefinition.name)
    if source:
        stmt = stmt.where(AppDefinition.source == source)
    defs = (await db.execute(stmt)).scalars().all()
    manual_ids = [d.id for d in defs if d.source == 'manual']
    feed_ids = [d.id for d in defs if d.source != 'manual']
    domain_map: dict[int, list[str]] = {}
    count_map: dict[int, int] = {}
    if manual_ids:
        rows = await db.execute(select(AppDomain.app_id, AppDomain.domain)
                                .where(AppDomain.app_id.in_(manual_ids)))
        for app_id, domain in rows:
            domain_map.setdefault(app_id, []).append(domain)
    if feed_ids:
        rn = func.row_number().over(partition_by=AppDomain.app_id,
                                    order_by=AppDomain.id).label('rn')
        sub = (select(AppDomain.app_id, AppDomain.domain, rn)
               .where(AppDomain.app_id.in_(feed_ids)).subquery())
        rows = await db.execute(select(sub.c.app_id, sub.c.domain)
                                .where(sub.c.rn <= _DOMAIN_PREVIEW_LIMIT))
        for app_id, domain in rows:
            domain_map.setdefault(app_id, []).append(domain)
        counts = await db.execute(select(AppDomain.app_id, func.count())
                                  .where(AppDomain.app_id.in_(feed_ids))
                                  .group_by(AppDomain.app_id))
        count_map = dict(counts.all())
    out = [AppDefinitionResponse.model_validate(
        d.to_dict(domains=domain_map.get(d.id, []), domain_count=count_map.get(d.id)))
        for d in defs]
    return out


@router.post("", response_model=AppDefinitionResponse)
async def create_definition(payload: AppDefinitionCreate,
                            db: AsyncSession = Depends(get_db),
                            _: User = Depends(require_admin)):
    slug = await _slugify_unique(db, payload.name)
    ad = AppDefinition(slug=slug, name=payload.name,
                       category=await existing_category_spelling(db, payload.category),
                       source='manual', enabled=payload.enabled)
    db.add(ad)
    await db.flush()
    domains = [d.strip().lower() for d in payload.domains if d.strip()]
    if domains:
        await db.execute(insert(AppDomain),
                         [{'domain': d, 'app_id': ad.id, 'is_wildcard': '*' in d} for d in domains])
    try:
        await db.commit()
    except IntegrityError:
        await db.rollback()
        raise HTTPException(status_code=409, detail="An app with this name already exists")
    await db.refresh(ad)
    _run_in_background(_reclassify_async())
    return AppDefinitionResponse.model_validate(ad.to_dict(domains=domains))


@router.put("/{def_id}", response_model=AppDefinitionResponse)
async def update_definition(def_id: int, payload: AppDefinitionUpdate,
                            db: AsyncSession = Depends(get_db),
                            _: User = Depends(require_admin)):
    ad = await db.get(AppDefinition, def_id)
    # Managed via /api/insight-sources. A disable here would survive feed
    # refreshes (_replace_source keeps disabled slugs) and silently break matching.
    if not ad or ad.source in HIDDEN_APP_SOURCES:
        raise HTTPException(status_code=404, detail="App definition not found")

    data = payload.model_dump(exclude_unset=True)
    # `enabled` can be toggled on any source; other edits are manual-only.
    if ad.source != 'manual' and (set(data.keys()) - {'enabled'}):
        raise HTTPException(status_code=400,
                            detail="Only the 'enabled' flag can be changed on feed-sourced apps")

    if 'name' in data and data['name'] is not None:
        ad.name = data['name']
    if 'category' in data:
        ad.category = await existing_category_spelling(db, data['category'], exclude_id=ad.id)
    if 'enabled' in data and data['enabled'] is not None:
        ad.enabled = data['enabled']
    if 'domains' in data and data['domains'] is not None:
        await db.execute(delete(AppDomain).where(AppDomain.app_id == ad.id))
        domains = [d.strip().lower() for d in data['domains'] if d.strip()]
        if domains:
            await db.execute(insert(AppDomain),
                             [{'domain': d, 'app_id': ad.id, 'is_wildcard': '*' in d} for d in domains])
    await db.commit()
    await db.refresh(ad)
    _run_in_background(_reclassify_async())
    return AppDefinitionResponse.model_validate(ad.to_dict(domains=await _domains_for(db, ad.id)))


@router.delete("/{def_id}")
async def delete_definition(def_id: int, db: AsyncSession = Depends(get_db),
                            _: User = Depends(require_admin)):
    ad = await db.get(AppDefinition, def_id)
    if not ad:
        raise HTTPException(status_code=404, detail="App definition not found")
    if ad.source != 'manual':
        raise HTTPException(status_code=400, detail="Only manual app definitions can be deleted")
    await db.delete(ad)
    await db.commit()
    _run_in_background(_reclassify_async())
    return {"message": "App definition deleted"}


@router.get("/feed-status", response_model=FeedStatusResponse)
async def feed_status(db: AsyncSession = Depends(get_db), _: User = Depends(get_current_user)):
    manual = await db.scalar(select(func.count()).select_from(AppDefinition).where(
        AppDefinition.source == 'manual')) or 0
    labeled = await db.scalar(select(func.count()).select_from(DomainLabel).where(
        DomainLabel.app_id.isnot(None))) or 0
    # Feed-refresh recency: exclude 'manual' so an admin editing a manual app
    # definition doesn't read as a feed refresh.
    last = await db.scalar(select(func.max(AppDefinition.updated_at)).where(
        AppDefinition.source != 'manual'))
    return FeedStatusResponse(manual_app_count=manual, labeled_domain_count=labeled,
                              last_refreshed_at=last)


@router.post("/refresh")
async def refresh_feed(_: User = Depends(require_admin)):
    """Trigger a full source refresh + reclassify (admin).

    Deprecated: prefer POST /api/insight-sources/refresh. Both call run_full();
    this endpoint is retained for backward compatibility (external scripts) and
    is no longer used by the UI."""
    svc = get_service().classification_service
    _run_in_background(svc.run_full())
    return {"message": "Refresh started"}
