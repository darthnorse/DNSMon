import json

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import PlainTextResponse
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from ..auth import get_current_user, require_admin
from ..database import get_db
from ..ip_export import canonical_category, collect_export_ips, describe_entries, format_entries, known_categories
from ..models import IpExport, SettingsChangelog, User
from ..schemas import IpExportCreate, IpExportPreview, IpExportUpdate

router = APIRouter(tags=["ip-exports"])

BOOKKEEPING_FIELDS = ('id', 'created_at', 'updated_at')


def _settings_json(row: IpExport) -> str:
    return json.dumps({k: v for k, v in row.to_dict().items() if k not in BOOKKEEPING_FIELDS})


def _log_change(db: AsyncSession, name: str, old: str | None, new: str | None) -> None:
    db.add(SettingsChangelog(setting_key=f"ip_export:{name}", old_value=old, new_value=new,
                             change_type='ip_export', requires_restart=False))


async def _require_known_category(db: AsyncSession, category: str) -> str:
    canonical = await canonical_category(db, category)
    if canonical is None:
        raise HTTPException(status_code=400, detail=f"Unknown category: {category}")
    return canonical


async def _get_or_404(db: AsyncSession, export_id: int) -> IpExport:
    row = await db.get(IpExport, export_id)
    if row is None:
        raise HTTPException(status_code=404, detail="IP export not found")
    return row


async def _commit_unique_name(db: AsyncSession) -> None:
    try:
        await db.commit()
    except IntegrityError:
        await db.rollback()
        raise HTTPException(status_code=409, detail="An IP export with that name already exists")


@router.get("/api/export/ips/{name}", response_class=PlainTextResponse)
async def export_ips(
    name: str,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    row = (await db.execute(select(IpExport).where(IpExport.name == name.lower()))).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="IP export not found")
    entries = await collect_export_ips(db, row.category, row.exclude or [], row.prefix24, row.days)
    # A category that no longer exists must not look like "no traffic": an empty 200 would make the
    # firewall replace its alias with nothing. Checked after collecting, so a reclassify landing
    # between the two statements ends in a 409 rather than an empty list.
    if await canonical_category(db, row.category) is None:
        raise HTTPException(status_code=409, detail=f"Category '{row.category}' no longer exists")
    return PlainTextResponse(format_entries(entries))


@router.get("/api/ip-exports")
async def list_ip_exports(
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    rows = (await db.execute(select(IpExport).order_by(IpExport.name))).scalars()
    return [row.to_dict() for row in rows]


@router.get("/api/ip-exports/categories")
async def list_categories(
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    return await known_categories(db)


@router.post("/api/ip-exports/preview")
async def preview_ip_export(
    data: IpExportPreview,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    category = await _require_known_category(db, data.category)
    entries = await collect_export_ips(db, category, data.exclude, data.prefix24, data.days)
    return {"entries": entries, "count": len(entries)}


@router.post("/api/ip-exports/preview/domains")
async def preview_ip_export_domains(
    data: IpExportPreview,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    category = await _require_known_category(db, data.category)
    return await describe_entries(db, category, data.exclude, data.prefix24, data.days)


@router.post("/api/ip-exports", status_code=201)
async def create_ip_export(
    data: IpExportCreate,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_admin),
):
    values = data.model_dump()
    values['category'] = await _require_known_category(db, data.category)
    row = IpExport(**values)
    db.add(row)
    _log_change(db, row.name, None, _settings_json(row))
    await _commit_unique_name(db)
    await db.refresh(row)
    return row.to_dict()


@router.put("/api/ip-exports/{export_id}")
async def update_ip_export(
    export_id: int,
    data: IpExportUpdate,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_admin),
):
    row = await _get_or_404(db, export_id)
    old = _settings_json(row)
    changes = data.model_dump(exclude_unset=True)
    if 'category' in changes:
        changes['category'] = await _require_known_category(db, changes['category'])
    for key, value in changes.items():
        setattr(row, key, value)
    new = _settings_json(row)
    if new != old:
        _log_change(db, row.name, old, new)
    await _commit_unique_name(db)
    await db.refresh(row)
    return row.to_dict()


@router.delete("/api/ip-exports/{export_id}")
async def delete_ip_export(
    export_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_admin),
):
    row = await _get_or_404(db, export_id)
    _log_change(db, row.name, _settings_json(row), None)
    await db.delete(row)
    await db.commit()
    return {"message": "IP export deleted"}
