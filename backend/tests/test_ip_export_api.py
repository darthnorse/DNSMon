from datetime import datetime, timedelta, timezone

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.exc import DBAPIError

from backend.models import ApiKey, AppDefinition, DomainLabel, IpExport, Query, SettingsChangelog

NOW = datetime.now(timezone.utc).replace(microsecond=0)


async def _seed(db_session) -> None:
    db_session.add_all([
        DomainLabel(domain="www.adult.example", category="Adult"),
        DomainLabel(domain="cdn.adult.example", category="Adult"),
        DomainLabel(domain="quiet.example", category="Quiet"),
    ])
    db_session.add_all([
        Query(timestamp=NOW - timedelta(seconds=1), domain="www.adult.example", client_ip="192.168.1.20",
              server="adguard1", answer_ips=["8.8.8.8", "152.233.100.1"]),
        Query(timestamp=NOW - timedelta(seconds=2), domain="www.adult.example", client_ip="192.168.1.20",
              server="adguard1", answer_ips=["152.233.100.15"]),
        Query(timestamp=NOW - timedelta(seconds=3), domain="cdn.adult.example", client_ip="192.168.1.20",
              server="adguard1", answer_ips=["1.1.1.1"]),
    ])
    await db_session.commit()


async def _export(db_session, name: str = "adult-ssl", category: str = "Adult", **fields) -> IpExport:
    row = IpExport(name=name, category=category, **fields)
    db_session.add(row)
    await db_session.commit()
    await db_session.refresh(row)
    return row


async def test_export_returns_plain_text_lines(async_readonly_client: AsyncClient, db_session):
    await _seed(db_session)
    await _export(db_session)

    r = await async_readonly_client.get("/api/export/ips/adult-ssl")

    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/plain")
    assert r.text == "1.1.1.1\n8.8.8.8\n152.233.100.1\n152.233.100.15\n"


async def test_export_uses_saved_settings(async_readonly_client: AsyncClient, db_session):
    await _seed(db_session)
    await _export(db_session, exclude=["cdn"], prefix24=True)

    r = await async_readonly_client.get("/api/export/ips/adult-ssl")

    assert r.text == "8.8.8.0/24\n152.233.100.0/24\n"


async def test_export_name_is_case_insensitive(async_readonly_client: AsyncClient, db_session):
    await _seed(db_session)
    await _export(db_session)

    r = await async_readonly_client.get("/api/export/ips/Adult-SSL")

    assert r.status_code == 200
    assert "8.8.8.8" in r.text


async def test_export_unknown_name_404(async_readonly_client: AsyncClient):
    r = await async_readonly_client.get("/api/export/ips/nope")

    assert r.status_code == 404


async def test_export_category_gone_409(async_readonly_client: AsyncClient, db_session):
    await _seed(db_session)
    await _export(db_session, category="Removed")

    r = await async_readonly_client.get("/api/export/ips/adult-ssl")

    assert r.status_code == 409
    assert "Removed" in r.json()["detail"]


async def test_export_known_category_without_data_is_empty_200(async_readonly_client: AsyncClient, db_session):
    await _seed(db_session)
    await _export(db_session, category="Quiet")

    r = await async_readonly_client.get("/api/export/ips/adult-ssl")

    assert r.status_code == 200
    assert r.text == ""


async def test_export_requires_auth(async_client: AsyncClient, db_session):
    await _seed(db_session)
    await _export(db_session)

    r = await async_client.get("/api/export/ips/adult-ssl")

    assert r.status_code == 401


async def test_export_with_readonly_bearer_key(async_client: AsyncClient, db_session):
    await _seed(db_session)
    await _export(db_session)
    db_session.add(ApiKey(name="fw", key_hash=ApiKey.hash_key("fw-key"), key_prefix="fw-key", is_admin=False))
    await db_session.commit()

    r = await async_client.get("/api/export/ips/adult-ssl", headers={"Authorization": "Bearer fw-key"})

    assert r.status_code == 200
    assert "8.8.8.8" in r.text


async def test_export_database_error_is_not_an_empty_200(async_readonly_client: AsyncClient, db_session,
                                                         monkeypatch):
    await _seed(db_session)
    await _export(db_session)

    async def down(*_args, **_kwargs):
        raise DBAPIError("SELECT", {}, Exception("connection lost"))

    monkeypatch.setattr("backend.routes.ip_exports.collect_export_ips", down)

    with pytest.raises(DBAPIError):
        await async_readonly_client.get("/api/export/ips/adult-ssl")


async def test_create_list_update_delete(async_admin_client: AsyncClient, db_session):
    await _seed(db_session)

    created = await async_admin_client.post("/api/ip-exports", json={"name": "b-list", "category": "Adult"})
    await async_admin_client.post("/api/ip-exports", json={"name": "a-list", "category": "Quiet", "days": 7})
    assert created.status_code == 201
    body = created.json()
    assert (body["name"], body["category"], body["exclude"], body["prefix24"], body["days"]) == \
        ("b-list", "Adult", [], False, 30)

    listed = await async_admin_client.get("/api/ip-exports")
    assert [e["name"] for e in listed.json()] == ["a-list", "b-list"]

    updated = await async_admin_client.put(f"/api/ip-exports/{body['id']}", json={"prefix24": True, "days": 14})
    assert updated.status_code == 200
    assert (updated.json()["prefix24"], updated.json()["days"], updated.json()["name"]) == (True, 14, "b-list")

    deleted = await async_admin_client.delete(f"/api/ip-exports/{body['id']}")
    assert deleted.status_code == 200
    assert (await async_admin_client.delete(f"/api/ip-exports/{body['id']}")).status_code == 404


async def test_create_normalises_name_and_exclude(async_admin_client: AsyncClient, db_session):
    await _seed(db_session)

    r = await async_admin_client.post("/api/ip-exports", json={
        "name": "Adult-SSL", "category": "Adult", "exclude": [" CDN ", "cdn", "", "Thumb"]})

    assert (r.json()["name"], r.json()["exclude"]) == ("adult-ssl", ["cdn", "thumb"])


@pytest.mark.parametrize("name", ["adult ssl", "-x", "", "a" * 65])
async def test_create_rejects_bad_name(async_admin_client: AsyncClient, db_session, name):
    await _seed(db_session)

    r = await async_admin_client.post("/api/ip-exports", json={"name": name, "category": "Adult"})

    assert r.status_code == 422


@pytest.mark.parametrize("days", [0, 91])
async def test_create_rejects_days_out_of_range(async_admin_client: AsyncClient, db_session, days):
    await _seed(db_session)

    r = await async_admin_client.post("/api/ip-exports", json={"name": "x", "category": "Adult", "days": days})

    assert r.status_code == 422


async def test_create_duplicate_name_409(async_admin_client: AsyncClient, db_session):
    await _seed(db_session)
    await _export(db_session)

    r = await async_admin_client.post("/api/ip-exports", json={"name": "adult-ssl", "category": "Adult"})

    assert r.status_code == 409


async def test_rename_onto_existing_name_409(async_admin_client: AsyncClient, db_session):
    await _seed(db_session)
    await _export(db_session)
    other = await _export(db_session, name="other")

    r = await async_admin_client.put(f"/api/ip-exports/{other.id}", json={"name": "adult-ssl"})

    assert r.status_code == 409


async def test_create_unknown_category_400(async_admin_client: AsyncClient, db_session):
    await _seed(db_session)

    r = await async_admin_client.post("/api/ip-exports", json={"name": "x", "category": "Nope"})

    assert r.status_code == 400


async def test_create_stores_canonical_category(async_admin_client: AsyncClient, db_session):
    await _seed(db_session)

    r = await async_admin_client.post("/api/ip-exports", json={"name": "x", "category": "adult"})

    assert r.json()["category"] == "Adult"


async def test_update_rejects_explicit_null(async_admin_client: AsyncClient, db_session):
    await _seed(db_session)
    row = await _export(db_session)

    r = await async_admin_client.put(f"/api/ip-exports/{row.id}", json={"days": None})

    assert r.status_code == 422


async def test_update_unknown_id_404(async_admin_client: AsyncClient):
    r = await async_admin_client.put("/api/ip-exports/999", json={"days": 5})

    assert r.status_code == 404


async def test_writes_add_changelog_rows(async_admin_client: AsyncClient, db_session):
    await _seed(db_session)

    created = (await async_admin_client.post("/api/ip-exports", json={"name": "x", "category": "Adult"})).json()
    await async_admin_client.put(f"/api/ip-exports/{created['id']}", json={"days": 5})
    await async_admin_client.delete(f"/api/ip-exports/{created['id']}")

    rows = (await db_session.execute(
        select(SettingsChangelog).where(SettingsChangelog.change_type == "ip_export"))).scalars().all()
    assert len(rows) == 3
    assert {r.setting_key for r in rows} == {"ip_export:x"}


async def test_readonly_cannot_write(async_readonly_client: AsyncClient, db_session):
    await _seed(db_session)
    row = await _export(db_session)

    assert (await async_readonly_client.post("/api/ip-exports", json={"name": "x", "category": "Adult"})
            ).status_code == 403
    assert (await async_readonly_client.put(f"/api/ip-exports/{row.id}", json={"days": 5})).status_code == 403
    assert (await async_readonly_client.delete(f"/api/ip-exports/{row.id}")).status_code == 403


async def test_readonly_can_list_preview_and_categories(async_readonly_client: AsyncClient, db_session):
    await _seed(db_session)
    await _export(db_session)

    assert (await async_readonly_client.get("/api/ip-exports")).status_code == 200
    assert (await async_readonly_client.get("/api/ip-exports/categories")).status_code == 200
    assert (await async_readonly_client.post("/api/ip-exports/preview", json={"category": "Adult"})
            ).status_code == 200


async def test_preview_matches_export(async_readonly_client: AsyncClient, db_session):
    await _seed(db_session)
    await _export(db_session, exclude=["cdn"], prefix24=True)

    exported = (await async_readonly_client.get("/api/export/ips/adult-ssl")).text.splitlines()
    preview = (await async_readonly_client.post("/api/ip-exports/preview", json={
        "category": "adult", "exclude": ["CDN"], "prefix24": True})).json()

    assert preview == {"entries": exported, "count": len(exported)}


async def test_preview_unknown_category_400(async_readonly_client: AsyncClient, db_session):
    await _seed(db_session)

    r = await async_readonly_client.post("/api/ip-exports/preview", json={"category": "Nope"})

    assert r.status_code == 400


async def test_categories_endpoint(async_readonly_client: AsyncClient, db_session):
    await _seed(db_session)

    r = await async_readonly_client.get("/api/ip-exports/categories")

    assert r.json() == ["Adult", "Quiet"]


async def test_category_removed_during_fetch_is_409_not_empty(async_readonly_client: AsyncClient, db_session,
                                                              monkeypatch):
    from sqlalchemy import update

    from backend.ip_export import collect_export_ips

    await _seed(db_session)
    await _export(db_session)

    async def reclassify_then_collect(db, *args):
        await db.execute(update(DomainLabel).where(DomainLabel.category == "Adult").values(category=None))
        await db.commit()
        return await collect_export_ips(db, *args)

    monkeypatch.setattr("backend.routes.ip_exports.collect_export_ips", reclassify_then_collect)

    r = await async_readonly_client.get("/api/export/ips/adult-ssl")

    assert r.status_code == 409


async def test_export_category_left_only_on_disabled_definition_is_409(async_readonly_client: AsyncClient,
                                                                       db_session):
    db_session.add(AppDefinition(slug="g", name="G", category="Gaming", source="manual", enabled=False))
    await db_session.commit()
    await _export(db_session, category="Gaming")

    r = await async_readonly_client.get("/api/export/ips/adult-ssl")

    assert r.status_code == 409


async def test_create_rejects_comma_in_exclude_keyword(async_admin_client: AsyncClient, db_session):
    await _seed(db_session)

    r = await async_admin_client.post("/api/ip-exports", json={"name": "x", "category": "Adult", "exclude": ["a,b"]})

    assert r.status_code == 422


async def _lookups(db_session, rows: list[tuple[str, list[str], str | None]]) -> None:
    for i, (domain, answers, category) in enumerate(rows):
        if category is not None and await db_session.get(DomainLabel, domain) is None:
            db_session.add(DomainLabel(domain=domain, category=category))
        db_session.add(Query(timestamp=NOW - timedelta(seconds=100 + i), domain=domain, client_ip="192.168.1.20",
                             server="adguard1", answer_ips=answers))
    await db_session.commit()


async def _shared(client: AsyncClient, **body) -> dict:
    r = await client.post("/api/ip-exports/preview/domains", json={"category": "Adult", **body})
    assert r.status_code == 200, r.text
    return r.json()


async def test_shared_domains_lists_own_and_other(async_readonly_client: AsyncClient, db_session):
    await _lookups(db_session, [
        ("cdn.adult.example", ["92.38.145.10"], "Adult"),
        ("cdn.adult.example", ["92.38.145.10"], "Adult"),
        ("update.vendor.example", ["92.38.145.200"], "Software"),
    ])

    body = await _shared(async_readonly_client, prefix24=True)

    assert body["truncated"] is False
    [entry] = body["entries"]
    assert entry["entry"] == "92.38.145.0/24"
    assert entry["own"] == [{"domain": "cdn.adult.example", "lookups": 2, "excluded": False, "via_cname": False}]
    assert entry["other"] == [{"domain": "update.vendor.example", "category": "Software", "lookups": 1}]
    assert entry["other_total"] == 1


async def test_shared_domains_marks_excluded_own_domain(async_readonly_client: AsyncClient, db_session):
    await _lookups(db_session, [
        ("cdn.adult.example", ["92.38.145.10"], "Adult"),
        ("www.adult.example", ["92.38.145.11"], "Adult"),
    ])

    body = await _shared(async_readonly_client, prefix24=True, exclude=["cdn"])

    [entry] = body["entries"]
    assert {d["domain"]: d["excluded"] for d in entry["own"]} == {"cdn.adult.example": True,
                                                                  "www.adult.example": False}
    assert entry["other"] == []


async def test_shared_domains_exact_ipv6_entry(async_readonly_client: AsyncClient, db_session):
    await _lookups(db_session, [
        ("www.adult.example", ["2606:4700:3034:0:0:0:6815:5ad9"], "Adult"),
        ("other.example", ["2606:4700:3034::6815:5ad9"], "News"),
    ])

    [entry] = (await _shared(async_readonly_client))["entries"]

    assert entry["entry"] == "2606:4700:3034::6815:5ad9"
    assert [d["domain"] for d in entry["own"]] == ["www.adult.example"]
    assert [d["domain"] for d in entry["other"]] == ["other.example"]


async def test_shared_domains_unlabelled_domain_is_other_with_null_category(async_readonly_client: AsyncClient,
                                                                             db_session):
    await _lookups(db_session, [
        ("www.adult.example", ["8.8.8.8"], "Adult"),
        ("mystery.example", ["8.8.8.8"], None),
    ])

    [entry] = (await _shared(async_readonly_client))["entries"]

    assert entry["other"] == [{"domain": "mystery.example", "category": None, "lookups": 1}]


async def test_shared_domains_caps_other_at_20_with_total(async_readonly_client: AsyncClient, db_session):
    rows = [("www.adult.example", ["8.8.8.8"], "Adult")]
    rows += [(f"site{i:02d}.example", ["8.8.8.8"] , "News") for i in range(25)]
    await _lookups(db_session, rows)

    [entry] = (await _shared(async_readonly_client))["entries"]

    assert len(entry["other"]) == 20
    assert entry["other_total"] == 25


async def test_shared_domains_truncates_after_limit(db_session):
    from backend.ip_export import describe_entries

    await _lookups(db_session, [("www.adult.example", ["8.8.8.8", "1.1.1.1"], "Adult")])

    body = await describe_entries(db_session, "Adult", [], False, 30, max_hosts=1)

    assert body["truncated"] is True
    assert [e["entry"] for e in body["entries"]] == ["1.1.1.1"]


async def test_shared_domains_unknown_category_400(async_readonly_client: AsyncClient, db_session):
    r = await async_readonly_client.post("/api/ip-exports/preview/domains", json={"category": "Nope"})

    assert r.status_code == 400


async def test_shared_domains_cname_target_of_own_domain_is_own(async_readonly_client: AsyncClient, db_session):
    db_session.add(DomainLabel(domain="thumb.adult.example", category="Adult"))
    db_session.add_all([
        Query(timestamp=NOW - timedelta(seconds=300), domain="thumb.adult.example", client_ip="192.168.1.20",
              server="adguard1", answer_ips=["84.17.50.10"], answer_cnames=["123.rsc.cdn.example"]),
        Query(timestamp=NOW - timedelta(seconds=301), domain="123.rsc.cdn.example", client_ip="192.168.1.20",
              server="adguard1", answer_ips=["84.17.50.10"]),
    ])
    await db_session.commit()

    [entry] = (await _shared(async_readonly_client, prefix24=True))["entries"]

    assert entry["other"] == [] and entry["other_total"] == 0
    assert {d["domain"]: d.get("via_cname", False) for d in entry["own"]} == {
        "thumb.adult.example": False, "123.rsc.cdn.example": True}


async def _cname_setup(db_session) -> None:
    db_session.add_all([DomainLabel(domain=d, category="Adult")
                        for d in ("thumb.adult.example", "www.adult.example", "www2.adult.example")])
    rows = [
        ("thumb.adult.example", ["84.17.50.10"], ["123.rsc.cdn.example"]),
        ("www2.adult.example", ["84.17.50.20"], None),
        ("www.adult.example", ["92.38.145.7"], None),
        ("123.rsc.cdn.example", ["84.17.50.10"], None),
        ("123.rsc.cdn.example", ["92.38.145.5"], None),
    ]
    db_session.add_all([Query(timestamp=NOW - timedelta(seconds=400 + i), domain=d, client_ip="192.168.1.20",
                              server="adguard1", answer_ips=ips, answer_cnames=cnames)
                        for i, (d, ips, cnames) in enumerate(rows)])
    await db_session.commit()


def _by_entry(body: dict) -> dict:
    return {e["entry"]: e for e in body["entries"]}


async def test_cname_target_counts_as_own_only_on_ranges_its_alias_reached(async_readonly_client: AsyncClient,
                                                                          db_session):
    await _cname_setup(db_session)

    entries = _by_entry(await _shared(async_readonly_client, prefix24=True))

    assert [d["domain"] for d in entries["84.17.50.0/24"]["other"]] == []
    assert [d["domain"] for d in entries["92.38.145.0/24"]["other"]] == ["123.rsc.cdn.example"]


async def test_cname_target_of_excluded_domain_is_other(async_readonly_client: AsyncClient, db_session):
    await _cname_setup(db_session)

    entries = _by_entry(await _shared(async_readonly_client, prefix24=True, exclude=["thumb"]))

    assert [d["domain"] for d in entries["84.17.50.0/24"]["other"]] == ["123.rsc.cdn.example"]


async def test_preview_accepts_a_full_length_domain_as_exclude_keyword(async_readonly_client: AsyncClient,
                                                                       db_session):
    await _seed(db_session)
    long_domain = ".".join(["a" * 60] * 4)

    r = await async_readonly_client.post("/api/ip-exports/preview", json={"category": "Adult",
                                                                          "exclude": [long_domain]})

    assert r.status_code == 200
