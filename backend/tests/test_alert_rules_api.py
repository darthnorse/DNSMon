"""End-to-end tests for the /api/alert-rules endpoints.

API client fixtures (`async_client` / `async_admin_client` /
`async_readonly_client`) live in conftest.py.
"""

from httpx import AsyncClient


# ---------------------------------------------------------------------------
# CRUD roundtrip
# ---------------------------------------------------------------------------

async def test_create_get_update_delete_roundtrip(async_admin_client: AsyncClient):
    r = await async_admin_client.post("/api/alert-rules", json={
        "name": "rule-1", "domain_pattern": "google",
        "match_status": "blocked", "cooldown_minutes": 10,
    })
    assert r.status_code == 200, r.text
    rule = r.json()
    rule_id = rule["id"]
    assert rule["match_status"] == "blocked"

    r = await async_admin_client.get("/api/alert-rules")
    assert r.status_code == 200
    assert any(x["id"] == rule_id for x in r.json())

    r = await async_admin_client.put(f"/api/alert-rules/{rule_id}", json={
        "match_status": "allowed", "cooldown_minutes": 30,
    })
    assert r.status_code == 200, r.text
    assert r.json()["match_status"] == "allowed"
    assert r.json()["cooldown_minutes"] == 30

    r = await async_admin_client.delete(f"/api/alert-rules/{rule_id}")
    assert r.status_code == 200

    r = await async_admin_client.get("/api/alert-rules")
    assert all(x["id"] != rule_id for x in r.json())


# ---------------------------------------------------------------------------
# Null-rejection on PUT (fix a, exercised end-to-end)
# ---------------------------------------------------------------------------

async def _create_a_rule(client: AsyncClient) -> int:
    r = await client.post("/api/alert-rules", json={"name": "x", "domain_pattern": "g"})
    assert r.status_code == 200, r.text
    return r.json()["id"]


async def test_put_with_null_match_status_returns_422(async_admin_client: AsyncClient):
    rid = await _create_a_rule(async_admin_client)
    r = await async_admin_client.put(f"/api/alert-rules/{rid}", json={"match_status": None})
    assert r.status_code == 422
    assert "match_status" in r.text


async def test_put_with_null_name_returns_422(async_admin_client: AsyncClient):
    rid = await _create_a_rule(async_admin_client)
    r = await async_admin_client.put(f"/api/alert-rules/{rid}", json={"name": None})
    assert r.status_code == 422


async def test_put_with_null_enabled_returns_422(async_admin_client: AsyncClient):
    # `enabled` is in _NOT_NULL_FIELDS — writing null would break response
    # serialization (Optional[bool] is not in the response schema).
    rid = await _create_a_rule(async_admin_client)
    r = await async_admin_client.put(f"/api/alert-rules/{rid}", json={"enabled": None})
    assert r.status_code == 422


async def test_put_with_bogus_match_status_returns_422(async_admin_client: AsyncClient):
    rid = await _create_a_rule(async_admin_client)
    r = await async_admin_client.put(f"/api/alert-rules/{rid}", json={"match_status": "bogus"})
    assert r.status_code == 422


# ---------------------------------------------------------------------------
# Auth / RBAC
# ---------------------------------------------------------------------------

async def test_anonymous_get_returns_401(async_client: AsyncClient):
    r = await async_client.get("/api/alert-rules")
    assert r.status_code == 401


async def test_anonymous_post_returns_401(async_client: AsyncClient):
    r = await async_client.post("/api/alert-rules", json={"name": "x"})
    assert r.status_code == 401


async def test_readonly_user_can_list(async_readonly_client: AsyncClient):
    r = await async_readonly_client.get("/api/alert-rules")
    assert r.status_code == 200


async def test_readonly_user_cannot_create(async_readonly_client: AsyncClient):
    r = await async_readonly_client.post("/api/alert-rules",
                                          json={"name": "x", "domain_pattern": "g"})
    assert r.status_code == 403


async def test_readonly_user_cannot_delete(async_readonly_client: AsyncClient,
                                            db_session):
    # Insert directly via DB so we don't need a separate admin client fixture
    # (using both clients at once leaks dependency_overrides across them).
    from backend.models import AlertRule
    rule = AlertRule(name="x", domain_pattern="g", match_status="any", enabled=True)
    db_session.add(rule)
    await db_session.commit()
    await db_session.refresh(rule)

    r = await async_readonly_client.delete(f"/api/alert-rules/{rule.id}")
    assert r.status_code == 403


# ---------------------------------------------------------------------------
# Validation boundaries
# ---------------------------------------------------------------------------

async def test_create_rejects_cooldown_over_max(async_admin_client: AsyncClient):
    r = await async_admin_client.post("/api/alert-rules", json={
        "name": "x", "domain_pattern": "g", "cooldown_minutes": 10081,
    })
    assert r.status_code == 422


async def test_create_returns_iso_datetime_strings(async_admin_client: AsyncClient):
    r = await async_admin_client.post("/api/alert-rules",
                                       json={"name": "x", "domain_pattern": "g"})
    assert r.status_code == 200, r.text
    payload = r.json()
    assert payload["created_at"].endswith("Z") or "+00:00" in payload["created_at"]


# ---------------------------------------------------------------------------
# exclude_client_ips
# ---------------------------------------------------------------------------

async def test_exclude_client_ips_roundtrip_and_clear(async_admin_client: AsyncClient):
    r = await async_admin_client.post("/api/alert-rules", json={
        "name": "exclude-ips",
        "domain_pattern": "ads",
        "exclude_client_ips": "192.168.1.0/24, 10.0.0.5",
    })
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["exclude_client_ips"] == "192.168.1.0/24, 10.0.0.5"
    rule_id = body["id"]

    # GET reflects the stored value.
    r = await async_admin_client.get("/api/alert-rules")
    stored = next(x for x in r.json() if x["id"] == rule_id)
    assert stored["exclude_client_ips"] == "192.168.1.0/24, 10.0.0.5"

    # PUT null clears it (field is Optional in the response schema).
    r = await async_admin_client.put(f"/api/alert-rules/{rule_id}",
                                     json={"exclude_client_ips": None})
    assert r.status_code == 200, r.text
    assert r.json()["exclude_client_ips"] is None


async def test_exclude_client_ips_rejects_malformed_entry(async_admin_client: AsyncClient):
    r = await async_admin_client.post("/api/alert-rules", json={
        "name": "bad-exclude",
        "domain_pattern": "ads",
        "exclude_client_ips": "192.168.1.0/999",
    })
    assert r.status_code == 422, r.text
    assert "exclude_client_ips" in r.text


async def test_match_threat_round_trips(async_admin_client):
    r = await async_admin_client.post("/api/alert-rules",
                                      json={"name": "malware", "match_threat": True})
    assert r.status_code in (200, 201), r.text
    rule_id = r.json()["id"]
    assert r.json()["match_threat"] is True

    listed = await async_admin_client.get("/api/alert-rules")
    assert next(x for x in listed.json() if x["id"] == rule_id)["match_threat"] is True

    r = await async_admin_client.put(f"/api/alert-rules/{rule_id}",
                                     json={"match_threat": False})
    assert r.status_code == 200, r.text
    assert r.json()["match_threat"] is False


async def test_match_threat_defaults_to_false(async_admin_client):
    r = await async_admin_client.post("/api/alert-rules",
                                      json={"name": "plain", "domain_pattern": "x"})
    assert r.json()["match_threat"] is False


async def test_create_status_only_rule(async_admin_client: AsyncClient):
    r = await async_admin_client.post("/api/alert-rules", json={
        "name": "every block", "match_status": "blocked", "cooldown_minutes": 15,
    })
    assert r.status_code == 200, r.text
    rule = r.json()
    assert rule["match_status"] == "blocked"
    assert rule["domain_pattern"] is None


async def test_match_countries_round_trips_and_clears(async_admin_client):
    r = await async_admin_client.post("/api/alert-rules",
                                      json={"name": "geo", "match_countries": "cn, ru,CN"})
    assert r.status_code == 200, r.text
    rule_id = r.json()["id"]
    assert r.json()["match_countries"] == "CN,RU"

    listed = await async_admin_client.get("/api/alert-rules")
    assert next(x for x in listed.json() if x["id"] == rule_id)["match_countries"] == "CN,RU"

    r = await async_admin_client.put(f"/api/alert-rules/{rule_id}", json={"match_countries": "ir"})
    assert r.json()["match_countries"] == "IR"

    r = await async_admin_client.put(f"/api/alert-rules/{rule_id}", json={"match_countries": ""})
    assert r.status_code == 200, r.text
    assert r.json()["match_countries"] is None


async def test_match_countries_explicit_null_is_422_and_bad_code_is_422(async_admin_client):
    r = await async_admin_client.post("/api/alert-rules", json={"name": "geo2", "match_countries": "CN"})
    rule_id = r.json()["id"]
    r = await async_admin_client.put(f"/api/alert-rules/{rule_id}", json={"match_countries": None})
    assert r.status_code == 422
    r = await async_admin_client.put(f"/api/alert-rules/{rule_id}", json={"match_countries": "CHN"})
    assert r.status_code == 422
    assert "match_countries" in r.text
    r = await async_admin_client.post("/api/alert-rules", json={"name": "geo3", "match_countries": ""})
    assert r.json()["match_countries"] is None


async def test_match_countries_defaults_to_none(async_admin_client):
    r = await async_admin_client.post("/api/alert-rules", json={"name": "plain"})
    assert r.json()["match_countries"] is None


async def test_match_categories_round_trips_and_clears(async_admin_client):
    r = await async_admin_client.post("/api/alert-rules",
                                      json={"name": "cat", "match_categories": "Adult, Gambling"})
    assert r.status_code == 200
    rule_id = r.json()["id"]
    assert r.json()["match_categories"] == "Adult,Gambling"
    listed = await async_admin_client.get("/api/alert-rules")
    assert next(x for x in listed.json() if x["id"] == rule_id)["match_categories"] == "Adult,Gambling"

    r = await async_admin_client.put(f"/api/alert-rules/{rule_id}", json={"match_categories": ""})
    assert r.status_code == 200
    assert r.json()["match_categories"] is None


async def test_match_categories_explicit_null_is_422(async_admin_client):
    r = await async_admin_client.post("/api/alert-rules", json={"name": "cat2", "match_categories": "Adult"})
    r = await async_admin_client.put(f"/api/alert-rules/{r.json()['id']}", json={"match_categories": None})
    assert r.status_code == 422


async def _seed_category_defs(db):
    from backend.models import AppDefinition, AppDomain
    defs = [
        (AppDefinition(slug="a", name="A", category="Adult", source="blocklist", is_category_only=True), False),
        (AppDefinition(slug="s", name="S", category="Streaming", source="adguard"), False),
        (AppDefinition(slug="s2", name="S2", category="Streaming", source="v2fly"), False),
        (AppDefinition(slug="t", name="T", category="Malware", source="qfeeds"), False),
        (AppDefinition(slug="g", name="G", category="Gambling", source="blocklist", enabled=False), False),
        (AppDefinition(slug="n", name="N", category=None, source="adguard"), False),
        (AppDefinition(slug="w", name="W", category="Wildcards", source="adguard"), True),
    ]
    for ad, wildcard in defs:
        db.add(ad)
        await db.flush()
        db.add(AppDomain(domain=f"{ad.slug}.example", app_id=ad.id, is_wildcard=wildcard))
    db.add(AppDefinition(slug="e", name="E", category="Empty", source="adguard"))
    await db.commit()


async def test_categories_lists_only_categories_the_matcher_can_assign(async_admin_client, db_session):
    await _seed_category_defs(db_session)
    r = await async_admin_client.get("/api/alert-rules/categories")
    assert r.status_code == 200
    assert r.json() == ["Adult", "Streaming"]


async def test_readonly_user_can_list_categories(async_readonly_client, db_session):
    await _seed_category_defs(db_session)
    r = await async_readonly_client.get("/api/alert-rules/categories")
    assert r.status_code == 200
    assert r.json() == ["Adult", "Streaming"]


async def test_readonly_user_cannot_create_category_rule(async_readonly_client):
    r = await async_readonly_client.post("/api/alert-rules",
                                         json={"name": "c", "match_categories": "Adult"})
    assert r.status_code == 403


async def test_anonymous_categories_returns_401(async_client):
    r = await async_client.get("/api/alert-rules/categories")
    assert r.status_code == 401
