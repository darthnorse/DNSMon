"""Tests for backend.schemas — Pydantic model validation."""

from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from backend.schemas import (
    AppDefinitionCreate,
    AppDefinitionUpdate,
    ClassifyRequest,
    AlertRuleCreate,
    AlertRuleResponse,
    AlertRuleUpdate,
)


# ---------------------------------------------------------------------------
# AlertRuleUpdate — null-rejection on NOT-NULL columns (fixes a + d)
# ---------------------------------------------------------------------------

def test_update_not_null_fields_covers_response_required_fields():
    # Auto-derived from AlertRuleResponse.model_fields (non-Optional ∩ update fields).
    # If a future non-Optional field is added to the response, this set grows
    # automatically — no separate hand-maintained list to forget.
    assert set(AlertRuleUpdate._NOT_NULL_FIELDS) == {
        "name", "match_status", "match_threat", "enabled", "cooldown_minutes",
    }


def test_update_rejects_explicit_null_match_status():
    with pytest.raises(ValidationError) as exc:
        AlertRuleUpdate.model_validate({"match_status": None})
    assert "match_status" in str(exc.value)


def test_update_rejects_explicit_null_name():
    with pytest.raises(ValidationError):
        AlertRuleUpdate.model_validate({"name": None})


def test_update_accepts_null_for_clearable_fields():
    # description and exclude_domains are nullable in the DB AND optional in the
    # response — clearing them via null is legitimate.
    for payload in ({"description": None}, {"exclude_domains": None},
                    {"domain_pattern": None}):
        m = AlertRuleUpdate.model_validate(payload)
        assert m.model_dump(exclude_unset=True) == payload


def test_update_rejects_null_on_enabled_and_cooldown():
    # These are in _NOT_NULL_FIELDS even though the columns are nullable — writing
    # null would break AlertRuleResponse serialization downstream.
    for field in ("enabled", "cooldown_minutes"):
        with pytest.raises(ValidationError):
            AlertRuleUpdate.model_validate({field: None})


def test_update_omitted_field_excluded_from_dump():
    # Omitted (vs explicitly null) → not in the dump → setattr never called → no change.
    m = AlertRuleUpdate.model_validate({"name": "renamed"})
    assert m.model_dump(exclude_unset=True) == {"name": "renamed"}


def test_update_rejects_bogus_match_status_value():
    with pytest.raises(ValidationError):
        AlertRuleUpdate.model_validate({"match_status": "bogus"})


def test_update_accepts_valid_match_status_values():
    for value in ("any", "blocked", "allowed"):
        m = AlertRuleUpdate.model_validate({"match_status": value})
        assert m.match_status == value


# ---------------------------------------------------------------------------
# AlertRuleResponse — datetime coercion & ISO output (fix b)
# ---------------------------------------------------------------------------

def _base_response_kwargs(**overrides):
    base = dict(
        id=1, name="x", description=None, domain_pattern=None,
        client_ip_pattern=None, client_hostname_pattern=None,
        exclude_domains=None, exclude_client_ips=None, cooldown_minutes=5,
        match_status="any", match_threat=False, match_countries=None, match_categories=None,
        enabled=True,
        created_at=datetime(2026, 5, 17, 12, 0, 0, tzinfo=timezone.utc),
        updated_at=datetime(2026, 5, 17, 12, 0, 0, tzinfo=timezone.utc),
    )
    base.update(overrides)
    return base


def test_response_coerces_naive_datetime_to_utc():
    naive = datetime(2026, 5, 17, 12, 0, 0)
    r = AlertRuleResponse(**_base_response_kwargs(created_at=naive))
    assert r.created_at.tzinfo == timezone.utc


def test_response_passes_through_aware_datetime():
    aware = datetime(2026, 5, 17, 12, 0, 0, tzinfo=timezone.utc)
    r = AlertRuleResponse(**_base_response_kwargs(updated_at=aware))
    assert r.updated_at == aware


def test_response_rejects_none_datetime():
    # created_at/updated_at are now required (DB defaults guarantee them);
    # a null leaking through would be an upstream bug, surface it as 422.
    with pytest.raises(ValidationError):
        AlertRuleResponse(**_base_response_kwargs(created_at=None))


def test_response_json_format_is_iso8601():
    aware = datetime(2026, 5, 17, 12, 0, 0, tzinfo=timezone.utc)
    r = AlertRuleResponse(**_base_response_kwargs(created_at=aware))
    payload = r.model_dump_json()
    # Pydantic v2 emits "Z" suffix for UTC; JS new Date() parses both forms.
    assert '"created_at":"2026-05-17T12:00:00Z"' in payload


# ---------------------------------------------------------------------------
# AlertRuleCreate — field validation
# ---------------------------------------------------------------------------

def test_create_rejects_name_over_100_chars():
    with pytest.raises(ValidationError):
        AlertRuleCreate(name="x" * 101)


def test_create_cooldown_lower_bound():
    with pytest.raises(ValidationError):
        AlertRuleCreate(name="r", cooldown_minutes=-1)


def test_create_cooldown_upper_bound():
    # 7 days = 10080 minutes; one above is rejected.
    with pytest.raises(ValidationError):
        AlertRuleCreate(name="r", cooldown_minutes=10081)


def test_create_match_status_defaults_to_any():
    m = AlertRuleCreate(name="r")
    assert m.match_status == "any"


def test_create_rejects_unknown_field():
    # Pydantic v2 default is `extra="ignore"`; this confirms our schema doesn't
    # accidentally allow unexpected fields to corrupt state if that changes.
    m = AlertRuleCreate.model_validate({"name": "r", "unknown_field": "x"})
    assert not hasattr(m, "unknown_field")


def test_alert_rule_create_accepts_exclude_client_ips():
    from backend.schemas import AlertRuleCreate
    m = AlertRuleCreate(name="r", exclude_client_ips="192.168.1.0/24, 10.0.0.5")
    assert m.exclude_client_ips == "192.168.1.0/24, 10.0.0.5"


def test_alert_rule_create_rejects_overlong_exclude_client_ips():
    import pytest
    from pydantic import ValidationError
    from backend.schemas import AlertRuleCreate
    with pytest.raises(ValidationError):
        AlertRuleCreate(name="r", exclude_client_ips="x" * 5001)


def test_alert_rule_update_allows_null_exclude_client_ips():
    # Optional in the response schema => not in _NOT_NULL_FIELDS => null clears it.
    from backend.schemas import AlertRuleUpdate
    m = AlertRuleUpdate(exclude_client_ips=None)
    assert m.exclude_client_ips is None
    assert "exclude_client_ips" not in AlertRuleUpdate._NOT_NULL_FIELDS


def test_alert_rule_accepts_valid_exclude_entry_shapes():
    from backend.schemas import AlertRuleCreate, AlertRuleUpdate
    good = "192.168.1.0/24, 10.0.0.5, 172.16.*, ::1, fd00::/8"
    assert AlertRuleCreate(name="r", exclude_client_ips=good).exclude_client_ips == good
    assert AlertRuleUpdate(exclude_client_ips=good).exclude_client_ips == good
    # Empty / whitespace-only entries are ignored, not rejected.
    assert AlertRuleCreate(name="r", exclude_client_ips="  ,  ").exclude_client_ips == "  ,  "


def test_alert_rule_rejects_invalid_cidr_exclude_entry():
    import pytest
    from pydantic import ValidationError
    from backend.schemas import AlertRuleCreate, AlertRuleUpdate
    with pytest.raises(ValidationError, match="invalid CIDR"):
        AlertRuleCreate(name="r", exclude_client_ips="192.168.1.0/999")
    with pytest.raises(ValidationError, match="invalid CIDR"):
        AlertRuleUpdate(exclude_client_ips="10.0.0.5, 192.168.1.0/999")


def test_alert_rule_rejects_invalid_ip_exclude_entry():
    import pytest
    from pydantic import ValidationError
    from backend.schemas import AlertRuleCreate
    with pytest.raises(ValidationError, match="invalid IP"):
        AlertRuleCreate(name="r", exclude_client_ips="not-an-ip")
    # A valid entry alongside an invalid one still rejects the whole value.
    with pytest.raises(ValidationError, match="invalid IP"):
        AlertRuleCreate(name="r", exclude_client_ips="10.0.0.5, nonsense")


def test_match_countries_normalises_case_spacing_and_duplicates():
    m = AlertRuleCreate(name="x", match_countries=" cn, ru ,CN")
    assert m.match_countries == "CN,RU"


@pytest.mark.parametrize("bad", ["CHN", "C1", "C", "CN,,RU", "CN,", "\u00e9\u00e9", "\u0663\u0663", "C N"])
def test_match_countries_rejects_malformed_codes(bad):
    with pytest.raises(ValidationError, match="match_countries"):
        AlertRuleCreate(name="x", match_countries=bad)
    with pytest.raises(ValidationError, match="match_countries"):
        AlertRuleUpdate.model_validate({"match_countries": bad})


@pytest.mark.parametrize("unknown", ["UK", "ZZ", "CN,UK"])
def test_match_countries_rejects_codes_that_could_never_match(unknown):
    with pytest.raises(ValidationError):
        AlertRuleCreate(name="r", match_countries=unknown)


def test_match_countries_blank_becomes_none_on_create_and_update():
    assert AlertRuleCreate(name="x", match_countries="").match_countries is None
    assert AlertRuleCreate(name="x", match_countries=None).match_countries is None
    m = AlertRuleUpdate.model_validate({"match_countries": "  "})
    assert m.model_dump(exclude_unset=True) == {"match_countries": None}


def test_update_rejects_explicit_null_match_countries():
    with pytest.raises(ValidationError, match="match_countries"):
        AlertRuleUpdate.model_validate({"match_countries": None})


def test_match_categories_trims_and_dedupes_case_insensitively():
    m = AlertRuleCreate(name="x", match_categories=" Adult , gambling,adult ")
    assert m.match_categories == "Adult,gambling"


@pytest.mark.parametrize("blank", ["", "   ", " , ,"])
def test_match_categories_blank_clears(blank):
    assert AlertRuleCreate(name="x", match_categories=blank).match_categories is None


def test_match_categories_accepts_names_with_spaces_and_slashes():
    m = AlertRuleCreate(name="x", match_categories="Cloud / Hosting")
    assert m.match_categories == "Cloud / Hosting"


def test_match_categories_rejects_name_longer_than_category_column():
    with pytest.raises(ValidationError, match="match_categories"):
        AlertRuleCreate(name="x", match_categories="a" * 51)


def test_match_categories_rejects_more_than_twenty():
    with pytest.raises(ValidationError, match="match_categories"):
        AlertRuleCreate(name="x", match_categories=",".join(f"c{i}" for i in range(21)))


def test_update_rejects_null_match_categories():
    with pytest.raises(ValidationError, match="match_categories cannot be null"):
        AlertRuleUpdate.model_validate({"match_categories": None})


def test_update_empty_match_categories_clears():
    u = AlertRuleUpdate.model_validate({"match_categories": ""})
    assert "match_categories" in u.model_fields_set
    assert u.match_categories is None


@pytest.mark.parametrize("make", [
    lambda c: ClassifyRequest(domain="example.com", category=c),
    lambda c: AppDefinitionCreate(name="App", category=c, domains=["example.com"]),
    lambda c: AppDefinitionUpdate(category=c),
])
def test_category_names_reject_commas(make):
    with pytest.raises(ValidationError, match="must not contain a comma"):
        make("News, Media")


@pytest.mark.parametrize("make", [
    lambda c: ClassifyRequest(domain="example.com", category=c),
    lambda c: AppDefinitionCreate(name="App", category=c, domains=["example.com"]),
    lambda c: AppDefinitionUpdate(category=c),
])
def test_category_names_without_commas_accepted(make):
    assert make("Cloud / Hosting").category == "Cloud / Hosting"
