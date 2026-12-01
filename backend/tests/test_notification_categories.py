"""Matched categories in batch alert notifications."""

from datetime import datetime, timezone

from backend import notifications
from backend.ingestion import IngestedQuery
from backend.models import AlertRule
from backend.notifications import AlertContext, NotificationService, render_template
from backend.schemas import GeoInfo
from backend.tests.classifier_helpers import FakeClassifier


def _q(domain, ips=None, countries=None):
    return IngestedQuery(
        id=0, domain=domain, client_ip="10.0.0.1", client_hostname="laptop",
        timestamp=datetime.now(timezone.utc), query_type="A", status="OK",
        server="s", answer_ips=ips, answer_countries=countries)


async def _context(queries, rule, fake, dedupe=False, tag_categories=True):
    service = NotificationService(fake)
    categories = await service._rule_categories(queries, rule)
    return service._build_batch_context(
        queries, rule, service._matches_per_query(queries, rule), dedupe=dedupe,
        categories=categories, tag_categories=tag_categories)


async def test_categories_var_lists_matched_rule_categories():
    fake = FakeClassifier({"a.com": "Adult", "b.com": "Streaming"})
    rule = AlertRule(id=1, name="cat", match_categories="Adult,Gambling")
    ctx = await _context([_q("a.com"), _q("b.com")], rule, fake)
    assert ctx.categories == "Adult"


async def test_query_line_marks_category():
    fake = FakeClassifier({"a.com": "Adult", "b.com": "Streaming"})
    rule = AlertRule(id=1, name="cat", match_categories="adult")
    ctx = await _context([_q("a.com"), _q("b.com")], rule, fake)
    assert ctx.query_list.splitlines() == ["a.com - laptop [Adult]", "b.com - laptop"]


async def test_category_and_country_suffix_order(monkeypatch):
    class _Geo:
        def lookup(self, ip):
            return GeoInfo(country="CN") if ip == "1.2.3.4" else None
    monkeypatch.setattr(notifications, "get_geoip", lambda: _Geo())
    fake = FakeClassifier({"a.com": "Adult"})
    rule = AlertRule(id=1, name="cat", match_categories="Adult", match_countries="CN")
    ctx = await _context([_q("a.com", ["1.2.3.4"], ["CN"])], rule, fake)
    assert ctx.query_list == "a.com - laptop [Adult] (CN: 1.2.3.4)"


async def test_dedupe_keeps_category():
    fake = FakeClassifier({"a.com": "Adult"})
    rule = AlertRule(id=1, name="cat", match_categories="Adult")
    ctx = await _context([_q("a.com"), _q("a.com")], rule, fake, dedupe=True)
    assert ctx.query_list == "a.com - laptop [Adult]"


async def test_no_lookup_for_rule_without_categories():
    fake = FakeClassifier({"a.com": "Adult"})
    rule = AlertRule(id=1, name="kw", domain_pattern="a")
    ctx = await _context([_q("a.com")], rule, fake)
    assert fake.calls == []
    assert ctx.categories == ""
    assert ctx.query_list == "a.com - laptop"


async def test_lookup_error_sends_without_categories(caplog):
    fake = FakeClassifier(error=RuntimeError("db down"))
    rule = AlertRule(id=1, name="cat", match_categories="Adult")
    ctx = await _context([_q("a.com")], rule, fake)
    assert ctx.categories == ""
    assert ctx.query_list == "a.com - laptop"
    assert "db down" in caplog.text


def test_render_categories_variable():
    ctx = AlertContext(domain="d", client_ip="c", client_hostname=None, rule_name="r",
                       server_name="s", timestamp="", query_type="A", status="OK", count=1,
                       categories="Adult, Gambling")
    assert render_template("{categories}", ctx) == "Adult, Gambling"


async def test_lines_untagged_when_channel_option_off():
    fake = FakeClassifier({"a.com": "Adult"})
    rule = AlertRule(id=1, name="cat", match_categories="Adult")
    ctx = await _context([_q("a.com")], rule, fake, tag_categories=False)
    assert ctx.query_list == "a.com - laptop"
    assert ctx.categories == "Adult"


class _Channel:
    def __init__(self, config):
        self.config = config


async def test_channel_option_decides_line_tags(monkeypatch):
    fake = FakeClassifier({"a.com": "Adult"})
    contexts = []

    async def channels(build_context, _label):
        contexts.extend(build_context(_Channel(config)) for config in (None, {}, {"category_tags": True}))
        return {}

    service = NotificationService(fake)
    monkeypatch.setattr(service, "_send_to_all_channels", channels)
    await service.send_batch_alert([_q("a.com")], AlertRule(id=1, name="cat", match_categories="Adult"))

    assert [c.query_list for c in contexts] == ["a.com - laptop", "a.com - laptop", "a.com - laptop [Adult]"]
    assert len(fake.calls) == 1


async def test_category_tags_option_offered_on_every_channel_type(async_admin_client):
    r = await async_admin_client.get("/api/notification-channels/channel-types")
    assert r.status_code == 200
    for channel_type in r.json()["channel_types"]:
        names = [f["name"] for f in channel_type["config_fields"]]
        assert "category_tags" in names, channel_type["type"]
