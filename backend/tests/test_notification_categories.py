"""Matched categories in batch alert notifications."""

from datetime import datetime, timezone

from backend import notifications
from backend.ingestion import IngestedQuery
from backend.models import AlertRule
from backend.notifications import AlertContext, NotificationService, render_template
from backend.schemas import GeoInfo


class _FakeClassifier:
    def __init__(self, result=None, error=None):
        self.calls = []
        self.result = result or {}
        self.error = error

    async def resolve_categories(self, db, domains):
        self.calls.append(list(domains))
        if self.error:
            raise self.error
        return self.result


def _q(domain, ips=None, countries=None):
    return IngestedQuery(
        id=0, domain=domain, client_ip="10.0.0.1", client_hostname="laptop",
        timestamp=datetime.now(timezone.utc), query_type="A", status="OK",
        server="s", answer_ips=ips, answer_countries=countries)


async def _context(queries, rule, fake, dedupe=False):
    service = NotificationService(fake)
    categories = await service._rule_categories(queries, rule)
    return service._build_batch_context(
        queries, rule, service._matches_per_query(queries, rule), dedupe=dedupe, categories=categories)


async def test_categories_var_lists_matched_rule_categories():
    fake = _FakeClassifier({"a.com": "Adult", "b.com": "Streaming"})
    rule = AlertRule(id=1, name="cat", match_categories="Adult,Gambling")
    ctx = await _context([_q("a.com"), _q("b.com")], rule, fake)
    assert ctx.categories == "Adult"


async def test_query_line_marks_category():
    fake = _FakeClassifier({"a.com": "Adult", "b.com": "Streaming"})
    rule = AlertRule(id=1, name="cat", match_categories="adult")
    ctx = await _context([_q("a.com"), _q("b.com")], rule, fake)
    assert ctx.query_list.splitlines() == ["a.com - laptop [Adult]", "b.com - laptop"]


async def test_category_and_country_suffix_order(monkeypatch):
    class _Geo:
        def lookup(self, ip):
            return GeoInfo(country="CN") if ip == "1.2.3.4" else None
    monkeypatch.setattr(notifications, "get_geoip", lambda: _Geo())
    fake = _FakeClassifier({"a.com": "Adult"})
    rule = AlertRule(id=1, name="cat", match_categories="Adult", match_countries="CN")
    ctx = await _context([_q("a.com", ["1.2.3.4"], ["CN"])], rule, fake)
    assert ctx.query_list == "a.com - laptop [Adult] (CN: 1.2.3.4)"


async def test_dedupe_keeps_category():
    fake = _FakeClassifier({"a.com": "Adult"})
    rule = AlertRule(id=1, name="cat", match_categories="Adult")
    ctx = await _context([_q("a.com"), _q("a.com")], rule, fake, dedupe=True)
    assert ctx.query_list == "a.com - laptop [Adult]"


async def test_no_lookup_for_rule_without_categories():
    fake = _FakeClassifier({"a.com": "Adult"})
    rule = AlertRule(id=1, name="kw", domain_pattern="a")
    ctx = await _context([_q("a.com")], rule, fake)
    assert fake.calls == []
    assert ctx.categories == ""
    assert ctx.query_list == "a.com - laptop"


async def test_lookup_error_sends_without_categories(caplog):
    fake = _FakeClassifier(error=RuntimeError("db down"))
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
