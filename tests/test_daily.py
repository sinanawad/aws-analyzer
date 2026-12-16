"""Cost spikes, and who launched the machines behind them."""

import json
from datetime import UTC, date, datetime, timedelta

import pytest
from botocore.exceptions import ClientError

from aws_analyzer import trail
from aws_analyzer.config import Config
from aws_analyzer.daily import (
    STORAGE,
    Daily,
    DailyCosts,
    describe,
    find_spikes,
    paid_disk_speed,
)
from aws_analyzer.why import blame, investigate, who

TODAY = date(2026, 12, 16)
EC2 = "Amazon Elastic Compute Cloud - Compute"


def days(*amounts, service=EC2):
    first = date(2026, 11, 1)
    return {f"{first + timedelta(n)}": {service: a} for n, a in enumerate(amounts)}


def test_neighbouring_high_days_are_one_spike():
    [s] = find_spikes(days(*[100] * 14, 400, 600, 100), Config())
    assert s.days == ["2026-11-15", "2026-11-16"]
    assert (s.usual, s.extra, s.peak) == (100, 800, "2026-11-16")
    assert s.services == [(EC2, 800)]


@pytest.mark.parametrize(
    "amounts",
    [
        [100] * 14 + [140],  # under 50%
        [1] * 14 + [10],  # under $20
        [100, 900],  # nothing to compare with
        ([100] * 5 + [20] * 2) * 3,  # quiet weekends are not a low usual
    ],
)
def test_ordinary_days_are_not_spikes(amounts):
    assert find_spikes(days(*amounts), Config()) == []


def test_new_normal_stops_being_a_spike():
    [s] = find_spikes(days(*[100] * 14, *[300] * 20), Config())
    assert len(s.days) <= 8


class FakeCosts:
    def __init__(self, error=None):
        self.calls, self.error = [], error

    def get_cost_and_usage(self, **kw):
        self.calls.append(kw)
        if self.error:
            raise self.error
        detail = kw["GroupBy"][1]["Key"] == "USAGE_TYPE"
        out, day = [], date.fromisoformat(kw["TimePeriod"]["Start"])
        while day < date.fromisoformat(kw["TimePeriod"]["End"]):
            big = 500 if day == date(2026, 12, 10) else 50
            if not detail:
                rows = {(EC2, "Usage"): big, (EC2, "Tax"): 900 if day.day == 1 else 0}
            elif kw["Filter"]["And"][0]["Dimensions"]["Values"] == [STORAGE]:
                rows = {("us-east-1", "EBS:VolumeP-IOPS.io2"): 10}
            else:
                rows = {("eu-west-1", "EU-BoxUsage:m5.large"): big}
            groups = [
                {"Keys": list(k), "Metrics": {"UnblendedCost": {"Amount": str(v)}}}
                for k, v in rows.items()
            ]
            out.append({"TimePeriod": {"Start": f"{day}"}, "Groups": groups})
            day += timedelta(1)
        return {"ResultsByTime": out}


def test_daily_costs_name_the_machine_type_and_are_cached(tmp_path):
    ce, store = FakeCosts(), tmp_path / "d.json"
    d = DailyCosts(ce, store, TODAY).get(Config())
    [s] = d.spikes  # the tax on the 1st is not one
    assert s.days == ["2026-12-10"]
    assert (s.drivers[0].machine, s.drivers[0].region) == ("m5.large", "eu-west-1")
    assert s.drivers[0].extra == 450
    assert max(d.days) == "2026-12-14"  # the newest two are incomplete
    assert d.requests == len(ce.calls) == 3
    assert DailyCosts(ce, store, TODAY).get(Config()).requests == 0
    assert DailyCosts(ce, store, TODAY + timedelta(1)).get(Config()).requests == 3


def test_daily_costs_failure_is_a_warning(tmp_path):
    error = ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "x")
    d = DailyCosts(FakeCosts(error), tmp_path / "d.json", TODAY).get(Config())
    assert (d.days, d.spikes, d.warning) == ({}, [], "AccessDenied: no")


def test_paid_disk_speed_comes_from_the_bill():
    usage = {day: {"us-east-1|EBS:VolumeP-IOPS.io2": 10.0} for day in days(*[1] * 30)}
    [f] = paid_disk_speed(Daily(days(*[1] * 30), [], {STORAGE: usage}))
    assert (f.resource.id, f.resource.region, f.monthly_cost) == ("io2 disks", "us-east-1", 300)
    assert paid_disk_speed(Daily({}, [], {})) == []


def test_describe():
    assert describe("USW2-BoxUsage:m5.large") == "m5.large machines"
    assert describe("EBS:VolumeP-IOPS.piops") == "io1 disk speed"
    assert describe("EUW2-Something-Else") == "Something-Else"


# --- who launched them -------------------------------------------------------


def launch(hour, *ids, user="robot", type="m5.large"):
    items = [{"instanceId": i, "instanceType": type} for i in ids]
    return {
        "eventTime": f"2026-12-{10 + hour // 24:02}T{hour % 24:02}:00:00Z",
        "userIdentity": {"userName": user},
        "responseElements": {"instancesSet": {"items": items}},
    }


def test_blame_counts_only_time_on_that_day():
    start = datetime(2026, 12, 11, tzinfo=UTC)
    launches = [launch(20, "i-1", "i-2"), launch(30, "i-3"), launch(1, "i-4")]
    ends = [launch(26, "i-1"), launch(2, "i-4"), launch(60, "i-3")]
    [row] = blame(launches, ends, "r", start, start + timedelta(1), lambda *_: 0.5)
    assert (row.machines, row.unended) == (3, 2)  # i-3 ended, but only the day after
    assert row.hours == 2 + 24 + 18
    assert row.cost == 22
    assert (row.lives, row.oldest) == ([6], 28)


def test_who():
    role = {"sessionContext": {"sessionIssuer": {"userName": "ci"}}}
    assert who({"userIdentity": {**role, "arn": "arn:x:assumed-role/ci/alex"}}) == "ci / alex"
    assert who({"userIdentity": {**role, "arn": "arn:x:assumed-role/ci/i-123"}}) == "ci"
    assert who({"userIdentity": {"invokedBy": "autoscaling.amazonaws.com"}}).startswith("autosc")
    assert who({}) == "unknown"


class FakeTrail:
    def __init__(self, more):
        self.more = more

    def client(self, *_):
        return self

    def lookup_events(self, **query):
        kind = query["LookupAttributes"][0]["AttributeValue"]
        found = [launch(30, "i-1") if kind == "RunInstances" else launch(29, "i-0")]
        page = {"Events": [{"CloudTrailEvent": json.dumps(e)} for e in found]}
        return {**page, "NextToken": "x"} if self.more else page


def test_a_cut_off_read_is_called_a_sample(monkeypatch):
    monkeypatch.setattr(trail.time, "sleep", lambda s: None)
    now = datetime(2026, 12, 16, tzinfo=UTC)

    def ask(more):
        return investigate(FakeTrail(more), ["r"], date(2026, 12, 11), now, lambda *_: None)

    assert not any("sample" in n for n in ask(False).notes)
    cut = ask(True)
    assert any("too many launches" in n and "sample" in n for n in cut.notes)
    assert cut.launchers[0].cost is None


def test_cut_off_terminations_do_not_inflate_the_cost(monkeypatch):
    """Only the newest terminations were read, so earlier launches cannot be judged."""
    monkeypatch.setattr(trail.time, "sleep", lambda s: None)

    class Trail(FakeTrail):
        def lookup_events(self, **query):
            kind = query["LookupAttributes"][0]["AttributeValue"]
            runs = kind == "RunInstances"
            found = [launch(25, "i-1"), launch(40, "i-2")] if runs else [launch(41, "i-2")]
            if not runs:
                found.append(launch(38, "i-0"))
            page = {"Events": [{"CloudTrailEvent": json.dumps(e)} for e in found]}
            return page if runs else {**page, "NextToken": "x"}

    now = datetime(2026, 12, 16, tzinfo=UTC)
    a = investigate(Trail(False), ["r"], date(2026, 12, 11), now, lambda *_: 1.0)
    assert not a.complete
    assert [(r.machines, r.hours) for r in a.launchers] == [(1, 1)]
