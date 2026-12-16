import io
import json
from datetime import UTC, datetime

import pytest
import yaml
from rich.console import Console

from aws_analyzer import cli, config, learn, trail
from aws_analyzer.learn import Seen, draft, find_kinds, from_trail, name_pattern


def seen(n, name="", tags=None, hours=0.5, ended=True):
    return Seen(f"i-{n}", "eu-west-1", name, tags or {}, hours, ended)


@pytest.mark.parametrize(
    ("name", "pattern"),
    [
        ("web-3f9a1c-2", "web-*"),
        ("cache.eu-west-1.example.com", "cache.*.example.com"),
        ("build-agent-17", "build-agent-*"),
        ("production", "production"),
    ],
)
def test_name_pattern(name, pattern):
    assert name_pattern(name) == pattern


def test_groups_random_names_by_tag_and_absorbs_odd_names():
    docker = [seen(n, f"word{'abc'[n % 3]}", {"template": "small", "x": str(n)}) for n in range(9)]
    app = [seen(f"j{n}", f"app-{n}a1b2c-0") for n in range(5)] + [seen("odd", "app-facade-0")]
    kinds, left = find_kinds(docker + app)
    assert {k.pattern: len(k.members) for k in kinds} == {"template=small": 9, "app-*": 6}
    assert left == []


def load(text, tmp_path):
    path = tmp_path / "c.yaml"
    path.write_text(text)
    return config.load(path)


def test_draft_loads_and_never_allows_terminating_by_itself(tmp_path):
    agents = [seen(n, f"agent-{n}") for n in range(12)]
    stuck = seen("old", "agent-99", hours=400, ended=False)
    cache = seen("cache", "cache", hours=9000, ended=False)
    text = draft([*agents, stuck, cache], [])
    (rule,) = load(text, tmp_path).machines
    assert (rule.match, rule.max_age_hours, rule.disposable) == (["agent-*"], 12, False)
    assert "LOOK: 1 still here after that: agent-99 (17 days)" in text
    assert '#  - match: "cache"' in text


def test_draft_survives_hostile_names(tmp_path):
    tags = {'a: "b\n- x': "*[1]?\u2028#"}
    text = draft([seen(n, "x\nkeep: [all]", tags) for n in range(4)], [])
    cfg = load(text, tmp_path)
    assert len(cfg.machines) == 1 and cfg.keep == []


def test_lifetimes_from_trail():
    def event(time, ids, tags=None):
        spec = {"resourceType": "instance", "tags": [{"key": k, "value": v} for k, v in tags or []]}
        return {
            "eventTime": time,
            "requestParameters": {"tagSpecificationSet": {"items": [spec]}},
            "responseElements": {"instancesSet": {"items": [{"instanceId": i} for i in ids]}},
        }

    launches = [event("2026-01-01T00:00:00Z", ["i-1", "i-2"], [("Name", "a")])]
    ends = [event("2026-01-01T02:00:00Z", ["i-1"]), {"eventTime": "x", "responseElements": None}]
    (one,) = from_trail(launches, ends, "eu-west-1")
    assert (one.id, one.name, one.hours, one.ended) == ("i-1", "a", 2, True)


def test_trail_reads_pages_and_skips_failures(monkeypatch):
    monkeypatch.setattr(trail.time, "sleep", lambda s: None)
    page = {"Events": [{"CloudTrailEvent": json.dumps(e)} for e in ({"n": 1}, {"errorCode": "X"})]}

    class Aws:
        pages = 0

        def client(self, *a):
            return self

        def lookup_events(self, **query):
            self.pages += 1
            return {**page, "NextToken": "more"} if self.pages < 3 else page

    found, complete = trail.events(Aws(), "r", "RunInstances", datetime.now(UTC))
    assert (len(found), complete) == (3, True)


def test_learn_demo_prints_valid_settings(capsys, tmp_path):
    assert yaml.safe_load(draft([], []))["machines"] == []
    out = io.StringIO()
    args = cli.parser().parse_args(["learn", "--demo"])

    assert cli.run_learn(args, config.Config(), Console(file=out), Console(file=io.StringIO())) == 0
    assert load(out.getvalue(), tmp_path).machines[0].match == ["build-agent-*"]


def test_tags_on_every_machine_do_not_make_one_big_rule(tmp_path):
    tags = {"Environment": "x", "Owner": "me", "CostCenter": "42"}
    runners = [seen(n, f"runner-{n}", tags) for n in range(30)]
    servers = [
        seen(f"s{n}", name, tags, hours=9000, ended=False)
        for n, name in enumerate(["orders-db", "users-db", "website", "billing", "search"])
    ]
    text = draft(runners + servers, [])
    assert [m.match for m in load(text, tmp_path).machines] == [["runner-*"]]
    assert '#  - match: "orders-db"' in text


def test_mixed_lifetimes_get_no_limits(tmp_path):
    tags = {"app-role": "worker"}
    quick = [seen(n, tags=tags) for n in range(20)]
    slow = [seen(f"s{n}", tags=tags, hours=5000, ended=False) for n in range(5)]
    text = draft(quick + slow, [])
    (rule,) = load(text, tmp_path).machines
    assert (rule.max_age_hours, rule.usual_hours) == (None, None)
    assert "MIXED: 5 are still here" in text


def test_keep_never_suggests_hiding_everything():
    names = ["10.0.0.1", "42"]
    text = draft([seen(n, x, hours=9000, ended=False) for n, x in enumerate(names)], [])
    assert '"*' not in text
    assert '#  - match: "i-0"' in text


def test_emoji_and_star_names_match_themselves(tmp_path):
    machines = [seen(n, f"\U0001f600svc*-{n}") for n in range(12)]
    (rule,) = load(draft(machines, []), tmp_path).machines
    assert all(config.matches(rule.match, learn._named(s)) for s in machines)
    assert not config.matches(rule.match, learn._named(seen(1, "\U0001f600svc-long-other-9")))
