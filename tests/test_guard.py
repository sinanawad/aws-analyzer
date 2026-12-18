"""The guard: limits on what is running right now. All names and prices here are made up."""

import io
import json
from datetime import UTC, datetime, timedelta

import pytest
from boto3.session import Session
from botocore.exceptions import ClientError
from moto import mock_aws
from rich.console import Console

from aws_analyzer import cli, collect, config, gather, guard, report
from aws_analyzer.collect import Aws, RegionScanner, brief, running_instances
from aws_analyzer.config import Alert, Config, Keep, MachineRule
from aws_analyzer.models import Instance
from aws_analyzer.pricing import HOURS, Prices

NOW = datetime(2026, 3, 1, 12, tzinfo=UTC)
R = "eu-west-1"
# Exact in binary, so a total can land exactly on a limit.
RATES = {"big": 0.5, "small": 0.0625}
ALERTS = [Alert(usd_per_hour=5), Alert(after_hours=2, count=5), Alert(after_hours=6, count=1)]
WORKERS = MachineRule("Workers", ["server=*build.example.invalid*"], alerts=ALERTS)
SERVER = {"server": "https://build.example.invalid/ci"}


def machines(n, kind, hours, tags=SERVER, region=R, prefix="i"):
    start = NOW - timedelta(hours=hours)
    return [
        Instance(f"{prefix}-{kind}-{hours}-{k}", region, f"secret-name-{k}", start, dict(tags),
                 type=kind, state="running", launched=start)
        for k in range(n)
    ]  # fmt: skip


def check(running, cfg=None):
    cfg = cfg or Config(machines=[WORKERS])
    fleets, total, errors = guard.evaluate(cfg, running, lambda i: RATES.get(i.type), NOW)
    return guard.Watch(NOW, [R], fleets, total, errors)


def reasons(w):
    return [str(c.alert) for _, c in w.reached]


def test_a_burst_of_young_machines_reaches_the_price_limit():
    w = check(machines(11, "big", 0.5))
    assert reasons(w) == ["$5.00/hour running"]
    assert w.fleets[0].rate == 5.5


def test_a_few_old_machines_are_under_every_limit():
    w = check(machines(4, "small", 2))
    assert not w.reached and not w.errors
    assert w.fleets[0].checks[1].count == 4


def test_enough_machines_at_exactly_the_age_reach_the_count():
    assert reasons(check(machines(5, "small", 2))) == ["5 running 2 hours or more"]


def test_one_very_old_machine_is_enough():
    assert reasons(check(machines(1, "small", 6))) == ["1 running 6 hours or more"]


def test_a_stuck_fleet_reaches_every_limit_once():
    w = check(machines(61, "big", 12) + machines(100, "small", 12))
    assert len(w.reached) == 3
    assert w.fleets[0].rate == 61 * 0.5 + 100 * 0.0625


def test_a_total_exactly_on_the_limit_counts():
    assert reasons(check(machines(10, "big", 0.1))) == ["$5.00/hour running"]
    assert not check(machines(9, "big", 0.1) + machines(7, "small", 0.1)).reached


def test_a_price_limit_can_look_only_at_older_machines():
    rule = MachineRule("Workers", ["server=*"], alerts=[Alert(after_hours=1, usd_per_hour=5)])
    cfg = Config(machines=[rule])
    assert not check(machines(40, "big", 0.5), cfg).reached
    assert check(machines(40, "big", 0.5) + machines(10, "big", 1), cfg).reached


def test_age_is_since_the_last_start():
    [old] = machines(1, "small", 1)
    old.created = NOW - timedelta(days=90)
    assert not check([old]).reached


def test_each_machine_is_counted_in_its_first_rule_only():
    other = MachineRule("Other server", ["server=*"], alerts=[Alert(count=3)])
    cfg = Config(machines=[WORKERS, other], alerts=[Alert(count=100)])
    elsewhere = {"server": "https://other.example.invalid/ci"}
    w = check(machines(4, "big", 1) + machines(2, "big", 1, elsewhere, prefix="j"), cfg)
    assert [(f.name, len(f.members)) for f in w.fleets] == [("Workers", 4), ("Other server", 2)]
    assert len(w.total.members) == 6 and not w.reached


def test_unmatched_machines_are_shown_and_count_towards_the_account_limit():
    cfg = Config(machines=[WORKERS], alerts=[Alert(usd_per_hour=1)])
    w = check(machines(3, "big", 1, tags={}), cfg)
    assert [(f.name, len(f.members)) for f in w.fleets] == [("Workers", 0), ("Everything else", 3)]
    assert [f.name for f, _ in w.reached] == ["All machines"]


def test_the_same_machine_listed_twice_is_counted_once():
    [m] = machines(1, "big", 1)
    assert len(check([m, m]).total.members) == 1


def test_kept_machines_still_count():
    cfg = Config(machines=[WORKERS], keep=[Keep(["i-*"])])
    assert check(machines(11, "big", 1), cfg).reached


def test_an_unknown_price_is_never_read_as_under_the_limit():
    w = check(machines(9, "big", 0.1) + machines(1, "mystery", 0.1))
    assert not w.reached
    assert w.fleets[0].unpriced == 1
    assert "cannot be ruled out" in w.errors[0].reason
    reached = check(machines(10, "big", 0.1) + machines(1, "mystery", 0.1))
    assert reached.reached and not reached.errors


def test_an_empty_fleet_is_fine():
    w = check([])
    assert [(f.name, len(f.members)) for f in w.fleets] == [("Workers", 0)]
    assert not w.reached and not w.errors


# --- settings ---------------------------------------------------------------------------


def load(tmp_path, text):
    path = tmp_path / "c.yaml"
    path.write_text(text)
    return config.load(path)


def test_settings_read_alerts(tmp_path):
    cfg = load(
        tmp_path,
        "alerts: [{usd_per_hour: 20}]\n"
        "machines:\n  - name: W\n    match: ['role=worker']\n"
        "    alerts: [{usd_per_hour: 5}, {after_hours: 2.5, count: 5}]\n",
    )
    assert cfg.alerts == [Alert(usd_per_hour=20)]
    assert cfg.machines[0].alerts == [Alert(usd_per_hour=5), Alert(2.5, count=5)]


@pytest.mark.parametrize(
    "bad",
    [
        "{count: 0}",
        "{count: 1.5}",
        "{count: true}",
        "{usd_per_hour: 0}",
        "{usd_per_hour: .inf}",
        "{usd_per_hour: five}",
        "{after_hours: -1, count: 1}",
        "{after_hours: 2}",
        "{count: 1, usd_per_hour: 5}",
        "{count: 1, hours: 2}",
        "5",
    ],
)
def test_settings_reject_alert_mistakes(tmp_path, bad):
    with pytest.raises(config.ConfigError):
        load(tmp_path, f"alerts: [{bad}]")
    with pytest.raises(config.ConfigError):
        load(tmp_path, f"machines:\n  - name: W\n    match: [x]\n    alerts: [{bad}]\n")


def test_the_example_settings_show_alerts(tmp_path):
    text = config.example().replace("machines: []", "machines:").replace("keep: []", "keep:")
    text = text.replace("\n#  ", "\n  ")
    text = text.replace("\n# alerts", "\nalerts")
    cfg = load(tmp_path, text)
    assert cfg.alerts and cfg.machines[0].alerts


# --- reading AWS ------------------------------------------------------------------------


@pytest.fixture
def aws(monkeypatch):
    import os

    for key in [k for k in os.environ if k.startswith("AWS_")]:
        monkeypatch.delenv(key)
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    with mock_aws():
        yield Aws(Session("testing", "testing", region_name=R))


def launch(aws, n=1):
    ec2 = aws.client("ec2", R)
    image = ec2.describe_images()["Images"][0]["ImageId"]
    made = ec2.run_instances(ImageId=image, MinCount=n, MaxCount=n, InstanceType="t3.micro")
    return [i["InstanceId"] for i in made["Instances"]]


def test_lists_only_what_is_running_and_reads_no_metrics(aws, monkeypatch):
    up, down, gone = launch(aws, 3)
    aws.client("ec2", R).stop_instances(InstanceIds=[down])
    aws.client("ec2", R).terminate_instances(InstanceIds=[gone])
    used = []
    client = aws.client
    monkeypatch.setattr(
        aws, "client", lambda service, region: used.append(service) or client(service, region)
    )
    found, errors = running_instances(aws, [R], NOW)
    assert [i.id for i in found] == [up] and errors == []
    assert found[0].launched is not None
    assert set(used) == {"ec2"}


def test_a_region_that_fails_is_reported_without_what_aws_said(aws, monkeypatch):
    message = (
        "User: arn:aws:iam::123456789012:user/someone is not authorized to perform: "
        "ec2:DescribeInstances because no policy allows it"
    )

    def fail(self):
        if self.region == "us-east-1":
            raise ClientError({"Error": {"Code": "UnauthorizedOperation", "Message": message}}, "x")
        return machines(11, "big", 1)

    monkeypatch.setattr(RegionScanner, "running", fail)
    found, errors = running_instances(aws, [R, "us-east-1"], NOW)
    assert len(found) == 11
    assert [(e.region, e.reason) for e in errors] == [
        ("us-east-1", "missing permission ec2:DescribeInstances")
    ]
    other = {"Error": {"Code": "Throttling", "Message": "Rate exceeded for 123456789012"}}
    assert brief(ClientError(other, "x")) == "Throttling"


def test_the_hourly_price_is_the_listed_one():
    item = {
        "product": {"attributes": {"usagetype": "EU-BoxUsage:t3.micro"}},
        "terms": {
            "OnDemand": {"t": {"priceDimensions": {"d": {"pricePerUnit": {"USD": "0.0114"}}}}}
        },
    }
    prices = Prices(lambda service, filters: [item])
    i = Instance("i-1", R, type="t3.micro")
    assert prices.instance_rate(i) == 0.0114
    assert prices.instance(i) == 0.0114 * HOURS
    spot = Prices(lambda service, filters: [], spot=lambda i: 0.004)
    assert spot.instance_rate(Instance("i-2", R, type="t3.micro", spot=True)) == 0.004


# --- the command ------------------------------------------------------------------------


def run(*argv):
    out = io.StringIO()
    args = cli.parser().parse_args(["guard", *argv])
    code = cli.run(args, Console(file=out, width=100), Console(file=io.StringIO()))
    return code, out.getvalue()


@pytest.fixture
def account(tmp_path, monkeypatch):
    """A made-up account behind the real command: set .running and .errors."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    (tmp_path / "aws-analyzer").mkdir()
    (tmp_path / "aws-analyzer" / "config.yaml").write_text(
        "regions: [eu-west-1, us-east-1]\n"
        "machines:\n  - name: Workers\n    match: ['server=*build.example.invalid*']\n"
        "    alerts: [{usd_per_hour: 5}, {after_hours: 6, count: 1}]\n"
    )

    class Fake:
        running, errors, price_errors = [], [], []

    class FakePrices:
        spot_errors = []

        def __init__(self):
            self.errors = Fake.price_errors

        def instance_rate(self, i):
            return RATES.get(i.type)

    monkeypatch.setattr(
        gather, "Session", lambda profile_name=None: type("S", (), {"region_name": R})
    )
    monkeypatch.setattr(gather, "account_id", lambda aws, region: "000000000000")
    monkeypatch.setattr(gather, "aws_prices", lambda aws, cache, now: FakePrices())
    monkeypatch.setattr(
        gather, "running_instances", lambda aws, regions, now: (Fake.running, Fake.errors)
    )
    monkeypatch.setattr(gather, "datetime", type("D", (), {"now": staticmethod(lambda tz: NOW)}))
    return Fake


def test_nothing_over_its_limits_exits_zero(account):
    account.running = machines(2, "big", 1)
    code, text = run()
    assert code == cli.OK and "OK: nothing is over its limits" in text


def test_a_limit_reached_exits_three(account):
    account.running = machines(11, "big", 1)
    code, text = run()
    assert code == cli.ALERT == 3
    assert "ALERT: 1 limit reached" in text and "now $5.50/hour" in text


def test_a_failed_region_exits_two_unless_a_limit_is_reached(account):
    account.errors = [collect.ScanError("us-east-1", "running instances", "Throttling")]
    account.running = machines(2, "big", 1)
    code, text = run()
    assert code == cli.INCOMPLETE and "INCOMPLETE" in text and "us-east-1" in text
    assert "OK: nothing" not in text
    account.running = machines(11, "big", 1)
    code, text = run("--json")
    data = json.loads(text)
    assert code == cli.ALERT and data["status"] == "ALERT" and data["complete"] is False
    assert data["not_checked"][0]["region"] == "us-east-1"


def test_a_missing_price_matters_only_to_a_price_limit(account, tmp_path):
    account.price_errors = [collect.ScanError("all", "price lookup", "arn:aws:iam::123456789012:x")]
    account.running = machines(1, "mystery", 1)
    for flags in ([], ["--json"]):
        code, text = run(*flags)
        assert code == cli.INCOMPLETE and "123456789012" not in text
        assert "cannot be ruled out" in text
    data = json.loads(run("--json")[1])
    assert data["status"] == "INCOMPLETE"
    assert [limit["unsure"] for limit in data["fleets"][0]["limits"]] == [True, False]
    (tmp_path / "aws-analyzer" / "config.yaml").write_text(
        "regions: [eu-west-1]\nmachines:\n  - name: Workers\n    match: ['server=*']\n"
        "    alerts: [{after_hours: 6, count: 3}]\n"
    )
    code, text = run("--json")
    assert code == cli.OK and json.loads(text)["status"] == "OK"


def test_a_run_that_cannot_start_says_little(account, monkeypatch, capsys):
    message = "User: arn:aws:iam::123456789012:user/someone may not call sts:GetCallerIdentity"

    def fail(aws, region):
        raise ClientError({"Error": {"Code": "ExpiredToken", "Message": message}}, "x")

    monkeypatch.setattr(gather, "account_id", fail)
    monkeypatch.setattr("sys.argv", ["aws-analyzer", "guard"])
    with pytest.raises(SystemExit) as stop:
        cli.main()
    said = capsys.readouterr().err
    assert stop.value.code == cli.FATAL
    assert "ExpiredToken" in said and "123456789012" not in said


def test_output_names_nothing_from_the_account_unless_asked(account):
    secret = {**SERVER, "owner": "secret-owner"}
    account.running = machines(11, "big", 7, tags=secret)
    for flags in ([], ["--json"]):
        _, text = run(*flags)
        for word in ("i-big", "secret", "build.example.invalid", "000000000000", "aws ec2"):
            assert word not in text
        assert "Workers" in text
    _, text = run("--show-ids")
    assert "i-big-7-0" in text and "secret" not in text
    _, text = run("--json", "--show-ids")
    data = json.loads(text)
    assert data["fleets"][0]["instances"][0]["id"].startswith("i-big-7-")
    assert "instances" not in data["total"]


def test_json_carries_the_numbers(account):
    account.running = machines(11, "big", 7) + machines(1, "small", 1, tags={}, region="us-east-1")
    data = json.loads(run("--json")[1])
    workers, other = data["fleets"]
    assert workers["running"] == 11 and workers["usd_per_hour"] == 5.5
    assert workers["types"] == {"big": 11} and workers["oldest_hours"] == 7
    assert [limit["reached"] for limit in workers["limits"]] == [True, True]
    assert other["name"] == "Everything else" and other["regions"] == {"us-east-1": 1}
    assert data["total"]["running"] == 12 and data["time"].startswith("2026-03-01T12:00")


def test_settings_without_limits_are_refused(account, tmp_path):
    (tmp_path / "aws-analyzer" / "config.yaml").write_text("regions: [eu-west-1]\n")
    with pytest.raises(config.ConfigError, match="no limits"):
        run()


def test_demo_needs_no_settings_and_shows_an_alert(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    code, text = run("--demo")
    assert code == cli.ALERT and "made-up data" in text and "Build agents" in text


def test_hostile_rule_names_are_harmless(account, tmp_path):
    out = io.StringIO()
    fleets, total, errors = guard.evaluate(
        Config(machines=[MachineRule("[red]x\x1b[2J", ["server=*"], alerts=[Alert(count=1)])]),
        machines(1, "big", 1), lambda i: 1.0, NOW,
    )  # fmt: skip
    report.guard_text(guard.Watch(NOW, [R], fleets, total, errors), Console(file=out, width=100))
    assert "\x1b" not in out.getvalue() and "[red]x[2J" in out.getvalue()


def test_show_ids_belongs_to_guard(monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["aws-analyzer", "scan", "--show-ids"])
    with pytest.raises(SystemExit):
        cli.main()
    assert "--show-ids only goes with guard" in capsys.readouterr().err
