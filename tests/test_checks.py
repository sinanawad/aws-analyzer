from datetime import UTC, datetime, timedelta

import pytest

from aws_analyzer.checks import check_all, group
from aws_analyzer.config import Config, Keep, MachineRule
from aws_analyzer.demo import DemoPrices
from aws_analyzer.models import (
    Database,
    ElasticIp,
    HourSample,
    Image,
    Instance,
    LoadBalancer,
    LogGroup,
    NatGateway,
    RegionData,
    Snapshot,
    Volume,
)

AGENTS = MachineRule("Agents", ["*builder*"], max_age_hours=24, disposable=True)
NOW = datetime(2026, 12, 16, 12, tzinfo=UTC)
R = "eu-west-1"


class FlatPrices(DemoPrices):
    def instance(self, i):
        return 100.0


def ago(**kw):
    return NOW - timedelta(**kw)


def samples(hours, busy=lambda n: False):
    """One sample per hour; `n` is how many hours ago it started."""
    return [
        HourSample(ago(hours=n), 80.0 if busy(n) else 0.5, 5e8 if busy(n) else 1e6)
        for n in range(hours, 0, -1)
    ]


def instance(**kw):
    defaults = dict(id="i-1", region=R, created=ago(days=10), type="t3.large", state="running")
    return Instance(**{**defaults, **kw})


def check(cfg=None, prices=None, **data):
    cfg = cfg or Config(machines=[AGENTS])
    return check_all([RegionData(R, **data)], cfg, prices or FlatPrices(), NOW)


def only(result):
    assert len(result.findings) == 1
    return result.findings[0]


def test_built_once_then_abandoned_is_high():
    i = instance(name="builder-agent", samples=samples(240, busy=lambda n: n == 239))
    f = only(check(instances=[i]))
    assert f.severity == "HIGH"
    assert "idle 9 days" in f.evidence[1]
    assert f.commands == ["aws ec2 terminate-instances --region eu-west-1 --instance-ids i-1"]


def test_busy_production_server_is_low_without_commands():
    i = instance(created=ago(days=400), samples=samples(336, busy=lambda n: n % 8 == 0))
    f = only(check(instances=[i]))
    assert f.severity == "LOW"
    assert f.commands == []


@pytest.mark.parametrize("metrics", [None, [], samples(336)[:300]])
def test_missing_metrics_are_unknown_not_idle(metrics):
    f = only(check(instances=[instance(samples=metrics)]))
    assert f.severity == "LOW" and f.commands == []
    assert "unknown" in f.evidence[1]


def test_machine_rules_set_their_own_age_limit():
    young = dict(created=ago(hours=30), samples=samples(30))
    assert check(instances=[instance(**young)]).findings == []
    for mark in ({"key_pair": "My-Builder"}, {"tags": {"by": "builder"}}):
        f = only(check(instances=[instance(**young, **mark)]))
        assert f.severity == "MEDIUM" and f.commands == []


def test_surviving_disks_and_addresses_get_their_own_commands():
    f = only(
        check(
            instances=[
                instance(
                    name="builder-agent",
                    samples=samples(240),
                    disks={"vol-1": True, "vol-2": False},
                )
            ],
            volumes=[
                Volume("vol-1", R, size_gb=100, type="gp3", state="in-use"),
                Volume("vol-2", R, size_gb=500, type="gp3", state="in-use"),
            ],
            ips=[ElasticIp("eipalloc-1", R, address="192.0.2.1", associated=True,
                           instance_id="i-1")],
        )
    )  # fmt: skip
    assert f.monthly_cost == pytest.approx(100 + 600 * 0.08)
    assert [c.split()[2] for c in f.commands] == [
        "terminate-instances",
        "wait",
        "delete-volume",
        "release-address",
    ]
    assert "vol-2" in f.commands[2]


def test_scaling_group_member_gets_advice_instead_of_commands():
    f = only(
        check(instances=[instance(samples=samples(240), managed_by="Auto Scaling group workers")])
    )
    assert f.commands == []
    assert "workers" in f.note


def test_stopped_instance_costs_only_storage_and_address():
    def stopped(size):
        return only(
            check(
                instances=[
                    instance(state="stopped", disks={"vol-1": True}, stopped_since=ago(days=9))
                ],
                volumes=[Volume("vol-1", R, size_gb=size, type="gp3", state="in-use")],
                ips=[],
            )
        )

    assert (stopped(300).severity, stopped(8).severity) == ("HIGH", "MEDIUM")
    assert stopped(300).monthly_cost == pytest.approx(24)


def test_unreadable_volumes_make_the_cost_partial():
    f = only(check(instances=[instance(samples=samples(240), disks={"vol-1": True})]))
    assert f.partial_cost
    assert f.monthly_cost == 100


def test_unattached_volumes():
    def volume(**kw):
        v = Volume("vol-1", R, **{"size_gb": 10, "state": "available", **kw})
        return check(volumes=[v]).findings

    assert volume(created=ago(days=3))[0].severity == "MEDIUM"
    assert volume(created=ago(days=3), size_gb=100)[0].severity == "HIGH"
    assert volume(created=ago(hours=2), size_gb=100)[0].severity == "LOW"
    assert volume(created=ago(days=3), state="in-use") == []


def test_snapshots_used_by_images_are_not_reported():
    snaps = [Snapshot("snap-1", R, created=ago(days=100), size_gb=1),
             Snapshot("snap-2", R, created=ago(days=100), size_gb=1)]  # fmt: skip
    images = [Image("ami-1", R, created=ago(days=100), snapshot_ids=["snap-1"])]
    result = check(snapshots=snaps, images=images, instances=[])
    assert {f.resource.id for f in result.findings} == {"ami-1", "snap-2"}

    unreadable = check(snapshots=snaps, images=None)
    assert unreadable.findings == []
    assert unreadable.errors[0].check == "unused snapshots"


def test_idle_services_need_proof():
    def lb(**kw):
        return LoadBalancer("lb", R, **{"created": ago(days=30), "targets": 1, **kw})

    assert len(check(load_balancers=[lb(traffic=0)]).findings) == 1
    assert check(load_balancers=[lb(traffic=None)]).findings == []
    assert check(load_balancers=[lb(traffic=9, targets=0)]).findings == []
    assert check(load_balancers=[lb(traffic=0, created=ago(days=2))]).findings == []

    nat = NatGateway("nat-1", R, created=ago(days=30))
    unknown = check(nat_gateways=[nat])
    assert unknown.findings == [] and unknown.errors


def test_databases():
    def db(**kw):
        d = Database("db", R, created=ago(days=30), engine="postgres", state="available", **kw)
        return only(check(databases=[d]))

    assert "--final-db-snapshot-identifier db-final" in db(max_connections=0).commands[0]
    assert "--skip-final-snapshot" in db(max_connections=0, replica=True).commands[0]


def test_keep_by_id_or_tag():
    vols = [Volume("vol-1", R, created=ago(days=3), state="available"),
            Volume("vol-2", R, created=ago(days=3), state="available", tags={"keep": "yes"}),
            Volume("vol-3", R, created=ago(days=3), state="available")]  # fmt: skip
    cfg = Config(keep=[Keep(["vol-1", "KEEP=y*"], "needed"), Keep(["nothing"])])
    result = check(cfg, volumes=vols)
    assert only(result).resource.id == "vol-3"
    assert result.kept == {"needed": 2}


def test_quiet_weekend_gets_no_command():
    i = instance(
        name="builder-controller", created=ago(days=400), samples=samples(336, lambda n: n > 48)
    )
    f = only(check(instances=[i]))
    assert f.severity == "MEDIUM" and f.commands == []


def test_recently_stopped_gets_no_command():
    def stopped(when):
        i = instance(state="stopped", disks={"vol-1": True}, stopped_since=when)
        return only(check(instances=[i]))

    assert stopped(ago(hours=1)).severity == "LOW"
    assert stopped(ago(hours=1)).commands == stopped(None).commands == []
    assert stopped(ago(days=8)).commands


def test_kubernetes_volume_gets_no_command():
    tags = {"kubernetes.io/created-for/pvc/name": "data-db-0"}
    v = Volume("vol-1", R, created=ago(days=30), tags=tags, size_gb=500, state="available")
    f = only(check(volumes=[v]))
    assert f.severity == "HIGH" and f.commands == [] and "Kubernetes" in f.note


def test_database_cluster_member_gets_no_command():
    d = Database("db", R, created=ago(days=30), engine="postgres", cluster="c", max_connections=0)
    assert only(check(databases=[d])).commands == []


def test_quiet_server_that_is_not_a_build_machine_gets_no_command():
    i = instance(name="shared-cache", created=ago(days=400), samples=samples(336))
    f = only(check(instances=[i]))
    assert f.severity == "MEDIUM" and f.commands == [] and "owner" in f.note


def test_grouping_merges_twins_but_keeps_surviving_disks_separate():
    def agent(n, **kw):
        return instance(id=f"i-{n}", name=f"builder-{n}", samples=samples(240), **kw)

    [g] = group(check(instances=[agent(1), agent(2)]).findings)
    assert len(g.findings) == 2
    assert [c.split("--instance-ids ")[1] for c in g.commands] == ["i-1 i-2"]

    disks = {"disks": {"vol-1": False}}
    [g] = group(check(instances=[agent(1), agent(2, **disks)]).findings)
    assert sum("terminate-instances" in c for c in g.commands) == 2
    assert sum("delete-volume" in c for c in g.commands) == 1


def test_only_disposable_machines_get_commands_and_first_rule_wins():
    i = instance(name="builder-main", samples=samples(240))
    main = MachineRule("Controller", ["builder-main"])
    assert only(check(Config(), instances=[i])).commands == []
    assert only(check(Config(machines=[main, AGENTS]), instances=[i])).commands == []
    assert only(check(Config(machines=[AGENTS, main]), instances=[i])).commands


# --- outlived its kind -------------------------------------------------------

QUICK = MachineRule("CI", ["ci-*"], max_age_hours=24, usual_hours=0.5, disposable=True)


def young(hours, busy=lambda n: False, **kw):
    return instance(name="ci-1", created=ago(hours=hours), samples=samples(hours, busy), **kw)


def test_machine_well_past_its_usual_life_is_reported_within_hours():
    cfg = Config(machines=[QUICK])
    f = only(check(cfg, instances=[young(9, busy=lambda n: n > 7)]))
    assert (f.kind, f.severity, f.commands) == ("Outlived its kind", "MEDIUM", [])
    assert f.varies == ["up for 9 hours", "quiet for the last 7 hours"]
    assert "gone within 30 minutes" in f.evidence[0]
    assert check(cfg, instances=[young(2)]).findings == []
    assert check(Config(), instances=[young(9)]).findings == []


def test_overdue_but_busy_or_unknown_is_only_worth_a_look():
    cfg = Config(machines=[QUICK])
    assert only(check(cfg, instances=[young(9, busy=lambda n: True)])).severity == "LOW"
    blind = young(9)
    blind.samples = None
    f = only(check(cfg, instances=[blind]))
    assert (f.severity, f.varies[1]) == ("LOW", "activity unknown")


def test_overdue_rule_never_loosens_the_terminate_gate():
    cfg = Config(machines=[QUICK])
    for hours in (9, 30, 100):
        assert only(check(cfg, instances=[young(hours)])).commands == []
    f = only(check(cfg, instances=[young(240)]))
    assert (f.kind, f.severity, len(f.commands)) == ("Running instance", "HIGH", 1)


def test_many_overdue_machines_share_one_entry():
    many = [young(n, id=f"i-{n}") for n in (9, 10, 11)]
    [g] = group(check(Config(machines=[QUICK]), instances=many).findings)
    assert len(g.findings) == 3
    assert not any("up for" in e for e in g.evidence)


# --- quiet costs -------------------------------------------------------------


def fast_disk(**kw):
    given = dict(type="io2", size_gb=100, iops=5000, state="in-use", peak_iops=1000, peak_mib=50)
    return Volume("vol-1", R, **{**given, "watched_hours": 120, **kw})


def test_fast_disk_gets_a_smaller_setting():
    f = only(check(volumes=[fast_disk()]))
    assert (f.quiet, f.saving, f.monthly_cost) == (True, True, 325)
    assert f.commands == [
        f"aws ec2 modify-volume --region {R} --volume-id vol-1 --volume-type gp3 "
        "--iops 3000 --throughput 125"
    ]


def test_fast_disk_limits():
    brief = only(check(volumes=[fast_disk(watched_hours=1)]))
    assert (brief.commands, brief.monthly_cost) == ([], None)
    for skip in (
        dict(peak_iops=None),
        dict(multi_attach=True),
        dict(peak_iops=15000),
        dict(peak_mib=700),
        dict(peak_iops=4000, size_gb=8),
    ):
        assert check(volumes=[fast_disk(**skip)]).findings == []


def nat(**kw):
    return NatGateway("nat-1", R, created=ago(days=99), vpc="vpc-1", traffic=1, **kw)


def test_nat_traffic_is_reported_only_without_the_endpoint():
    busy = nat(processed=14 * 10 * 2**30)
    f = only(check(nat_gateways=[busy], endpoints=[("vpc-2", "s3")]))
    assert f.upper_bound and f.quiet and f.commands == []
    assert f.monthly_cost == pytest.approx(300 * 0.045)
    assert check(nat_gateways=[busy], endpoints=[("vpc-1", "s3")]).findings == []
    assert check(nat_gateways=[busy], endpoints=None).findings == []
    assert check(nat_gateways=[nat(processed=1e6)], endpoints=[]).findings == []


def test_logs_without_an_expiry():
    gib = 2**30
    logs = [
        LogGroup("/a b", R, stored_bytes=10 * gib),
        LogGroup("/expires", R, stored_bytes=10 * gib, retention_days=30),
        LogGroup("/small", R, stored_bytes=1000),
    ]
    f = only(check(log_groups=logs))
    assert f.commands[0].endswith("--log-group-name '/a b' --retention-in-days 90")
    assert "permanently deletes" in f.note


# --- when a removal command is allowed ---------------------------------------


def test_time_without_figures_is_not_idle_time():
    """Busy 9 days ago, stopped, then started again 30 hours ago."""
    every = samples(240, lambda n: n > 216)
    gap = [s for s in every if not ago(hours=216) <= s.start < ago(hours=30)]
    f = only(check(instances=[instance(name="builder-1", created=ago(days=10), samples=gap)]))
    assert f.commands == [] and "idle 30 hours" in " ".join(f.evidence)


def test_machine_is_never_idle_longer_than_it_exists():
    i = instance(name="builder-1", created=ago(hours=25), samples=samples(240))
    assert only(check(instances=[i])).commands == []


def test_disk_meant_to_outlive_its_machine_needs_a_disposable_rule():
    kept = Volume("vol-1", R, size_gb=500, type="gp3", state="in-use")
    i = instance(name="prod-db", state="stopped", stopped_since=ago(days=8), disks={"vol-1": False})
    f = only(check(instances=[i], volumes=[kept]))
    assert not any("delete-volume" in c for c in f.commands)
    assert "vol-1 was set to outlive this machine" in f.note
    i.name = "builder-1"
    assert any("delete-volume" in c for c in only(check(instances=[i], volumes=[kept])).commands)


def test_evidence_says_what_the_rule_matched():
    i = instance(name="payments", key_pair="builder-key", samples=samples(240))
    assert only(check(instances=[i])).varies == ["matched by key pair builder-key"]


def test_no_setting_allows_a_terminate_command_within_a_week():
    cfg = Config(machines=[AGENTS], command_after_hours=0)
    quiet = instance(name="builder-1", samples=samples(48))
    assert only(check(cfg, instances=[quiet])).commands == []
    gone = instance(state="stopped", stopped_since=ago(days=2), disks={"vol-1": True})
    assert only(check(cfg, instances=[gone])).commands == []
