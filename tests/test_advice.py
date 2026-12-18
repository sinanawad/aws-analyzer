from datetime import UTC, datetime, timedelta

import pytest

from aws_analyzer.advice import advise, console_url
from aws_analyzer.models import (
    HIGH,
    LOW,
    Database,
    ElasticIp,
    Finding,
    Image,
    Instance,
    LoadBalancer,
    LogGroup,
    NatGateway,
    Resource,
    Snapshot,
    Volume,
)

NOW = datetime(2026, 6, 1, 12, tzinfo=UTC)
EC2 = "https://eu-west-1.console.aws.amazon.com/ec2/home?region=eu-west-1#"
ARN = "arn:aws:elasticloadbalancing:eu-west-1:000000000000:loadbalancer/app/web/50dc6c495c0c9188"


@pytest.mark.parametrize(
    ("resource", "url"),
    [
        (Instance("i-0a1", "eu-west-1"), EC2 + "InstanceDetails:instanceId=i-0a1"),
        (Volume("vol-0a1", "eu-west-1"), EC2 + "VolumeDetails:volumeId=vol-0a1"),
        (Snapshot("snap-0a1", "eu-west-1"), EC2 + "SnapshotDetails:snapshotId=snap-0a1"),
        (Image("ami-0a1", "eu-west-1"), EC2 + "ImageDetails:imageId=ami-0a1"),
        (
            ElasticIp("eipalloc-0a1", "eu-west-1"),
            EC2 + "ElasticIpDetails:AllocationId=eipalloc-0a1",
        ),
        (ElasticIp("192.0.2.10", "eu-west-1"), EC2 + "Addresses:PublicIp=192.0.2.10"),
        (LoadBalancer(ARN, "eu-west-1"), EC2 + "LoadBalancer:loadBalancerArn=" + ARN),
        (
            LoadBalancer("old lb", "eu-west-1", kind="classic"),
            EC2 + "LoadBalancers:search=old%20lb",
        ),
        (
            NatGateway("nat-0a1", "eu-west-1"),
            "https://eu-west-1.console.aws.amazon.com/vpcconsole/home?region=eu-west-1"
            "#NatGatewayDetails:natGatewayId=nat-0a1",
        ),
        (
            LogGroup("/aws/lambda/web", "eu-west-1"),
            "https://eu-west-1.console.aws.amazon.com/cloudwatch/home?region=eu-west-1"
            "#logsV2:log-groups/log-group/$252Faws$252Flambda$252Fweb",
        ),
        (
            Database("orders", "eu-west-1"),
            "https://eu-west-1.console.aws.amazon.com/rds/home?region=eu-west-1"
            "#database:id=orders;is-cluster=false",
        ),
        (Resource("io2 disks", "eu-west-1"), None),
    ],
)
def test_console_links(resource, url):
    assert console_url(resource) == url


def test_other_partitions_have_their_own_console():
    assert console_url(Volume("vol-1", "us-gov-west-1")).startswith(
        "https://us-gov-west-1.console.amazonaws-us-gov.com/ec2/"
    )
    assert console_url(Volume("vol-1", "cn-north-1")).startswith(
        "https://cn-north-1.console.amazonaws.cn/ec2/"
    )


def volume(age: timedelta, severity=HIGH, **kw) -> Finding:
    v = Volume("vol-0a1", "eu-west-1", "scratch", NOW - age, {"Name": "scratch", "team": "ci"},
               size_gb=100, type="io2", iops=5000, state="available")  # fmt: skip
    return Finding(severity, "Unattached volume", v, ["100 GB io2"], 730.0, **kw)


def test_a_new_disk_is_told_to_wait_and_an_old_one_is_not():
    new = advise(volume(timedelta(minutes=30), LOW), NOW)
    assert "Look again tomorrow" in new.meaning
    old = advise(volume(timedelta(days=10)), NOW)
    assert "Look again tomorrow" not in old.meaning
    facts = dict(old.facts)
    assert facts["Created"] == "Fri 22 May 2026 12:00 UTC, 10 days ago"
    assert facts["Disk"] == "100 GB io2 with 5,000 IOPS, billed on top of the space"
    assert facts["Costs"] == "$730 a month, which is $24.00 a day or $1.00 an hour"
    # A disk bills attached or not, so this is a ceiling on what it wasted.
    assert facts["So far"].startswith("at most $240 since it was created")
    assert facts["Tags"] == "team=ci"
    cheap = Finding(LOW, "Old snapshot", Snapshot("snap-1", "r"), [], 0.4, upper_bound=True)
    assert dict(advise(cheap, NOW).facts)["Costs"] == "$0.40 a month, which is $0.01 a day"


def test_checks_only_read():
    reading = ("describe-", "lookup-events")
    kinds = {
        "Unattached volume": Volume("vol-1", "eu-west-1"),
        "Running instance": Instance("i-1", "eu-west-1", state="running"),
        "Stopped instance": Instance("i-1", "eu-west-1", state="stopped"),
        "Unused Elastic IP": ElasticIp("eipalloc-1", "eu-west-1"),
        "Idle classic load balancer": LoadBalancer("lb", "eu-west-1", kind="classic"),
        "Idle application load balancer": LoadBalancer(ARN, "eu-west-1"),
        "Idle NAT gateway": NatGateway("nat-1", "eu-west-1"),
        "Idle database": Database("db", "eu-west-1"),
        "Old snapshot": Snapshot("snap-1", "eu-west-1"),
        "Unused image": Image("ami-1", "eu-west-1"),
    }
    for kind, resource in kinds.items():
        a = advise(Finding(HIGH, kind, resource, []), NOW)
        assert a.meaning and a.steps and a.checks, kind
        for c in a.checks:
            assert c.split()[2].startswith(reading), c
            assert "--region eu-west-1" in c


def test_cost_so_far_counts_from_the_right_moment():
    def so_far(i, **kw):
        return dict(advise(Finding(HIGH, "x", i, [], 730.0, **kw), NOW).facts).get("So far", "")

    day = timedelta(days=1)
    stopped = Instance("i-1", "r", created=NOW - 30 * day, state="stopped",
                       stopped_since=NOW - 2 * day)  # fmt: skip
    assert so_far(stopped).startswith("about $48.00 for its disks since it stopped")
    running = Instance("i-1", "r", created=NOW - 30 * day, launched=NOW - day, state="running")
    assert so_far(running).startswith("about $24.00 since it last started")
    assert so_far(ElasticIp("eipalloc-1", "r")) == ""  # AWS gives no creation time
    assert so_far(Volume("vol-1", "r", created=NOW - day), saving=True, quiet=True) == ""


def test_unknown_kinds_still_get_the_facts():
    a = advise(Finding(LOW, "Something new", Resource("x", "r"), []), NOW)
    assert a.facts == []  # it stands for a line in the bill, which has no tags
    owned = advise(Finding(LOW, "Something new", Volume("vol-1", "r"), []), NOW)
    assert ("Tags", "none, so nothing says who owns it") in owned.facts
    assert not a.steps and not a.checks
