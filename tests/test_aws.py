"""Collection, pricing and history against simulated AWS responses."""

import json
import os
from datetime import UTC, date, datetime, timedelta

import pytest
from boto3.session import Session
from botocore.exceptions import ClientError, ConnectTimeoutError
from moto import mock_aws

from aws_analyzer.collect import Aws, RegionScanner, explain, manager, scan_regions, stopped_since
from aws_analyzer.history import CostHistory, HistoryError
from aws_analyzer.models import Instance, LoadBalancer, Volume
from aws_analyzer.pricing import Prices, usage_name

NOW = datetime.now(UTC)
R = "eu-west-1"


def denied(code="AccessDenied", message="not allowed"):
    return ClientError({"Error": {"Code": code, "Message": message}}, "Operation")


@pytest.fixture
def aws(monkeypatch):
    for key in [k for k in os.environ if k.startswith("AWS_")]:
        monkeypatch.delenv(key)
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    with mock_aws():
        yield Aws(Session("testing", "testing", region_name=R))


def launch(aws):
    ec2 = aws.client("ec2", R)
    image = ec2.describe_images()["Images"][0]["ImageId"]
    return ec2.run_instances(ImageId=image, MinCount=1, MaxCount=1, InstanceType="t3.micro")[
        "Instances"
    ][0]["InstanceId"]


def test_empty_region_scans_cleanly(aws):
    [data], errors = scan_regions(aws, [R], NOW)
    assert errors == []
    assert data.instances == [] and data.volumes == [] and data.databases == []


def test_collects_instances_volumes_and_metrics(aws):
    instance_id = launch(aws)
    hour = NOW.replace(minute=0, second=0, microsecond=0) - timedelta(hours=2)
    dims = [{"Name": "InstanceId", "Value": instance_id}]
    aws.client("cloudwatch", R).put_metric_data(
        Namespace="AWS/EC2",
        MetricData=[
            dict(MetricName="CPUUtilization", Dimensions=dims, Timestamp=hour, Value=42.0),
            dict(MetricName="NetworkIn", Dimensions=dims, Timestamp=hour, Value=10.0),
            dict(MetricName="NetworkOut", Dimensions=dims, Timestamp=hour, Value=5.0),
        ],
    )
    aws.client("ec2", R).create_volume(AvailabilityZone=f"{R}a", Size=500)
    [data], errors = scan_regions(aws, [R], NOW)
    assert errors == []
    [i] = data.instances
    assert (i.id, i.state, len(i.disks)) == (instance_id, "running", 1)
    [s] = i.samples
    assert (s.cpu, s.network_bytes) == (42.0, 15.0)
    assert {v.size_gb for v in data.volumes if v.state == "available"} == {500}


def test_load_balancer_targets_and_tags(aws):
    ec2, elb = aws.client("ec2", R), aws.client("elbv2", R)
    subnets = [s["SubnetId"] for s in ec2.describe_subnets()["Subnets"]][:2]
    elb.create_load_balancer(Name="web", Subnets=subnets, Tags=[{"Key": "a", "Value": "b"}])
    aws.client("elb", R).create_load_balancer(
        LoadBalancerName="old",
        Listeners=[{"Protocol": "HTTP", "LoadBalancerPort": 80, "InstancePort": 80}],
        AvailabilityZones=[f"{R}a"],
    )
    [data], errors = scan_regions(aws, [R], NOW)
    assert errors == []
    found = {b.name: b for b in data.load_balancers}
    assert found["web"].tags == {"a": "b"}
    assert (found["web"].targets, found["web"].traffic) == (0, 0)
    assert found["old"].kind == "classic"


def test_failure_is_recorded_and_other_checks_continue(aws, monkeypatch):
    launch(aws)

    def fail(self):
        raise denied()

    monkeypatch.setattr(RegionScanner, "volumes", fail)
    monkeypatch.setattr(RegionScanner, "samples", lambda self, i: fail(self))
    [data], errors = scan_regions(aws, [R], NOW)
    assert data.volumes is None
    assert data.instances[0].samples is None
    assert {e.check for e in errors} == {"volumes", "instance metrics"}


def test_age_survives_a_restart(aws):
    first, restarted = NOW - timedelta(days=90), NOW - timedelta(days=1)
    raw = {
        "InstanceId": "i-1",
        "InstanceType": "t3.micro",
        "State": {"Name": "running"},
        "LaunchTime": restarted,
        "NetworkInterfaces": [{"Attachment": {"DeviceIndex": 0, "AttachTime": first}}],
    }
    assert RegionScanner(aws, R, NOW)._instance(raw).created == first


def test_stopped_since():
    when = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
    assert stopped_since("User initiated (2026-01-02 03:04:05 GMT)") == when
    assert stopped_since("something else") is None


# --- prices ------------------------------------------------------------------


def product(usagetype, usd, **attributes):
    return {
        "product": {"attributes": {"usagetype": usagetype, **attributes}},
        "terms": {"OnDemand": {"t": {"priceDimensions": {"d": {"pricePerUnit": {"USD": usd}}}}}},
    }


def test_prices_match_exact_usage(tmp_path):
    calls = []

    def fetch(service, filters):
        calls.append(service)
        if service == "AWSELB":
            return [product("APS9-LoadBalancerUsage", "0.02"),
                    product("APS9-TS-LoadBalancerUsage", "0.005")]  # fmt: skip
        return [product("EU-EBS:VolumeUsage.gp3", "0.08"),
                product("EU-EBS:VolumeP-IOPS.gp3", "0.005"),
                product("EU-EBS:VolumeP-Throughput.gp3", "40.96")]  # fmt: skip

    prices = Prices(fetch, cache=tmp_path)
    assert prices.load_balancer(LoadBalancer("x", R)) == pytest.approx(14.6)
    v = Volume("v", R, size_gb=100, type="gp3", iops=4000, throughput=225)
    assert prices.volume(v) == pytest.approx(8 + 5 + 4)
    assert Prices(fetch, cache=tmp_path).volume(v) == pytest.approx(17)
    assert calls == ["AWSELB", "AmazonEC2"]


def test_ambiguous_missing_and_denied_prices_are_unknown():
    i = Instance("i", R, type="t3.micro")
    two = [product("EU-BoxUsage:t3.micro", "1"), product("EU-BoxUsage:t3.micro", "2")]
    assert Prices(lambda *_: two).instance(i) is None
    assert Prices(lambda *_: []).instance(i) is None

    def fail(*_):
        raise denied()

    prices = Prices(fail)
    assert prices.instance(i) is None and prices.public_ip(R) is None
    assert len(prices.errors) == 1


def test_usage_name():
    assert usage_name("BoxUsage:t3.micro") == "BoxUsage:t3.micro"
    assert usage_name("USE2-BoxUsage:t3.micro") == "BoxUsage:t3.micro"
    assert usage_name("TS-LoadBalancerUsage") == "TS-LoadBalancerUsage"


# --- history -----------------------------------------------------------------


class FakeCostExplorer:
    def __init__(self, limit=38, error=None):
        self.limit, self.error, self.calls = limit, error, []

    def get_cost_and_usage(self, **kw):
        self.calls.append(kw)
        if self.error:
            raise self.error
        start = date.fromisoformat(kw["TimePeriod"]["Start"])
        end = date.fromisoformat(kw["TimePeriod"]["End"])
        months = []
        while start < end:
            months.append(start)
            start = date(start.year + start.month // 12, start.month % 12 + 1, 1)
        if len(months) > self.limit:
            raise denied("ValidationException", "beyond 14 months")

        def group(kind, amount):
            cost = {"UnblendedCost": {"Amount": amount, "Unit": "USD"}}
            return {"Keys": ["EC2", kind], "Metrics": cost}

        half = len(months) // 2
        second = "NextPageToken" in kw
        page = {
            "ResultsByTime": [
                {
                    "TimePeriod": {"Start": m.isoformat()},
                    "Groups": [group("Usage", "10"), group("Credit", "-4")],
                }
                for m in (months[half:] if second else months[:half])
            ]
        }
        return page if second else {**page, "NextPageToken": "more"}


TODAY = date(2026, 12, 16)


def test_history_reads_all_pages_and_caches(tmp_path):
    store, ce = tmp_path / "h.json", FakeCostExplorer()
    h = CostHistory(ce, store, TODAY).get()
    assert (len(h.visible()), h.visible()[0], h.visible()[-1]) == (38, "2023-11", "2026-12")
    assert (h.spend("2026-12"), h.credits("2026-12"), h.requests) == (10, -4, 2)

    assert CostHistory(ce, store, TODAY).get().requests == 0
    later = CostHistory(ce, store, TODAY + timedelta(days=1)).get()
    assert ce.calls[-1]["TimePeriod"]["Start"] == "2026-10-01"
    assert len(later.visible()) == 38


def test_history_falls_back_to_14_months(tmp_path):
    h = CostHistory(FakeCostExplorer(limit=14), tmp_path / "h.json", TODAY).get()
    assert h.visible()[0] == "2025-11"


def test_history_outlives_the_aws_window_and_failures(tmp_path):
    store = tmp_path / "h.json"
    old = {"2020-01": {"EC2": {"Usage": 5.0}}}
    store.write_text(json.dumps({"months": old, "refreshed": "", "currency": "USD"}))
    assert "2020-01" in CostHistory(FakeCostExplorer(), store, TODAY).get().months
    broken = FakeCostExplorer(error=denied())
    h = CostHistory(broken, store, TODAY + timedelta(days=1)).get()
    assert "2020-01" in h.months and "saved data only" in h.warning


def test_cost_explorer_not_enabled_explains_what_to_do(tmp_path):
    error = denied("AccessDeniedException", "User not enabled for cost explorer access")
    with pytest.raises(HistoryError, match="Open Cost Explorer once"):
        CostHistory(FakeCostExplorer(error=error), tmp_path / "h.json", TODAY).get()


def test_fleet_members_are_recognised():
    assert manager({"aws:ec2:fleet-id": "fleet-1"}) == "EC2 Fleet fleet-1"
    assert manager({"Name": "x"}) == ""


def test_unreachable_region_fails_once(aws, monkeypatch):
    class Unreachable:
        def __getattr__(self, name):
            def call(*_, **__):
                raise ConnectTimeoutError(endpoint_url="https://example.invalid")

            return call

    monkeypatch.setattr(aws, "client", lambda *_: Unreachable())
    [data], errors = scan_regions(aws, [R], NOW)
    assert data.instances is None
    assert [e.check for e in errors] == ["everything"]


def test_collects_logs_endpoints_and_disk_peaks(aws):
    logs, ec2 = aws.client("logs", R), aws.client("ec2", R)
    logs.create_log_group(logGroupName="/forever")
    logs.create_log_group(logGroupName="/short")
    logs.put_retention_policy(logGroupName="/short", retentionInDays=7)
    vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    ec2.create_vpc_endpoint(VpcId=vpc, ServiceName=f"com.amazonaws.{R}.s3")
    [data], errors = scan_regions(aws, [R], NOW)
    assert errors == []
    assert {g.id: g.retention_days for g in data.log_groups} == {"/forever": None, "/short": 7}
    assert data.endpoints == [(vpc, "s3")]

    scanner, at = RegionScanner(aws, R, NOW), NOW - timedelta(hours=1)
    scanner.points = lambda ns, metric, *_, **__: [
        {"Timestamp": at, "Sum": 300 * (1024**2 if "Bytes" in metric else 10)}
    ]
    v = Volume("vol-1", R, type="io2", iops=5000, state="in-use")
    scanner.disk(v)
    assert (v.peak_iops, v.peak_mib) == (20, 2)


def test_denied_errors_name_only_the_missing_permission():
    text = "User: arn:x is not authorized to perform: logs:DescribeLogGroups on resource: y"
    assert explain(denied(message=text)) == "missing permission logs:DescribeLogGroups"
    assert explain(denied()) == "AccessDenied: not allowed"
