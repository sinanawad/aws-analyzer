"""Made-up account for trying the report without AWS access."""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta

from .collect import GIB
from .config import Alert, Config, MachineRule
from .daily import STORAGE, Daily, add_drivers, find_spikes
from .history import MAX_MONTHS, History, label, month_start
from .learn import Seen
from .models import (
    ElasticIp,
    HourSample,
    Instance,
    LoadBalancer,
    LogGroup,
    NatGateway,
    RegionData,
    ScanError,
    Snapshot,
    Volume,
)
from .why import Answer, Launcher

ACCOUNT = "000000000000"


def config(command_profile: str = "") -> Config:
    rule = MachineRule(
        "Build agents", ["build-*"], max_age_hours=24, usual_hours=0.5, disposable=True,
        alerts=[Alert(usd_per_hour=0.5), Alert(after_hours=6, count=1)],
    )  # fmt: skip
    return Config(command_profile=command_profile, machines=[rule])


class DemoPrices:
    errors: list[ScanError] = []
    spot_errors: list[ScanError] = []

    def instance(self, i):
        return {"m5.2xlarge": 280.3, "c5.xlarge": 124.1, "t3.large": 60.7}[i.type]

    def instance_rate(self, i):
        return self.instance(i) / 730

    def volume(self, v):
        return v.size_gb * 0.08 + (v.iops * 0.065 if v.type == "io2" else 0)

    def snapshot(self, s):
        return s.size_gb * 0.05

    def public_ip(self, region, idle=False):
        return 3.65

    def load_balancer(self, b):
        return 16.43

    def nat_gateway(self, region):
        return 32.85

    def nat_traffic(self, region):
        return 0.045

    def logs(self, g):
        return g.stored_bytes / GIB * 0.03

    def database(self, d):
        return None


def _hours(now: datetime, days: int, busy_until: int | None) -> list[HourSample]:
    """`busy_until`: hours ago that the last busy hour ended."""
    start = now.replace(minute=0, second=0, microsecond=0)
    return [
        HourSample(start - timedelta(hours=n), *((72, 9e8) if n > busy else (0.6, 2e6)))
        for n in range(days * 24, 0, -1)
        for busy in [busy_until if busy_until is not None else 10**6]
    ]


def regions(now: datetime) -> list[RegionData]:
    def ago(days: float) -> datetime:
        return now - timedelta(days=days)

    ireland, virginia = "eu-west-1", "us-east-1"
    return [
        RegionData(
            ireland,
            instances=[
                Instance(
                    "i-0demo0000000000a1", ireland, "build-agent-17", ago(43),
                    {"Name": "build-agent-17", "job": "nightly-build"},
                    type="m5.2xlarge", state="running", key_pair="build-key",
                    security_groups=["build-agents"], public_ips=1,
                    disks={"vol-0demo00000000a1": True, "vol-0demo00000000a2": False},
                    samples=_hours(now, 14, 24 * 10),
                ),
                Instance(
                    "i-0demo0000000000a3", ireland, "build-agent-42", now - timedelta(hours=9),
                    {"Name": "build-agent-42", "job": "pull-request"},
                    type="m5.2xlarge", state="running", key_pair="build-key",
                    security_groups=["build-agents"], samples=_hours(now, 14, 7)[-9:],
                ),
                Instance(
                    "i-0demo0000000000a2", ireland, "web-production", ago(410),
                    {"Name": "web-production", "env": "prod"},
                    type="t3.large", state="running", key_pair="ops",
                    security_groups=["web"], disks={"vol-0demo00000000a3": True},
                    samples=_hours(now, 14, 0),
                ),
            ],
            volumes=[
                Volume("vol-0demo00000000a1", ireland, created=ago(43), size_gb=100,
                       type="gp3", state="in-use"),
                Volume("vol-0demo00000000a2", ireland, created=ago(43), size_gb=500,
                       type="gp3", state="in-use"),
                Volume("vol-0demo00000000a3", ireland, created=ago(410), size_gb=50,
                       type="io2", state="in-use", iops=5000, peak_iops=900, peak_mib=40,
                       watched_hours=120),
            ],
            snapshots=[
                Snapshot("snap-0demo0000000a1", ireland, "before-upgrade", ago(380), size_gb=200)
            ],
            images=[], ips=[], load_balancers=[], databases=[],
            nat_gateways=[
                NatGateway("nat-0demo0000000a1", ireland, "main", ago(300), vpc="vpc-0demo00a1",
                           traffic=4e11, processed=1.6e12)
            ],
            log_groups=[
                LogGroup("/app/web-production", ireland, created=ago(700), stored_bytes=9e11)
            ],
            endpoints=[],
        ),
        RegionData(
            virginia,
            instances=[
                Instance(
                    "i-0demo0000000000b1", virginia, "integration-test", ago(95),
                    {"Name": "integration-test"},
                    type="c5.xlarge", state="stopped", stopped_since=ago(90),
                    key_pair="build-key", security_groups=["default"],
                    disks={"vol-0demo00000000b1": True},
                )
            ],
            volumes=[
                Volume("vol-0demo00000000b1", virginia, created=ago(95), size_gb=300,
                       type="gp3", state="in-use"),
                Volume("vol-0demo00000000b2", virginia, "build-cache", ago(150), size_gb=1000,
                       type="gp3", state="available"),
                Volume("vol-0demo00000000b3", virginia, "test-runner-scratch", ago(0.03),
                       {"Name": "test-runner-scratch", "created-by": "test-runner"},
                       size_gb=100, type="io2", iops=5000, state="available"),
            ],
            snapshots=[], images=[],
            ips=[ElasticIp("eipalloc-0demo000000b1", virginia, address="192.0.2.10")],
            load_balancers=[
                LoadBalancer("old-staging-lb", virginia, "old-staging-lb", ago(200),
                             kind="classic", targets=0, traffic=0.0)
            ],
            nat_gateways=[], databases=[],
        ),
    ]  # fmt: skip


def observed() -> tuple[list[Seen], list[ScanError], list[str]]:
    start = datetime(2026, 1, 1, tzinfo=UTC)
    seen = [
        Seen(
            f"i-{n}", "eu-west-1", f"build-agent-{n}", {"role": "ci", "job": f"build {n}"},
            hours=0.2 + n % 5 / 10, ended=True,
        )
        for n in range(30)
    ]  # fmt: skip
    for region in ("eu-west-1", "us-east-1"):
        age = (start - start.replace(year=2025)).total_seconds() / 3600
        seen.append(Seen(f"i-{region}", region, f"cache.{region}.example.com", {}, age, False))
    return seen, [], ["DEMO: made-up data, not your account"]


def history(now: datetime) -> History:
    months = {}
    for back in range(MAX_MONTHS):
        growth = (MAX_MONTHS - back) / MAX_MONTHS
        part = now.day / 31 if back == 0 else 1
        wobble = 1 + 0.12 * ((back * 7) % 5 - 2) / 2
        months[label(month_start(now.date(), back))] = {
            "Amazon Elastic Compute Cloud - Compute": {"Usage": 520 * growth * wobble * part},
            "EC2 - Other": {"Usage": 340 * growth**2 * part},
            "Amazon Simple Storage Service": {"Usage": 45 * part},
            "Tax": {"Tax": 60 * growth * part},
        }
    return History(months, now.date())


def daily(now: datetime, cfg: Config) -> Daily:
    compute, machines = "Amazon Elastic Compute Cloud - Compute", "us-east-1|BoxUsage:m5.2xlarge"
    days, usage = {}, {compute: {}, STORAGE: {}}
    for back in range(74, 1, -1):
        day = (now - timedelta(days=back)).date()
        spent = (9 if day.weekday() >= 5 else 18) + {9: 190, 8: 240, 7: 60}.get(back, 0)
        days[f"{day}"] = {compute: spent, STORAGE: 11.0, "Amazon Simple Storage Service": 1.5}
        usage[compute][f"{day}"] = {machines: spent - 4, "eu-west-1|EU-BoxUsage:t3.large": 4}
        usage[STORAGE][f"{day}"] = {"eu-west-1|EU-EBS:VolumeP-IOPS.io2": 9.0}
    found = Daily(days, find_spikes(days, cfg), usage)
    add_drivers(found)
    return found


def why(day: date) -> Answer:
    return Answer(
        day,
        [
            Launcher("build-server", "m5.2xlarge", "us-east-1", 64, 590, 226.6, [0.4] * 40, 24, 31),
            Launcher("deploy-role / alex", "t3.large", "us-east-1", 3, 6, 0.5, [2, 2, 2]),
        ],
        ["Made-up data."],
    )
