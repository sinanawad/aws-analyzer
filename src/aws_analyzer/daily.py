"""Daily costs from Cost Explorer: days that cost far more than usual, and what was behind them."""

from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path
from statistics import median

from .collect import AWS_ERRORS, explain
from .config import Config
from .models import LOW, Finding, Resource
from .pricing import usage_name

SHOWN_DAYS = 60
BASELINE_DAYS = 14
ENOUGH_DAYS = 7
DETAILED = 3  # services looked at closely, one request each
STORAGE = "EC2 - Other"  # disks, snapshots and NAT gateways
# Charged once rather than day by day, so they would look like a jump.
ONE_OFF = re.compile(
    r"tax|credit|refund|support|upfront|reservation fee|rifee|out.of.cycle", re.IGNORECASE
)
PAID_SPEED = re.compile(r"EBS:VolumeP-(IOPS|Throughput)\.(\w+)")
WORTH_SAYING = 20  # dollars a month

Amounts = dict[str, float]


@dataclass
class Driver:
    region: str
    usage: str
    extra: float

    @property
    def machine(self) -> str:
        m = re.match(r"(?:BoxUsage|SpotUsage|DedicatedUsage):(.+)", usage_name(self.usage))
        return m[1] if m else ""


@dataclass
class Spike:
    days: list[str]
    cost: float
    usual: float  # per day
    peak: str
    services: list[tuple[str, float]]  # extra cost, largest first
    drivers: list[Driver] = field(default_factory=list)

    @property
    def extra(self) -> float:
        return self.cost - self.usual * len(self.days)


@dataclass
class Daily:
    days: dict[str, Amounts]  # complete days only: day -> service -> amount
    spikes: list[Spike]  # newest first
    usage: dict[str, dict[str, Amounts]]  # service -> day -> "region|usage type" -> amount
    requests: int = 0
    warning: str = ""

    def machine_regions(self, day: str) -> list[str]:
        keys = {k for days in self.usage.values() for k in days.get(day, {})}
        found = (Driver(*k.split("|", 1), 0) for k in sorted(keys) if "|" in k)
        return list(dict.fromkeys(d.region for d in found if d.machine))

    def spike_on(self, day: str) -> Spike | None:
        return next((s for s in self.spikes if day in s.days), None)


def describe(usage: str) -> str:
    """Plain words for the usage types people meet most."""
    name = usage_name(usage)
    for pattern, text in (
        (r"BoxUsage:(.+)", r"\1 machines"),
        (r"SpotUsage:(.+)", r"\1 Spot machines"),
        (r"EBS:VolumeP-IOPS\.piops", "io1 disk speed"),
        (r"EBS:VolumeP-(?:IOPS|Throughput)\.(\w+).*", r"\1 disk speed"),
        (r"EBS:VolumeUsage\.piops", "io1 disk space"),
        (r"EBS:VolumeUsage\.(\w+)", r"\1 disk space"),
        (r"EBS:SnapshotUsage", "snapshots"),
        (r"NatGateway-Bytes", "NAT gateway traffic"),
        (r"NatGateway-Hours", "NAT gateway hours"),
        (r"DataTransfer-Regional-Bytes", "traffic between zones"),
        (r"DataTransfer-Out-Bytes", "traffic to the internet"),
    ):
        if re.fullmatch(pattern, name):
            return re.sub(pattern, text, name)
    return name


def find_spikes(days: dict[str, Amounts], cfg: Config) -> list[Spike]:
    """A day is a spike when it is well above the median of the two weeks before it."""
    ordered = sorted(days)
    totals = {d: sum(days[d].values()) for d in ordered}
    high: list[tuple[int, list[str]]] = []
    for n, d in enumerate(ordered):
        before = ordered[max(0, n - BASELINE_DAYS) : n]
        if len(before) < ENOUGH_DAYS:
            continue
        usual = median(totals[b] for b in before)
        over = totals[d] - usual
        if over >= cfg.spike_min_dollars and over >= usual * cfg.spike_percent / 100:
            high.append((n, before))
    runs: list[tuple[list[str], list[str]]] = []
    for n, before in high:
        if runs and runs[-1][0][-1] == ordered[n - 1]:
            runs[-1][0].append(ordered[n])
        else:
            runs.append(([ordered[n]], before))
    spikes = []
    for run, before in runs:
        extra = _extra(days, run, before)
        spikes.append(
            Spike(
                run,
                sum(totals[d] for d in run),
                median(totals[b] for b in before),
                max(run, key=totals.get),
                [(s, x) for s, x in extra if x > 0],
            )
        )
    return spikes[::-1]


def _extra(days: dict[str, Amounts], run: list[str], before: list[str]) -> list[tuple[str, float]]:
    """How far each part was above its own usual level, over the whole run."""
    names = {k for d in run for k in days.get(d, {})}
    found = {
        k: sum(days.get(d, {}).get(k, 0) for d in run)
        - median(days.get(b, {}).get(k, 0) for b in before) * len(run)
        for k in names
    }
    return sorted(found.items(), key=lambda x: -x[1])


def add_drivers(daily: Daily) -> None:
    ordered = sorted(daily.days)
    for s in daily.spikes:
        first = ordered.index(s.days[0])
        before = ordered[max(0, first - BASELINE_DAYS) : first]
        found = []
        for service, _ in s.services:
            for key, extra in _extra(daily.usage.get(service, {}), s.days, before):
                region, _, usage = key.partition("|")
                if extra > 0.05 * s.extra:
                    found.append(Driver(region, usage, extra))
        s.drivers = sorted(found, key=lambda d: -d.extra)[:5]


def paid_disk_speed(daily: Daily) -> list[Finding]:
    """Found in the bill, because disks of short-lived machines are gone before a scan sees them."""
    recent = sorted(daily.days)[-30:]
    spent: dict[tuple[str, str], float] = {}
    for d in recent:
        for key, amount in daily.usage.get(STORAGE, {}).get(d, {}).items():
            region, _, usage = key.partition("|")
            m = PAID_SPEED.match(usage_name(usage))
            if m:
                disk = {"piops": "io1"}.get(m[2], m[2])
                spent[region, disk] = spent.get((region, disk), 0) + amount
    return [
        Finding(
            LOW,
            "Paid disk speed",
            Resource(f"{disk} disks", region),
            [f"billed in the last {len(recent)} days for speed alone, on top of disk space"],
            monthly_cost=amount / len(recent) * 30,
            upper_bound=True,
            quiet=True,
            note="gp3 disks include 3,000 IOPS and 125 MiB/s. If these disks belong to machines "
            "that come and go, change the disk type where those machines are defined.",
        )
        for (region, disk), amount in spent.items()
        if amount / len(recent) * 30 >= WORTH_SAYING
    ]


class DailyCosts:
    def __init__(self, client, store: Path, today: date):
        self.client, self.store, self.today = client, store, today
        self.requests = 0

    def _load(self) -> dict:
        try:
            raw = json.loads(self.store.read_text())
            if raw["read"] == self.today.isoformat():
                return {"days": dict(raw["days"]), "usage": dict(raw["usage"])}
        except (OSError, ValueError, TypeError, KeyError):
            pass  # only a copy of what AWS still has
        return {"days": {}, "usage": {}}

    def _save(self, saved: dict) -> None:
        self.store.parent.mkdir(parents=True, exist_ok=True)
        temp = self.store.with_suffix(f".{uuid.uuid4().hex}.tmp")
        temp.write_text(json.dumps({"read": self.today.isoformat(), **saved}))
        temp.replace(self.store)

    def _fetch(self, *group_by: str, service: str = "") -> dict[str, dict[str, float]]:
        kwargs: dict = {
            "TimePeriod": {
                "Start": (self.today - timedelta(SHOWN_DAYS + BASELINE_DAYS)).isoformat(),
                # Today is incomplete, and yesterday often still is.
                "End": (self.today - timedelta(1)).isoformat(),
            },
            "Granularity": "DAILY",
            "Metrics": ["UnblendedCost"],
            "GroupBy": [{"Type": "DIMENSION", "Key": k} for k in group_by],
        }
        if service:
            one_off = {"Key": "RECORD_TYPE", "Values": ["Credit", "Refund", "Tax"]}
            kwargs["Filter"] = {
                "And": [
                    {"Dimensions": {"Key": "SERVICE", "Values": [service]}},
                    {"Not": {"Dimensions": one_off}},
                ]
            }
        days: dict[str, dict[str, float]] = {}
        while True:
            self.requests += 1
            page = self.client.get_cost_and_usage(**kwargs)
            for period in page["ResultsByTime"]:
                day = days.setdefault(period["TimePeriod"]["Start"], {})
                for g in period["Groups"]:
                    key, amount = g["Keys"], float(g["Metrics"]["UnblendedCost"]["Amount"])
                    name = "|".join(key)
                    if group_by[1] == "RECORD_TYPE":
                        if ONE_OFF.search(key[1]):
                            continue
                        name = key[0]
                    if amount:
                        day[name] = day.get(name, 0) + amount
            if not page.get("NextPageToken"):
                return days
            kwargs["NextPageToken"] = page["NextPageToken"]

    def get(self, cfg: Config) -> Daily:
        saved = self._load()
        warning = ""
        try:
            if not saved["days"]:
                saved["days"] = self._fetch("SERVICE", "RECORD_TYPE")
            spikes = find_spikes(saved["days"], cfg)
            wanted = dict.fromkeys([STORAGE, *(s.services[0][0] for s in spikes if s.services)])
            for service in list(wanted)[: DETAILED + 1]:
                if service not in saved["usage"]:
                    saved["usage"][service] = self._fetch("REGION", "USAGE_TYPE", service=service)
        except AWS_ERRORS as e:
            warning = explain(e)
        if self.requests and saved["days"]:
            try:
                self._save(saved)
            except OSError as e:
                warning = warning or f"could not save daily costs, so they will be read again: {e}"
        spikes = find_spikes(saved["days"], cfg)
        daily = Daily(saved["days"], spikes, saved["usage"], self.requests, warning)
        add_drivers(daily)
        return daily
