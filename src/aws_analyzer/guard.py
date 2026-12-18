"""Is a kind of machine running away right now? Decides from one listing, with no AWS calls."""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime

from .config import Alert, Config
from .models import Instance, ScanError

EVERYTHING_ELSE = "Everything else"
ALL = "All machines"


@dataclass
class Member:
    instance: Instance
    hours: float  # since it last started
    rate: float | None  # dollars per hour; None: price unknown


@dataclass
class Check:
    """One limit, measured against the members that have been up long enough to count."""

    alert: Alert
    count: int
    rate: float  # of those with a known price
    unpriced: int

    @property
    def reached(self) -> bool:
        if self.alert.count is not None:
            return self.count >= self.alert.count
        return self.rate >= self.alert.usd_per_hour

    @property
    def unsure(self) -> bool:
        """A price limit that the machines without a price might have passed."""
        return self.alert.count is None and not self.reached and self.unpriced > 0


@dataclass
class Fleet:
    name: str
    members: list[Member] = field(default_factory=list)
    alerts: list[Alert] = field(default_factory=list)

    @property
    def rate(self) -> float:
        return math.fsum(m.rate for m in self.members if m.rate is not None)

    @property
    def unpriced(self) -> int:
        return sum(m.rate is None for m in self.members)

    @property
    def oldest(self) -> float:
        return max((m.hours for m in self.members), default=0)

    @property
    def types(self) -> Counter:
        return Counter(m.instance.type for m in self.members)

    @property
    def regions(self) -> Counter:
        return Counter(m.instance.region for m in self.members)

    @property
    def checks(self) -> list[Check]:
        found = []
        for a in self.alerts:
            old = [m for m in self.members if m.hours >= a.after_hours]
            known = math.fsum(m.rate for m in old if m.rate is not None)
            found.append(Check(a, len(old), known, sum(m.rate is None for m in old)))
        return found


@dataclass
class Watch:
    now: datetime
    regions: list[str]
    fleets: list[Fleet]  # one for each rule with machines or limits, then the unmatched
    total: Fleet
    errors: list[ScanError] = field(default_factory=list)
    demo: bool = False

    @property
    def reached(self) -> list[tuple[Fleet, Check]]:
        return [(f, c) for f in [*self.fleets, self.total] for c in f.checks if c.reached]


def has_alerts(cfg: Config) -> bool:
    return bool(cfg.alerts or any(m.alerts for m in cfg.machines))


def evaluate(
    cfg: Config,
    running: list[Instance],
    rate: Callable[[Instance], float | None],
    now: datetime,
) -> tuple[list[Fleet], Fleet, list[ScanError]]:
    """Each machine is counted in its first matching rule, so fleets never overlap."""
    fleets = {id(rule): Fleet(rule.name, alerts=rule.alerts) for rule in cfg.machines}
    other, total = Fleet(EVERYTHING_ELSE), Fleet(ALL, alerts=cfg.alerts)
    for i in {i.region + i.id: i for i in running}.values():
        started = i.launched or i.created
        hours = (now - started).total_seconds() / 3600 if started else 0.0
        member = Member(i, max(hours, 0.0), rate(i))
        rule = cfg.rule_for(i)
        (fleets[id(rule)] if rule else other).members.append(member)
        total.members.append(member)
    shown = [f for f in [*fleets.values(), other] if f.members or f.alerts]
    errors = [
        ScanError(
            "all", "prices",
            f"'{f.name}': {c.unpriced} without a known price, so {c.alert} cannot be ruled out",
        )
        for f in [*shown, total] for c in f.checks if c.unsure
    ]  # fmt: skip
    return shown, total, errors
