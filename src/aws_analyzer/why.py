"""Who launched the machines that were running on one day, from CloudTrail."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, time, timedelta

from .collect import AWS_ERRORS, Aws, explain
from .models import Instance
from .pricing import HOURS, Prices
from .trail import ended_at, events, items, when

LOOK_BACK = 2  # days before, for machines that were left running
KEPT_DAYS = 90
MAX_PAGES = 400  # per event and region, a little over three minutes


@dataclass
class Launcher:
    who: str
    type: str
    region: str
    machines: int = 0
    hours: float = 0  # on that day
    cost: float | None = 0
    lives: list[float] = field(default_factory=list)
    unended: int = 0  # no termination seen by the end of the day
    oldest: float = 0  # hours the oldest of those had been up by then


@dataclass
class Answer:
    day: date
    launchers: list[Launcher]
    notes: list[str]
    complete: bool = True


def who(event: dict) -> str:
    identity = event.get("userIdentity") or {}
    if identity.get("userName"):
        return identity["userName"]
    issuer = ((identity.get("sessionContext") or {}).get("sessionIssuer") or {}).get("userName")
    session = (identity.get("arn") or "").split("/")[-1]
    if issuer:
        # A person or job usually names the session. A machine's session is only its ID.
        return issuer if session.startswith("i-") or not session else f"{issuer} / {session}"
    return identity.get("invokedBy") or session or identity.get("type") or "unknown"


def blame(
    launches: list[dict],
    ends: list[dict],
    region: str,
    start: datetime,
    end: datetime,
    price: Callable[[str, str], float | None],
) -> list[Launcher]:
    """`start` and `end` bound the day; `price` gives dollars per hour for a type and region."""
    ended, found = ended_at(ends), {}
    for e in launches:
        for i in items(e, "responseElements", "instancesSet"):
            began = when(e)
            stop = ended.get(i["instanceId"])
            if stop and stop > end:
                stop = None
            inside = (stop or end) - max(began, start)
            if inside <= timedelta(0):
                continue
            hours = inside.total_seconds() / 3600
            kind = i.get("instanceType") or "unknown type"
            row = found.setdefault((who(e), kind), Launcher(who(e), kind, region))
            row.machines += 1
            row.hours += hours
            if stop:
                row.lives.append((stop - began).total_seconds() / 3600)
            else:
                row.unended += 1
                row.oldest = max(row.oldest, (end - began).total_seconds() / 3600)
    for row in found.values():
        each = price(row.type, region)
        row.cost = None if each is None else each * row.hours
    return list(found.values())


def hourly_price(prices: Prices) -> Callable[[str, str], float | None]:
    def price(kind: str, region: str) -> float | None:
        month = prices.instance(Instance("", region, type=kind))
        return None if month is None else month / HOURS

    return price


def investigate(
    aws: Aws,
    regions: list[str],
    day: date,
    now: datetime,
    price: Callable[[str, str], float | None],
    status: Callable[[str], None] = lambda _: None,
) -> Answer:
    start = datetime.combine(day, time(), UTC)
    end = min(start + timedelta(days=1), now)
    since = start - timedelta(days=LOOK_BACK)
    notes = [f"Machines launched before {since:%d %b %H:%M} UTC are not included."]
    found: list[Launcher] = []
    whole = True
    for region in regions:
        read, reach = {}, since
        try:
            for name, label in (("RunInstances", "launches"), ("TerminateInstances", "ends")):
                read[name], complete = events(
                    aws, region, name, since, end, MAX_PAGES,
                    lambda n, label=label, region=region: status(
                        f"Reading {label} in {region}: {n} pages. This can take several minutes"
                    ),
                )  # fmt: skip
                if not complete:
                    whole = False
                    oldest = min((when(e) for e in read[name]), default=end)
                    notes.append(
                        f"{region}: too many {label} to read them all. Those before "
                        f"{oldest:%d %b %H:%M} UTC are missing, so this is a sample."
                    )
                    reach = max(reach, oldest)
        except AWS_ERRORS as e:
            notes.append(f"NOT READ: {region}: {explain(e)}")
            whole = False
            continue
        # Without its termination, a machine that ended long ago would look like it still ran.
        read["RunInstances"] = [e for e in read["RunInstances"] if when(e) >= reach]
        blank = sum(not items(e, "responseElements", "instancesSet") for e in read["RunInstances"])
        if blank:
            notes.append(f"{region}: {blank} launches did not say which machines they started.")
        found += blame(read["RunInstances"], read["TerminateInstances"], region, start, end, price)
    found.sort(key=lambda r: (-(r.cost or 0), -r.hours))
    return Answer(day, found, notes, whole)
