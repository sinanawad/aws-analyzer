"""One complete run, shared by the printed report and the guided mode."""

from __future__ import annotations

import shlex
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, date, datetime

from boto3.session import Session

from . import config, demo, guard
from .checks import Result, check_all
from .collect import Aws, account_id, enabled_regions, running_instances, scan_regions
from .daily import Daily, DailyCosts, paid_disk_speed
from .history import CostHistory, History, HistoryError
from .models import RegionData, ScanError
from .pricing import aws_prices
from .why import KEPT_DAYS, LOOK_BACK, Answer, hourly_price, investigate


@dataclass
class Outcome:
    account: str
    now: datetime
    regions: list[str]
    scanned: list[RegionData]
    result: Result
    history: History | None = None
    daily: Daily | None = None
    errors: list[ScanError] = field(default_factory=list)
    demo: bool = False
    profile: str = ""
    watch: guard.Watch | None = None  # None: no limits are set

    @property
    def why_options(self) -> str:
        """What must be added to a `why` command to look at this same account."""
        if self.demo:
            return " --demo"
        return f" --profile {shlex.quote(self.profile)}" if self.profile else ""


def gather(
    cfg: config.Config,
    profile: str | None = None,
    regions: list[str] | None = None,
    do_scan: bool = True,
    do_history: bool = True,
    use_demo: bool = False,
    status: Callable[[str], None] = lambda _: None,
) -> Outcome:
    now = datetime.now(UTC)
    errors: list[ScanError] = []
    if use_demo:
        scanned, prices = demo.regions(now), demo.DemoPrices()
        cfg = demo.config(cfg.command_profile)
        result = check_all(scanned, cfg, prices, now)
        errors += result.errors + prices.errors
        history = demo.history(now) if do_history else None
        daily = demo.daily(now, cfg) if do_history else None
        if daily and do_scan:
            result.findings += paid_disk_speed(daily)
        names = [d.region for d in scanned]
        watch = _watch(cfg, scanned, prices, now, True)
        return Outcome(
            demo.ACCOUNT, now, names, scanned, result, history, daily, errors, True, watch=watch
        )

    status("Connecting to AWS")
    session = Session(profile_name=cfg.scan_profile(profile))
    aws = Aws(session)
    home = session.region_name or "us-east-1"
    account = account_id(aws, home)
    prices = aws_prices(aws, config.cache_dir() / account / "prices", now)
    names, scanned, history, daily = [], [], None, None
    if do_scan:
        names = list(dict.fromkeys(regions or cfg.regions or enabled_regions(aws, home)))
        done: list[str] = []

        def on_done(region: str) -> None:
            done.append(region)
            status(f"Scanned {len(done)} of {len(names)} regions")

        status(f"Scanning {len(names)} regions")
        scanned, errors = scan_regions(aws, names, now, int(cfg.metric_days), on_done)
    if do_history:
        status("Reading cost history")
        costs = aws.client("ce", "us-east-1")
        store = config.data_dir() / account / "history.json"
        try:
            history = CostHistory(costs, store, now.date()).get()
        except HistoryError as e:
            errors.append(ScanError("all", "cost history", str(e)))
        else:
            if history.warning:
                errors.append(ScanError("all", "cost history", history.warning))
        store = config.cache_dir() / account / "daily.json"
        daily = DailyCosts(costs, store, now.date()).get(cfg)
        if daily.warning:
            errors.append(ScanError("all", "daily costs", daily.warning))
    status("Estimating costs")
    result = check_all(scanned, cfg, prices, now)
    if daily and do_scan:
        result.findings += paid_disk_speed(daily)
    errors += result.errors + prices.errors + prices.spot_errors
    watch = _watch(cfg, scanned, prices, now) if do_scan else None
    return Outcome(
        account, now, names, scanned, result, history, daily, errors, profile=profile or "",
        watch=watch,
    )  # fmt: skip


def _watch(cfg: config.Config, scanned: list[RegionData], prices, now: datetime, is_demo=False):
    """The limits `guard` checks, measured on what a full scan already read."""
    if not guard.has_alerts(cfg):
        return None
    running = [i for d in scanned for i in d.instances or [] if i.state == "running"]
    fleets, total, unsure = guard.evaluate(cfg, running, prices.instance_rate, now)
    unread = [
        ScanError(d.region, "running instances", "could not be read")
        for d in scanned
        if d.instances is None
    ]
    names = [d.region for d in scanned]
    return guard.Watch(now, names, fleets, total, [*unread, *unsure], is_demo)


def watch(
    cfg: config.Config,
    profile: str | None = None,
    regions: list[str] | None = None,
    use_demo: bool = False,
    status: Callable[[str], None] = lambda _: None,
) -> guard.Watch:
    """What is running right now, against the limits in the settings. One listing per region."""
    now = datetime.now(UTC)
    if use_demo:
        cfg, prices = demo.config(), demo.DemoPrices()
        running = [i for d in demo.regions(now) for i in d.instances or [] if i.state == "running"]
        names, errors = [d.region for d in demo.regions(now)], []
    else:
        if not guard.has_alerts(cfg):
            raise config.ConfigError(
                "guard has no limits to check. Add 'alerts' to the settings: "
                "see aws-analyzer --example-config"
            )
        status("Connecting to AWS")
        session = Session(profile_name=cfg.scan_profile(profile))
        aws = Aws(session)
        home = session.region_name or "us-east-1"
        prices = aws_prices(aws, config.cache_dir() / account_id(aws, home) / "prices", now)
        names = list(dict.fromkeys(regions or cfg.regions or enabled_regions(aws, home)))
        status(f"Listing running instances in {len(names)} regions")
        running, errors = running_instances(aws, names, now)
    fleets, total, unsure = guard.evaluate(cfg, running, prices.instance_rate, now)
    # A price that could not be read matters only where a price limit depends on it, and
    # `evaluate` reports exactly those. Count limits keep working through a pricing outage.
    return guard.Watch(now, names, fleets, total, [*errors, *unsure], use_demo)


def explain_day(
    cfg: config.Config,
    profile: str | None,
    regions: list[str] | None,
    day: date | None,
    use_demo: bool = False,
    status: Callable[[str], None] = lambda _: None,
) -> tuple[str, Daily, Answer | None]:
    """The account, its daily costs, and who launched machines on a day or the newest spike."""
    now = datetime.now(UTC)
    if use_demo:
        daily = demo.daily(now, demo.config())
        return demo.ACCOUNT, daily, demo.why(day or date.fromisoformat(daily.spikes[0].peak))
    status("Connecting to AWS")
    session = Session(profile_name=cfg.scan_profile(profile))
    aws = Aws(session)
    home = session.region_name or "us-east-1"
    account = account_id(aws, home)
    status("Reading daily costs")
    store = config.cache_dir() / account / "daily.json"
    daily = DailyCosts(aws.client("ce", "us-east-1"), store, now.date()).get(cfg)
    spike = daily.spike_on(day.isoformat()) if day else next(iter(daily.spikes), None)
    if day is None:
        if not spike:
            return account, daily, None
        day = date.fromisoformat(spike.peak)
    if (now.date() - day).days >= KEPT_DAYS - LOOK_BACK:
        raise config.ConfigError(f"AWS keeps launch records for {KEPT_DAYS} days. {day} is too old")
    machines = [d.region for d in spike.drivers if d.machine] if spike else []
    machines = machines or daily.machine_regions(f"{day}")
    where = list(dict.fromkeys(regions or machines or cfg.regions))
    if not where:
        raise config.ConfigError("say which region to look in, for example --region us-east-1")
    prices = aws_prices(aws, config.cache_dir() / account / "prices", now)
    return account, daily, investigate(aws, where, day, now, hourly_price(prices), status)
