"""Printed and JSON output."""

from __future__ import annotations

import json
import re
import shlex
from collections import Counter
from dataclasses import asdict
from datetime import date, datetime
from statistics import median

from rich import box
from rich.console import Console
from rich.console import Group as RichGroup
from rich.padding import Padding
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

from .checks import Group, Result, group, span
from .daily import SHOWN_DAYS, Daily, describe
from .gather import Outcome
from .guard import Fleet, Watch
from .history import DEFAULT_MONTHS, REQUEST_COST, History
from .models import HIGH, LOW, MEDIUM, Finding, RegionData, ScanError
from .why import Answer

COLOURS = {HIGH: "bold white on red", MEDIUM: "black on yellow", LOW: "black on cyan"}
SHORT_LIST = 15


def clean(text: str) -> str:
    """Names and tags are free text set by others: drop control characters."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f‪-‮⁦-⁩]", "", str(text))


def money(x: float | None, currency: str = "USD") -> str:
    if x is None:
        return "unknown"
    sign, amount = "-" if x < 0 else "", abs(x)
    digits = 0 if amount >= 100 else 2
    return f"{sign}${amount:,.{digits}f}" if currency == "USD" else f"{x:,.2f} {currency}"


def cost_text(f: Finding) -> str:
    if f.monthly_cost is None:
        return "saving depends on how long it lives" if f.saving else "cost unknown"
    prefix = "up to " if f.upper_bound else "at least " if f.partial_cost else ""
    if f.saving:
        prefix = "saves about "
    return f"{prefix}{money(f.monthly_cost)}/mo"


def total_text(findings: list[Finding]) -> str:
    total = sum(f.monthly_cost or 0 for f in findings)
    partial = any(f.monthly_cost is None or f.partial_cost for f in findings)
    return f"{money(total)}/mo" + (" or more, some prices unknown" if partial else "")


def with_profile(commands: list[str], profile: str) -> list[str]:
    suffix = f" --profile {shlex.quote(profile)}" if profile else ""
    return [clean(c) + suffix for c in commands]


def split(findings: list[Finding]) -> tuple[list[Finding], list[Finding]]:
    """Likely waste, and things worth a look. Quiet costs are a list of their own."""
    loud = [f for f in findings if not f.quiet]
    return [f for f in loud if f.severity != LOW], [f for f in loud if f.severity == LOW]


def quiet(findings: list[Finding]) -> list[Finding]:
    return sorted((f for f in findings if f.quiet), key=lambda f: -(f.monthly_cost or 0))


def by_cost(findings: list[Finding]) -> list[Group]:
    return sorted(group(findings), key=lambda g: -sum(f.monthly_cost or 0 for f in g.findings))


def short_date(day: str) -> str:
    return f"{date.fromisoformat(day):%a %d %b}"


class Report:
    """Each section can be printed on its own, which is how the guided mode uses it."""

    def __init__(self, console: Console, show_all: bool = False, command_profile: str = ""):
        self.c, self.show_all, self.command_profile = console, show_all, command_profile

    def heading(self, title: str) -> None:
        self.c.print()
        self.c.print(Rule(Text(title, style="bold"), align="left", style="dim"))

    def header(self, o: Outcome) -> None:
        text = Text.assemble(("AWS Analyzer", "bold"), f"   account {o.account}")
        if o.regions:
            text.append(f"   {len(o.regions)} regions")
        text.append(f"   {o.now:%Y-%m-%d %H:%M} UTC")
        if o.demo:
            text.append("\nDEMO: made-up data, not your account", style="bold yellow")
        self.c.print(Panel(text, box=box.ROUNDED, border_style="blue"))

    def scan(self, o: Outcome) -> None:
        waste, review = split(o.result.findings)
        self.summary(waste, o.errors)
        if waste:
            self.heading("Likely waste")
            if any(f.commands for f in waste):
                self.command_advice(o.account)
            for g in group(waste):
                self.card(g)
        if review:
            self.heading("Worth a look")
            self.review(review)
        if quiet(o.result.findings):
            self.heading("Quiet costs")
            self.quiet(o.result.findings)
        if any(d.instances for d in o.scanned):
            self.heading("All instances")
            self.inventory(o.scanned)
        if o.result.kept:
            self.c.print()
            self.kept(o.result)
        self.c.print()
        self.coverage()

    def quiet(self, findings: list[Finding]) -> None:
        self.c.print(
            "In use, but perhaps costing more than needed. Not counted in the total.", style="dim"
        )
        groups = by_cost(quiet(findings))
        shown = groups if self.show_all else groups[:SHORT_LIST]
        for g in shown:
            self.card(g)
        if len(shown) < len(groups):
            self.c.print(f"\n... and {len(groups) - len(shown)} more. Use --all.", style="dim")

    def spikes(self, d: Daily, options: str = "") -> None:
        days = sorted(d.days)
        if not days:
            self.c.print("Daily costs could not be read.", style="yellow")
        else:
            totals = [sum(d.days[x].values()) for x in days][-SHOWN_DAYS:]
            top = max(max(totals), 0.01)
            line = "".join("▁▂▃▄▅▆▇█"[min(7, int(8 * max(t, 0) / top))] for t in totals)
            for n in range(0, len(line), width := max(20, min(self.c.width - 4, 60))):
                self.c.print(Text(line[n : n + width], style="blue"))
            self.c.print(
                f"Cost per day up to {short_date(days[-1])}, highest {money(top)}. The newest two "
                "days are left out because AWS is still adding to them.",
                style="dim",
            )
            if not d.spikes:
                self.c.print("No day cost far more than usual.", style="green")
        shown = d.spikes if self.show_all else d.spikes[:5]
        for s in shown:
            self.c.print()
            ends = [short_date(s.days[0])] + ([short_date(s.days[-1])] if s.days[1:] else [])
            self.c.print(
                Text.assemble(
                    (" to ".join(ends), "bold cyan"),
                    (f"  {money(s.extra)} more than usual", "bold red"),
                )
            )
            body = [Text(f"Usually {money(s.usual)} a day. Highest on {short_date(s.peak)}.")]
            body += [
                Text(f"- {money(x.extra)} {clean(describe(x.usage))}, {clean(x.region)}")
                for x in s.drivers
            ] or [Text(f"- {money(x)} {clean(name)}") for name, x in s.services[:3]]
            if any(x.machine for x in s.drivers):
                body.append(Text("See who launched them:", style="dim"))
            self.c.print(Padding(RichGroup(*body), (0, 0, 0, 3)))
            if any(x.machine for x in s.drivers):
                self.c.print(
                    Text(f"   aws-analyzer why {s.peak}{options}", style="green"), soft_wrap=True
                )
        if len(shown) < len(d.spikes):
            self.c.print(f"\n... and {len(d.spikes) - len(shown)} older. Use --all.", style="dim")
        if d.requests:
            self.c.print(
                f"\nCost Explorer requests for daily costs: {d.requests}, "
                f"costing about ${d.requests * REQUEST_COST:.2f}.",
                style="dim",
            )

    def why(self, a: Answer) -> None:
        self.heading(f"Who launched the machines running on {a.day:%a %d %b %Y}")
        if not a.launchers:
            self.c.print("No launches found.", style="yellow")
        else:
            table = Table(box=box.SIMPLE_HEAD, header_style="bold")
            table.add_column("Launched by", overflow="fold", min_width=16)
            table.add_column("Machines", overflow="fold")
            table.add_column("How long they ran", overflow="fold")
            table.add_column("Cost that day", justify="right")
            shown = a.launchers if self.show_all else a.launchers[:SHORT_LIST]
            for r in shown:
                ran = []
                most = "up to " if r.unended and r.cost else ""
                if r.lives:
                    ran.append(f"half ended within {span(median(r.lives))}")
                if r.unended:
                    ran.append(f"{r.unended} not seen ending, up to {span(r.oldest)} old")
                table.add_row(
                    Text(clean(r.who), style="cyan"),
                    Text(f"{r.machines:,} × {clean(r.type)}\n{r.region}"),
                    Text("\n").join(
                        Text(x, style="bold yellow" if "not seen" in x else "") for x in ran
                    ),
                    Text(f"{most}{money(r.cost)}", style="bold red"),
                )
            self.c.print(table)
            if len(shown) < len(a.launchers):
                more = len(a.launchers) - len(shown)
                self.c.print(f"... and {more} more. Use --all.", style="dim")
            self.c.print(
                "Costs are list prices for Linux machines, without disks. A machine that shuts "
                "itself down, or that EC2 Fleet started, may be missing or never seen ending.",
                style="dim",
            )
        for note in a.notes:
            self.c.print(Text(clean(note)), style="yellow" if "NOT READ" in note else "dim")

    def kept(self, result: Result) -> None:
        why = ", ".join(f"{clean(reason)} ({n})" for reason, n in result.kept.items())
        self.c.print(Text(f"Hidden by your keep list: {why}", style="dim"))

    def command_advice(self, account: str) -> None:
        self.c.print(
            f"Commands are for account {account} and need a profile that can delete. "
            "To check which account a profile uses: aws sts get-caller-identity --profile NAME",
            style="dim",
        )

    def coverage(self) -> None:
        self.c.print(
            "Covers EC2, EBS, snapshots, images, Elastic IPs, load balancers, NAT gateways and "
            "RDS. Other services appear only in the monthly cost.\n"
            "Costs are estimates from public list prices. They leave out discounts, Savings "
            "Plans, credits, tax, data transfer and database IOPS.",
            style="dim",
        )

    def commands(self, g: Group) -> list[str]:
        return with_profile(g.commands, self.command_profile)

    def summary(self, waste: list[Finding], errors: list[ScanError]) -> None:
        self.c.print()
        if waste:
            counts = Counter(f.severity for f in waste)
            self.c.print(
                Text.assemble(
                    "Likely waste: ",
                    (total_text(waste), "bold red"),
                    f"   {counts[HIGH]} high, {counts[MEDIUM]} medium",
                )
            )
        elif errors:
            self.c.print("No waste found in the parts that could be scanned.", style="yellow")
        else:
            self.c.print("No likely waste found.", style="green")
        if errors:
            self.c.print(
                f"Incomplete scan: {len(errors)} checks failed, listed at the end.",
                style="bold yellow",
            )

    def card(self, g: Group, commands: bool = True) -> None:
        f, r, many = g.first, g.first.resource, len(g.findings) > 1
        badge = (
            (" QUIET ", "black on cyan") if f.quiet else (f" {f.severity} ", COLOURS[f.severity])
        )
        title = Text.assemble(badge, " ")
        if many:
            title.append(f"{len(g.findings)} × {f.kind}", style="bold")
        else:
            title.append(f.kind, style="bold")
            title.append(f"  {clean(r.id)}", style="bold cyan")
            if r.name and r.name not in r.id:
                title.append(f"  {clean(r.name)}")
        title.append(f"  {r.region}", style="dim")
        cost = cost_text(f)
        if many and any(x.monthly_cost is not None for x in g.findings):
            lead = "saves about " if f.saving else "up to " if f.upper_bound else ""
            cost = lead + total_text(g.findings)
        title.append(f"  {cost}", style="bold red")
        instance_type = getattr(r, "type", "") if "instance" in f.kind else ""
        evidence = ([instance_type] if instance_type else []) + g.evidence
        body = [Text(clean(" · ".join(evidence)))]
        if many:
            for x in g.findings:
                line = Text(f"- {clean(x.resource.id)}", style="cyan")
                extra = [getattr(x.resource, "address", ""), x.resource.name]
                extra += [*x.varies, *x.details]
                line.append(clean("".join(f"  {e}" for e in extra if e)), style="dim")
                body.append(line)
        else:
            body += [Text(f"- {clean(d)}", style="dim") for d in f.details]
        if f.note:
            body.append(Text(clean(f.note), style="yellow"))
        lines = self.commands(g)
        if lines and commands:
            body.append(
                Text(
                    "Check first, then run:" if f.quiet else "Check for data you need, then run:",
                    style="dim",
                )
            )
        self.c.print()
        self.c.print(title)
        self.c.print(Padding(RichGroup(*body), (0, 0, 0, 3)))
        # Not wrapped or indented, so each command can be copied whole.
        for command in lines if commands else []:
            self.c.print(Text(command, style="green"), soft_wrap=True)

    def review(self, review: list[Finding]) -> None:
        self.c.print("Busy, very new, or hard to judge. Not counted in the total.", style="dim")
        shown = review if self.show_all else review[:SHORT_LIST]
        table = Table(box=box.SIMPLE_HEAD, header_style="bold")
        table.add_column("Resource", overflow="fold", min_width=21)
        table.add_column("Why it is listed", overflow="fold")
        for f in shown:
            r = f.resource
            who = Text(clean(r.id), style="cyan")
            if r.name:
                who.append(f"\n{clean(r.name)}", style="default")
            why = " · ".join([*f.varies, *f.evidence])
            what = Text.assemble((f.kind, "bold"), f"  {r.region}  ", (cost_text(f), "bold red"))
            table.add_row(who, Text("\n").join([what, Text(clean(why))]))
        self.c.print(table)
        if len(shown) < len(review):
            self.c.print(f"... and {len(review) - len(shown)} more. Use --all.", style="dim")
        storage = [f for f in review if f.upper_bound]
        if storage:
            self.c.print(
                f"Old snapshots and images: at most {total_text(storage)}. Snapshots share data, "
                "so the real cost is usually lower.",
                style="dim",
            )

    def inventory(self, regions: list[RegionData]) -> None:
        instances = [i for d in regions for i in d.instances or []]
        self.c.print(f"{len(instances)} instances, with what identifies each one.", style="dim")
        unread = [d.region for d in regions if d.instances is None]
        if unread:
            self.c.print(f"Instances could not be read in: {', '.join(unread)}", style="yellow")
        table = Table(box=box.SIMPLE_HEAD, header_style="bold")
        table.add_column("Instance", overflow="fold", min_width=21)
        table.add_column("What identifies it", overflow="fold")
        for i in sorted(instances, key=lambda i: (i.region, i.created)):
            marks = {
                "key": i.key_pair,
                "groups": ", ".join(i.security_groups),
                "profile": i.profile,
                "managed by": i.managed_by,
                "tags": ", ".join(
                    f"{k}={v}"
                    for k, v in i.tags.items()
                    if k != "Name" and not k.startswith("aws:autoscaling")
                ),
            }
            who = Text(clean(i.id), style="cyan")
            if i.name:
                who.append(f"\n{clean(i.name)}", style="default")
            what = f"{i.region}  {i.type}{' (Spot)' if i.spot else ''}  {i.state}"
            lines = [Text(what, style="bold")]
            lines += [Text(f"{k}: {clean(v)}") for k, v in marks.items() if v]
            table.add_row(who, Text("\n").join(lines))
        self.c.print(table)

    def history(self, h: History) -> None:
        self.heading("Monthly cost")
        self.months(h)

    def months(self, h: History) -> None:
        months = h.visible()
        if not months:
            self.c.print("AWS returned no costs.")
            return
        current = f"{h.today:%Y-%m}"
        peak = max(h.spend(m) for m in months)
        width = max(10, min(50, self.c.width - 50))
        table = Table(box=None, padding=(0, 1), show_header=False)
        year = ""
        for m in months:
            if m[:4] != year:
                year = m[:4]
                total = sum(h.spend(x) for x in months if x.startswith(year))
                table.add_row(
                    Text(year, style="bold"),
                    "",
                    Text(money(total, h.currency), style="bold"),
                    Text("year total, months shown", style="dim"),
                )
            spend, credit = h.spend(m), h.credits(m)
            bar = "█" * round(width * max(spend, 0) / peak) if peak > 0 else ""
            notes = ["so far"] if m == current else []
            if abs(credit) >= 0.005:
                notes.append(f"credits and refunds {money(credit, h.currency)}")
            table.add_row(
                f"  {datetime.strptime(m, '%Y-%m'):%b}",
                Text(bar or "▏", style="yellow" if m == current else "blue"),
                Text(money(spend, h.currency), justify="right"),
                Text(", ".join(notes), style="dim"),
            )
        self.c.print(table)
        self._services(h, months[-6:])
        if len(h.months) <= DEFAULT_MONTHS:
            self.c.print(
                "For up to 38 months, turn on 'Multi-year data at monthly granularity' in the "
                "Cost Management preferences.",
                style="dim",
            )
        if h.warning:
            self.c.print(Text(clean(h.warning)), style="bold yellow")
        if h.requests:
            self.c.print(
                f"Cost Explorer requests: {h.requests}, "
                f"costing about ${h.requests * REQUEST_COST:.2f}.",
                style="dim",
            )

    def _services(self, h: History, months: list[str]) -> None:
        totals: Counter = Counter()
        for m in months:
            for service, amount in h.services(m).items():
                totals[service] += amount
        table = Table(box=box.SIMPLE_HEAD, header_style="bold", title="Top services")
        table.add_column("Service", overflow="fold")
        for m in months:
            table.add_column(f"{datetime.strptime(m, '%Y-%m'):%b %y}", justify="right")
        top = [s for s, _ in totals.most_common(8)]
        for s in top:
            row = [money(h.services(m).get(s, 0), h.currency) for m in months]
            table.add_row(Text(clean(s)), *row)
        if len(totals) > len(top):
            rest = [sum(v for s, v in h.services(m).items() if s not in top) for m in months]
            table.add_row("Everything else", *(money(x, h.currency) for x in rest), style="dim")
        self.c.print()
        self.c.print(table)

    def not_scanned(self, errors: list[ScanError]) -> None:
        if not errors:
            return
        self.heading("Not scanned")
        self.failures(errors)

    def failures(self, errors: list[ScanError]) -> None:
        self.c.print("These parts failed, so waste there would not appear above.", style="yellow")
        regions: dict[tuple[str, str], list[str]] = {}
        for e in errors:
            regions.setdefault((e.check, e.reason), []).append(e.region)
        table = Table(box=box.SIMPLE_HEAD, header_style="bold")
        table.add_column("Check")
        table.add_column("Where", overflow="fold")
        table.add_column("Reason", overflow="fold")
        for (check, reason), where in regions.items():
            place = ", ".join(where) if len(where) <= 3 else f"{len(where)} regions"
            table.add_row(Text(clean(check)), place, Text(clean(reason)))
        self.c.print(table)


def rate_text(rate: float, unpriced: int) -> str:
    text = f"${rate:,.2f}/hour"
    return f"at least {text}, {unpriced} with no known price" if unpriced else text


def guard_text(w: Watch, console: Console, show_ids: bool = False) -> None:
    """Names only the rules from the settings, never the account or what is in it."""
    head = Text.assemble(("AWS Analyzer guard", "bold"), f"   {len(w.regions)} regions")
    head.append(f"   {w.now:%Y-%m-%d %H:%M} UTC")
    if w.demo:
        head.append("\nDEMO: made-up data, not your account", style="bold yellow")
    console.print(Panel(head, box=box.ROUNDED, border_style="blue"))
    reached = len(w.reached)
    if reached:
        console.print(
            f"ALERT: {reached} limit{'s' if reached != 1 else ''} reached", style="bold red"
        )
    elif w.errors:
        console.print("INCOMPLETE: no limit reached in what could be read", style="bold yellow")
    else:
        console.print("OK: nothing is over its limits", style="bold green")
    for f in [*w.fleets, w.total]:
        console.print()
        line = Text.assemble((clean(f.name), "bold"), f"   {len(f.members)} running")
        if f.members:
            line.append(f"   {rate_text(f.rate, f.unpriced)}   oldest up {span(f.oldest)}")
        console.print(line)
        if f.members and f is not w.total:
            kinds = ", ".join(f"{n} {clean(t)}" for t, n in f.types.most_common())
            where = ", ".join(f"{n} in {r}" for r, n in sorted(f.regions.items()))
            console.print(Text(f"   {kinds} · {where}", style="dim"))
        for c in f.checks:
            seen = f"${c.rate:,.2f}/hour" if c.alert.count is None else f"{c.count}"
            mark, style = ("ALERT", "bold red") if c.reached else ("ok", "green")
            console.print(Text.assemble("   ", (mark, style), f"   limit {c.alert}: now {seen}"))
        if show_ids and f is not w.total:
            for m in sorted(f.members, key=lambda m: -m.hours):
                i = m.instance
                console.print(Text(f"   {i.id}  {i.type}  {i.region}  up {span(m.hours)}"))
    if w.errors:
        console.print()
        console.print("Not checked, so a limit could be passed there:", style="yellow")
        for e in w.errors:
            console.print(Text(f"   {e.region}: {clean(e.check)}: {clean(e.reason)}"))
    if reached:
        console.print()
        console.print(
            "A machine that has been up a long time may still be busy. Check what it is doing, "
            "and with its owner, before stopping anything."
        )


def guard_json(w: Watch, show_ids: bool = False) -> str:
    def fleet(f: Fleet) -> dict:
        item = {
            "name": f.name,
            "running": len(f.members),
            "usd_per_hour": f.rate,
            "unpriced": f.unpriced,
            "oldest_hours": round(f.oldest, 2),
            "types": dict(f.types),
            "regions": dict(f.regions),
            "limits": [
                {
                    "after_hours": c.alert.after_hours,
                    "count": c.alert.count,
                    "usd_per_hour": c.alert.usd_per_hour,
                    "now_count": c.count,
                    "now_usd_per_hour": c.rate,
                    "reached": c.reached,
                    "unsure": c.unsure,
                }
                for c in f.checks
            ],
        }
        if show_ids and f is not w.total:
            item["instances"] = [
                {
                    "id": m.instance.id,
                    "type": m.instance.type,
                    "region": m.instance.region,
                    "hours": round(m.hours, 2),
                }
                for m in sorted(f.members, key=lambda m: -m.hours)
            ]
        return item

    return json.dumps(
        {
            "time": w.now.isoformat(),
            "status": "ALERT" if w.reached else "INCOMPLETE" if w.errors else "OK",
            "complete": not w.errors,
            "regions": w.regions,
            "fleets": [fleet(f) for f in w.fleets],
            "total": fleet(w.total),
            "not_checked": [asdict(e) for e in w.errors],
        },
        indent=2,
    )


def to_json(o: Outcome, command_profile: str = "") -> str:
    findings = []
    for f in o.result.findings:
        item = asdict(f)
        samples = item["resource"].pop("samples", None)
        item["resource"]["hours_of_metrics"] = len(samples) if samples else 0
        item["commands"] = with_profile(f.commands, command_profile)
        findings.append(item)
    return json.dumps(
        {
            "account": o.account,
            "time": o.now,
            "complete": not o.errors,
            "kept": o.result.kept,
            "findings": findings,
            "not_scanned": [asdict(e) for e in o.errors],
        },
        default=lambda d: d.isoformat(),
        indent=2,
    )
