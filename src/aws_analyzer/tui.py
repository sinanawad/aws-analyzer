"""Guided mode: one scan, then a step-by-step walk through what it found.

Like the rest of the tool it only reads. Commands can be copied, never run.
"""

from __future__ import annotations

import argparse
import io
import os
import sys
import webbrowser
from collections.abc import Callable
from dataclasses import dataclass

from botocore.session import Session as BotocoreSession
from rich.console import Console
from rich.padding import Padding
from rich.table import Table
from rich.text import Text
from textual import on, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, HorizontalScroll, Vertical, VerticalScroll
from textual.screen import Screen
from textual.widgets import (
    Button,
    Checkbox,
    DataTable,
    Footer,
    Header,
    Input,
    Label,
    ListItem,
    ListView,
    LoadingIndicator,
    RadioButton,
    RadioSet,
    Static,
)

from . import config, demo
from .advice import advise, console_url
from .checks import Group, group, span
from .collect import AWS_ERRORS, explain
from .gather import Outcome, gather
from .models import HIGH, MEDIUM
from .report import (
    Report,
    by_cost,
    clean,
    guard_text,
    money,
    quiet,
    short_date,
    split,
    total_text,
    with_profile,
)

DEMO = "Demo, with made-up data"
DEFAULT = "Default credentials (environment or instance role)"


def draw(width: int, paint: Callable[[Console], None]) -> Text:
    """Reuse the printed report inside a widget."""
    out = io.StringIO()
    console = Console(
        file=out,
        width=max(width, 40),
        force_terminal=True,
        color_system="truecolor",
        highlight=False,
    )
    paint(console)
    return Text.from_ansi(out.getvalue().strip("\n"))


def short_cost(g: Group) -> str:
    costs = [f.monthly_cost for f in g.findings]
    if all(c is None for c in costs):
        return "unknown"
    partial = None in costs or any(f.partial_cost for f in g.findings)
    return money(sum(c or 0 for c in costs)) + ("+" if partial else "")


def label(g: Group, room: int = 44) -> str:
    """What tells this row from the ones around it. Names often differ only at the end."""
    r = g.first.resource
    text = clean(r.name or r.id)
    if len(text) > room:
        head = room // 3
        text = f"{text[:head]}…{text[-(room - head - 1) :]}"
    if len(g.findings) > 1 and any(f.resource.name != r.name for f in g.findings[1:]):
        text += " and others"
    return text


def can_open_browser() -> bool:
    """Over SSH, or without a desktop, 'open' would start nothing or a text browser."""
    if os.environ.get("SSH_CONNECTION") or os.environ.get("SSH_TTY"):
        return False
    desktop = sys.platform in ("darwin", "win32") or bool(
        os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")
    )
    if not desktop:
        return False
    try:
        browser = webbrowser.get()
    except webbrowser.Error:
        return False
    # A plain GenericBrowser is a console one such as w3m, which would take over this terminal.
    in_terminal = type(browser) is webbrowser.GenericBrowser
    return not in_terminal


@dataclass
class Step:
    title: str
    intro: str
    paint: Callable[[Report, Outcome], None] | None = None  # None: the findings browser


def paint_overview(r: Report, o: Outcome) -> None:
    r.header(o)
    waste, review = split(o.result.findings)
    r.summary(waste, o.errors)
    r.c.print(f"Worth a look: {len(review)} more, not counted in that figure.")
    quiet_ones = quiet(o.result.findings)
    if quiet_ones:
        r.c.print(f"Quiet costs: {len(quiet_ones)}, also not counted.")
    if o.daily and o.daily.spikes:
        s = o.daily.spikes[0]
        r.c.print(f"Last cost spike: {short_date(s.peak)}, {money(s.extra)} more than usual.")
    r.c.print(f"Instances: {sum(len(d.instances or []) for d in o.scanned)}")
    if o.watch:
        reached = len(o.watch.reached)
        r.c.print(
            f"Limits reached: {reached}" if reached else "Limits: none reached",
            style="bold red" if reached else "",
        )
    months = o.history.visible() if o.history else []
    if o.history and months:
        spend = money(o.history.spend(months[-1]), o.history.currency)
        r.c.print(f"Spent this month so far: {spend}")
        if len(months) > 1:
            last = money(o.history.spend(months[-2]), o.history.currency)
            r.c.print(f"Spent last month: {last}")
    if o.result.kept:
        r.kept(o.result)
    r.c.print()
    r.coverage()


def paint_limits(r: Report, o: Outcome) -> None:
    if o.watch:
        guard_text(o.watch, r.c, show_ids=True)
        r.c.print(
            "\nMeasured on this scan. To check only these limits, in seconds and from a "
            "scheduler: aws-analyzer guard",
            style="dim",
        )
    else:
        r.c.print("No limits are set, so there is nothing to check here.")
        r.c.print(
            "\nAdd 'alerts' to a kind of machine in your settings to be warned when too many "
            "are running, or when they cost too much an hour.\n"
            "To see how: aws-analyzer --example-config",
            style="dim",
        )


def paint_history(r: Report, o: Outcome) -> None:
    if o.history:
        r.months(o.history)
    else:
        r.c.print("No cost history in this run. The 'Not checked' step says why if it failed.")


def paint_spikes(r: Report, o: Outcome) -> None:
    if o.daily:
        r.spikes(o.daily, o.why_options)
    else:
        r.c.print("No daily costs in this run. The 'Not checked' step says why if it failed.")


def paint_errors(r: Report, o: Outcome) -> None:
    if o.errors:
        r.failures(o.errors)
    else:
        r.c.print("Every check finished in every region scanned.", style="green")
    if o.regions:
        r.c.print(f"\nRegions scanned: {', '.join(o.regions)}")


LIMITS = {
    "max_age_hours": "hours before a running instance is worth checking",
    "idle_after_hours": "hours without a busy hour before it counts as idle",
    "command_after_hours": "hours idle or stopped before a removal command is shown",
    "busy_cpu_percent": "average CPU % that makes an hour busy",
    "busy_network_mb": "or this much network traffic, in MB",
    "metric_days": "days of activity to look at",
    "large_storage_gb": "GB of stopped or unattached storage that makes it HIGH",
    "snapshot_age_days": "days before a snapshot or image is old",
    "spike_percent": "% above the usual day that makes a spike",
    "spike_min_dollars": "dollars above the usual day, at least",
}


def paint_rules(r: Report, cfg: config.Config) -> None:
    for name, meaning in LIMITS.items():
        r.c.print(Text.assemble((f"{getattr(cfg, name):>6}", "bold cyan"), f"  {meaning}"))
    r.c.print("\n[b]Kinds of machine[/b]")
    for m in cfg.machines:
        limit = cfg.max_age_hours if m.max_age_hours is None else m.max_age_hours
        use = "disposable" if m.disposable else "not disposable"
        usual = f" (usually {span(m.usual_hours)})" if m.usual_hours is not None else ""
        line = f"{m.name}: up to {limit} hours{usual}, {use}, matches {', '.join(m.match)}"
        r.c.print(Text(clean(line)))
    if not cfg.machines:
        r.c.print("None yet. Add one to get terminate commands for idle build machines.")
    r.c.print("\n[b]Never reported[/b]")
    for k in cfg.keep:
        r.c.print(Text(clean(f"{', '.join(k.match)}: {k.reason}")))
    if not cfg.keep:
        r.c.print("Nothing yet.")
    r.c.print(f"\nYour settings file: {config.config_path()}", style="dim")
    r.c.print("To start one: aws-analyzer --example-config", style="dim")


KEYS = (
    "The keys below open it in the AWS console or copy what is shown. [b]Tab[/b] moves to the "
    "details so the arrow keys scroll them."
)
STEPS = [
    Step(
        "Overview",
        "The short version. Press [b]n[/b] to walk through each part in order, or pick one on "
        "the left.",
        paint_overview,
    ),
    Step(
        "Likely waste",
        "Start here to save money. Near-identical resources share a row. Nothing is ever run for "
        "you. " + KEYS,
    ),
    Step(
        "Worth a look",
        "Busy, very new, or hard to judge, so there are no removal commands. " + KEYS,
    ),
    Step(
        "Quiet costs",
        "Things in use that may cost more than they need to: fast disks, logs kept forever, and "
        "traffic that could be free. " + KEYS,
    ),
    Step(
        "Instances",
        "Every instance and what identifies it. Use these names and tags to spot owners and to "
        "write your own rules.",
        lambda r, o: r.inventory(o.scanned),
    ),
    Step(
        "Limits",
        "Is a kind of machine running away right now? Counts what is running against the "
        "limits in your settings. It only warns.",
        paint_limits,
    ),
    Step(
        "Cost spikes",
        "Days that cost far more than usual, and what was behind them. Run the command shown to "
        "see who launched the machines. It can take a few minutes.",
        paint_spikes,
    ),
    Step(
        "Monthly cost",
        "What AWS charged, by month and service. If this is much larger than the waste found, "
        "the money is going to machines that come and go between scans.",
        paint_history,
    ),
    Step(
        "Not checked",
        "Anything that failed. Waste there would not show up in the other steps.",
        paint_errors,
    ),
    Step(
        "Rules",
        "How the tool decides, and how to hide resources you want to keep.",
    ),
]
WASTE, REVIEW, QUIET = 1, 2, 3
RULES = len(STEPS) - 1


class SetupScreen(Screen):
    def compose(self) -> ComposeResult:
        yield Header()
        with VerticalScroll(id="setup"):
            yield Static(
                "[b]Find AWS resources that are wasting money[/b]\n"
                "This only reads your account. It never changes anything."
            )
            yield Label("Which account?", classes="question")
            with RadioSet(id="source"):
                for name in self.app.sources:
                    yield RadioButton(Text(clean(name)), value=name == self.app.source)
            yield Label("Which regions?", classes="question")
            yield Input(
                value=" ".join(self.app.args.region or self.app.cfg.regions),
                placeholder="Leave empty for all, or type e.g. us-east-1 eu-west-1",
                id="regions",
            )
            yield Checkbox("Include monthly cost (about $0.03 to $0.10, once a day)", True)
            yield Static("", id="error")
            yield Button("Start", variant="primary", id="start")
        yield Footer()

    @on(Button.Pressed, "#start")
    @on(Input.Submitted)
    def start(self) -> None:
        pressed = self.query_one(RadioSet).pressed_index
        self.app.source = self.app.sources[max(pressed, 0)]
        self.app.regions = self.query_one(Input).value.replace(",", " ").split()
        self.app.with_history = self.query_one(Checkbox).value
        self.app.push_screen(ScanScreen(), self.finished)

    def finished(self, result: Outcome | str | None) -> None:
        error = self.query_one("#error", Static)
        if isinstance(result, Outcome):
            self.app.incomplete = bool(result.errors)
            error.update("")
            self.app.push_screen(GuideScreen(result))
        else:
            error.update(Text(f"Could not scan: {clean(result or 'cancelled')}", style="bold red"))


class ScanScreen(Screen[Outcome | str]):
    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def compose(self) -> ComposeResult:
        yield Header()
        with Vertical(id="scanning"):
            yield LoadingIndicator()
            yield Static("Starting", id="status")
        yield Footer()

    cancelled = False

    def on_mount(self) -> None:
        self.scan()

    def action_cancel(self) -> None:
        self.cancelled = True
        self.dismiss("cancelled")

    def say(self, text: str) -> None:
        if self.is_attached:
            self.query_one("#status", Static).update(Text(text))

    def finish(self, result: Outcome | str) -> None:
        if self.cancelled or not self.is_attached:
            return
        while self.app.screen is not self:  # something like the command palette is open on top
            self.app.pop_screen()
        self.dismiss(result)

    @work(thread=True)
    def scan(self) -> None:
        app = self.app
        use_demo = app.source == DEMO
        try:
            result: Outcome | str = gather(
                app.rules,
                None if app.source in (DEMO, DEFAULT) else app.source,
                app.regions,
                do_history=app.with_history,
                use_demo=use_demo,
                status=lambda text: app.call_from_thread(self.say, text),
            )
        except AWS_ERRORS as e:
            result = explain(e)
        except Exception as e:  # show it on the setup screen instead of losing the app
            result = f"unexpected {type(e).__name__}: {e}"
        app.call_from_thread(self.finish, result)


class GuideScreen(Screen):
    BINDINGS = [
        Binding("n", "step(1)", "Next"),
        Binding("p", "step(-1)", "Previous", show=False),
        Binding("o", "open", "Console"),
        Binding("l", "link", "Link"),
        Binding("k", "checks", "Checks"),
        Binding("c", "copy", "Commands"),
        Binding("escape", "back", "New scan"),
    ]

    def __init__(self, outcome: Outcome):
        super().__init__()
        self.outcome = outcome
        waste, review = split(outcome.result.findings)
        self.lists: dict[int, list[Group]] = {
            WASTE: group(waste),
            REVIEW: group(review),
            QUIET: by_cost(quiet(outcome.result.findings)),
        }
        self.filled = -1
        self.step = 0

    def compose(self) -> ComposeResult:
        yield Header()
        with Horizontal():
            yield ListView(
                *(ListItem(Label(f"{n}. {s.title}")) for n, s in enumerate(STEPS, 1)), id="steps"
            )
            with Vertical(id="main"):
                yield Static(id="intro")
                yield DataTable(id="waste", cursor_type="row", zebra_stripes=True)
                with VerticalScroll(id="scroll"):
                    yield Static(id="body")
                    with HorizontalScroll(id="commands"):
                        yield Static(id="lines")
        yield Footer()

    def on_mount(self) -> None:
        self.sub_title = f"account {self.outcome.account}"
        self.query_one("#steps").focus()
        self.call_after_refresh(self.show)

    @property
    def groups(self) -> list[Group]:
        return self.lists.get(self.step, [])

    def fill(self) -> None:
        self.filled = self.step
        table = self.query_one(DataTable)
        table.clear(columns=True)
        table.add_columns("Severity", "What", "Name or ID", "Est. cost", "Count", "Region")
        colours = {HIGH: "bold red", MEDIUM: "yellow"}
        room = 44 if self.size.width >= 110 else 24
        for g in self.groups:
            f = g.first
            table.add_row(
                Text("QUIET" if f.quiet else f.severity, style=colours.get(f.severity, "cyan")),
                Text(f.kind),
                Text(label(g, room)),
                Text(short_cost(g), justify="right"),
                str(len(g.findings)),
                Text(clean(f.resource.region)),
            )

    def on_resize(self) -> None:
        self.call_after_refresh(self.show)

    def report(self, console: Console) -> Report:
        return Report(console, show_all=True, command_profile=self.app.rules.command_profile)

    def show(self) -> None:
        step = STEPS[self.step]
        browsing = self.step in self.lists
        if browsing and self.filled != self.step:
            self.fill()
        self.query_one("#intro", Static).update(f"[b]{step.title}[/b]\n{step.intro}")
        self.query_one(DataTable).display = browsing and bool(self.groups)
        width = self.query_one("#scroll").size.width - 4

        def paint(console: Console) -> None:
            report = self.report(console)
            if browsing:
                self.paint_group(report)
            elif self.step == RULES:
                paint_rules(report, self.app.rules)
            else:
                step.paint(report, self.outcome)

        self.query_one("#body", Static).update(draw(width, paint))
        g = self.current() if browsing else None
        lines = self.copyable(g) if g else Text()
        self.query_one("#commands").display = bool(lines)
        self.query_one("#lines", Static).update(lines)
        self.refresh_bindings()

    def links(self, g: Group) -> list[str]:
        return [u for f in g.findings if (u := console_url(f.resource))]

    def checks(self, g: Group) -> list[str]:
        """Read-only, so they carry the profile that scanned, not the one that can delete."""
        return with_profile(advise(g.first, self.outcome.now).checks, self.outcome.profile)

    def commands(self, g: Group) -> list[str]:
        return self.report(Console(file=io.StringIO())).commands(g)

    def copyable(self, g: Group) -> Text:
        """One line each and never wrapped, so the mouse can select a whole link or command."""
        out, many = Text(), len(g.findings) > 1

        def block(title: str, lines: list[str], style: str) -> None:
            if lines:
                out.append(f"{title}\n", "dim")
                out.append("\n".join(lines) + "\n\n", style)

        account = f"Sign in to account {self.outcome.account} first."
        each = " One link for each, in the order above." if many else ""
        block(f"In the AWS console (o opens, l copies). {account}{each}", self.links(g), "blue")
        first = f" These are for {g.first.resource.id}." if many else ""
        block(f"Checks that only read (k copies).{first}", self.checks(g), "cyan")
        act = "To change it" if g.first.quiet else "To remove it"
        block(f"{act}, once you are sure (c copies).", self.commands(g), "green")
        out.rstrip()
        return out

    def current(self) -> Group | None:
        row = self.query_one(DataTable).cursor_row
        return self.groups[row] if 0 <= row < len(self.groups) else None

    def paint_group(self, report: Report) -> None:
        g = self.current()
        if g:
            report.card(g, commands=False)
            self.paint_advice(report, g)
            if g.commands:
                report.c.print()
                report.command_advice(self.outcome.account)
            storage = [f for x in self.groups for f in x.findings if f.upper_bound]
            if self.step == REVIEW and storage:
                report.c.print()
                report.c.print(
                    f"All old snapshots and images in this list: at most {total_text(storage)}. "
                    "Snapshots share data, so the real cost is usually lower.",
                    style="dim",
                )
        elif self.outcome.errors:
            report.c.print("Nothing found in the parts that could be checked.", style="yellow")
        else:
            report.c.print("Nothing found here.", style="green")

    def paint_advice(self, report: Report, g: Group) -> None:
        a, c, many = advise(g.first, self.outcome.now), report.c, len(g.findings) > 1
        if a.meaning:
            c.print()
            c.print(Text(a.meaning))
        if a.facts:
            c.print()
            alike = f", for the first of {len(g.findings)}. The others are alike" if many else ""
            c.print(Text(f"What is known{alike}", style="bold"))
            table = Table(box=None, show_header=False, padding=(0, 2, 0, 0))
            table.add_column(style="dim", no_wrap=True)
            table.add_column(overflow="fold")
            for name, value in a.facts:
                table.add_row(name, Text(clean(value)))
            c.print(Padding(table, (0, 0, 0, 3)))
        if a.steps:
            c.print()
            c.print(
                Text(
                    "Before you change it" if g.first.quiet else "Before you remove it",
                    style="bold",
                )
            )
            for n, step in enumerate(a.steps, 1):
                c.print(Padding(Text(f"{n}. {step}"), (0, 0, 0, 3)))

    @on(ListView.Highlighted, "#steps")
    def choose_step(self, event: ListView.Highlighted) -> None:
        if event.list_view.index is not None and event.list_view.index != self.step:
            self.step = event.list_view.index
            self.query_one("#scroll").scroll_home(animate=False)
            self.show()

    @on(ListView.Selected, "#steps")
    def enter_step(self) -> None:
        target = "#waste" if self.groups else "#scroll"
        self.query_one(target).focus()

    @on(DataTable.RowHighlighted)
    def choose_group(self) -> None:
        if self.step in self.lists and self.filled == self.step:
            self.query_one("#scroll").scroll_home(animate=False)
            self.show()

    def action_step(self, by: int) -> None:
        steps = self.query_one("#steps", ListView)
        steps.index = max(0, min(len(STEPS) - 1, self.step + by))
        steps.focus()

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        if action in ("copy", "open", "link", "checks"):
            return self.step in self.lists
        return True

    def action_open(self) -> None:
        g = self.current()
        links = self.links(g) if g else []
        if not links:
            self.notify("This one has no page of its own in the console.", severity="warning")
        elif not can_open_browser():
            self.action_link()
        else:
            self.app.open_url(links[0])
            rest = f" It is the first of {len(links)}: l copies them all." if links[1:] else ""
            self.notify(
                f"Sign in to account {self.outcome.account} there if it asks.{rest}",
                title="Opened in your browser",
                timeout=8,
            )

    def action_link(self) -> None:
        g = self.current()
        links = self.links(g) if g else []
        if not links:
            self.notify("This one has no page of its own in the console.", severity="warning")
            return
        self.app.copy_to_clipboard("\n".join(links))
        self.notify(
            f"Paste into a browser signed in to account {self.outcome.account}. If pasting "
            "gives nothing, select the link with the mouse instead.",
            title=f"Copied {len(links)} link{'s' if len(links) > 1 else ''}",
            timeout=8,
        )

    def action_checks(self) -> None:
        g = self.current()
        checks = self.checks(g) if g else []
        if not checks:
            self.notify(
                "No commands to check this one. Its notes say what to look at.", severity="warning"
            )
            return
        self.app.copy_to_clipboard("\n".join(checks))
        self.notify(
            "They only read, and change nothing.",
            title=f"Copied {len(checks)} check{'s' if len(checks) > 1 else ''}: "
            + g.first.resource.id,
            timeout=8,
        )

    def action_copy(self) -> None:
        g = self.current()
        commands = self.commands(g) if g else []
        if not commands:
            self.notify("This one has no commands. Its note says why.", severity="warning")
            return
        self.app.copy_to_clipboard("\n".join(commands))
        self.notify(
            "Check for data you need before running them. If pasting gives nothing, your "
            "terminal blocks copying: select the text with the mouse instead.",
            title=f"Copied {len(commands)} command{'s' if len(commands) > 1 else ''}: "
            + (g.first.resource.id if len(g.findings) == 1 else f"{len(g.findings)} resources"),
            timeout=8,
        )

    def action_back(self) -> None:
        self.app.pop_screen()


class AnalyzerApp(App):
    TITLE = "AWS Analyzer"
    BINDINGS = [Binding("q", "quit", "Quit")]
    CSS = """
    #setup { padding: 1 4; }
    .question { margin-top: 1; text-style: bold; }
    #source { width: 100%; }
    #error { margin: 1 0; height: auto; }
    #scanning { align: center middle; }
    #scanning LoadingIndicator { height: 3; }
    #status { text-align: center; }
    #steps { width: 22; border-right: solid $primary; }
    #steps ListItem { padding: 0 1; }
    #intro { padding: 1 2; background: $boost; height: auto; }
    #waste { height: auto; max-height: 40%; margin: 1 1 0 1; }
    #scroll { padding: 1 2; }
    #body { height: auto; }
    /* One line per command, so selecting with the mouse never splits one. */
    #commands { height: auto; margin-top: 1; }
    #lines { width: auto; height: auto; text-wrap: nowrap; }
    """

    def __init__(self, args: argparse.Namespace, cfg: config.Config, profiles: list[str]):
        super().__init__()
        self.args, self.cfg = args, cfg
        self.sources = [*profiles, DEFAULT, DEMO]
        wanted = [DEMO] if args.demo else [cfg.scan_profile(args.profile), env_source()]
        self.source = next((w for w in wanted if w in self.sources), self.sources[0])
        self.regions: list[str] = []
        self.with_history = True
        self.incomplete = False

    @property
    def rules(self) -> config.Config:
        """Demo screens must not show anyone's real settings."""
        return demo.config(self.cfg.command_profile) if self.source == DEMO else self.cfg

    def on_mount(self) -> None:
        self.push_screen(SetupScreen())


def env_source() -> str | None:
    if os.environ.get("AWS_PROFILE"):
        return os.environ["AWS_PROFILE"]
    return DEFAULT if os.environ.get("AWS_ACCESS_KEY_ID") else None


def run_tui(args: argparse.Namespace) -> int:
    cfg = config.load(args.config)
    if args.command_profile:
        cfg.command_profile = args.command_profile
    # Not boto3, which refuses to list profiles when AWS_PROFILE names a missing one.
    profiles = list(BotocoreSession(profile="").full_config.get("profiles", {}))
    if args.profile and args.profile not in profiles:
        raise config.ConfigError(f"no AWS profile called '{args.profile}'")
    app = AnalyzerApp(args, cfg, profiles)
    app.run()
    return app.return_code or (2 if app.incomplete else 0)
