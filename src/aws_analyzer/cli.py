"""Command line entry point."""

from __future__ import annotations

import argparse
import sys
from datetime import UTC, date, datetime
from importlib.metadata import version
from pathlib import Path

from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn

from . import config, demo
from .collect import AWS_ERRORS, brief, explain
from .gather import explain_day, gather, watch
from .learn import draft, observe_account
from .report import Report, guard_json, guard_text, to_json

OK, FATAL, INCOMPLETE, ALERT = 0, 1, 2, 3


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="aws-analyzer",
        description="Finds AWS resources that look like wasted money. It only reads, and never "
        "changes anything.",
        epilog="Exit code: 0 complete, 1 could not run, 2 some parts could not be read, "
        "3 guard found a limit reached.",
    )
    p.add_argument(
        "what",
        nargs="?",
        choices=["all", "scan", "history", "why", "learn", "guard"],
        default="all",
        help="scan: wasteful resources; history: monthly cost and days that cost "
        "far more than usual; all: both (default); why: who launched the machines behind a "
        "costly day; learn: study the account and draft a settings file; guard: one quick check "
        "of what is running now against the limits in the settings, for a scheduler",
    )
    p.add_argument("day", nargs="?", type=date.fromisoformat, help="for why, e.g. 2026-01-31")
    p.add_argument("--profile", help="AWS profile to use")
    p.add_argument("--region", action="append", help="only this region (repeatable)")
    p.add_argument("--config", type=Path, help="settings file")
    p.add_argument("--all", action="store_true", dest="show_all", help="do not shorten lists")
    p.add_argument("--json", action="store_true", help="print JSON (scan and guard only)")
    p.add_argument(
        "--show-ids", action="store_true", help="for guard: list the instances, for private use"
    )
    p.add_argument("--demo", action="store_true", help="use made-up data, no AWS access needed")
    p.add_argument(
        "--example-config", action="store_true", help="print a settings file to start from"
    )
    p.add_argument("--tui", action="store_true", help="guided walkthrough in the terminal")
    p.add_argument("--version", action="version", version=f"aws-analyzer {version('aws-analyzer')}")
    p.add_argument(
        "--command-profile", metavar="NAME", help="add --profile NAME to the commands it prints"
    )
    return p


def run(args: argparse.Namespace, out: Console, err: Console) -> int:
    cfg = config.load(args.config)
    if args.command_profile:
        cfg.command_profile = args.command_profile
    if args.what == "learn":
        return run_learn(args, cfg, out, err)
    if args.what == "why":
        return run_why(args, cfg, out, err)
    if args.what == "guard":
        return run_guard(args, cfg, out, err)
    do_scan, do_history = args.what != "history", args.what != "scan" and not args.json
    with Progress(
        SpinnerColumn(), TextColumn("{task.description}"), console=err, transient=True
    ) as progress:
        task = progress.add_task("Starting")
        o = gather(
            cfg,
            args.profile,
            args.region,
            do_scan,
            do_history,
            args.demo,
            lambda text: progress.update(task, description=text),
        )
    if args.json:
        out.file.write(to_json(o, cfg.command_profile) + "\n")
        return INCOMPLETE if o.errors else OK

    report = Report(out, args.show_all, cfg.command_profile)
    report.header(o)
    if do_scan:
        report.scan(o)
    if o.daily:
        report.heading("Days that cost more than usual")
        report.spikes(o.daily, o.why_options)
    if o.history:
        report.history(o.history)
    report.not_scanned(o.errors)
    return INCOMPLETE if o.errors else OK


def run_why(args: argparse.Namespace, cfg: config.Config, out: Console, err: Console) -> int:
    with err.status("Starting") as status:
        account, daily, answer = explain_day(
            cfg, args.profile, args.region, args.day, args.demo, status.update
        )
    report = Report(out, args.show_all)
    if args.demo:
        out.print("DEMO: made-up data, not your account", style="bold yellow")
    if daily.warning:
        out.print(f"Daily costs: {daily.warning}", style="yellow", markup=False)
    if not answer:
        if not daily.warning:
            out.print(f"Account {account}: no day cost far more than usual.")
        return INCOMPLETE if daily.warning else OK
    report.why(answer)
    return INCOMPLETE if daily.warning or not answer.complete else OK


def run_guard(args: argparse.Namespace, cfg: config.Config, out: Console, err: Console) -> int:
    with err.status("Starting") as status:
        w = watch(cfg, args.profile, args.region, args.demo, status.update)
    if args.json:
        out.file.write(guard_json(w, args.show_ids) + "\n")
    else:
        guard_text(w, out, args.show_ids)
    # A limit that was reached matters more than a part that could not be read.
    return ALERT if w.reached else INCOMPLETE if w.errors else OK


def run_learn(args: argparse.Namespace, cfg: config.Config, out: Console, err: Console) -> int:
    with err.status("Looking at your instances"):
        seen, errors, notes = demo.observed() if args.demo else observe_account(cfg, args)
    out.file.write(draft(seen, errors, notes))
    return INCOMPLETE if errors or (notes and not args.demo) else OK


def main() -> None:
    p = parser()
    args = p.parse_args()
    if args.json and args.what in ("history", "why", "learn"):
        p.error("--json works with scan and guard only")
    if args.show_ids and args.what != "guard":
        p.error("--show-ids only goes with guard")
    if args.day and args.what != "why":
        p.error("a date only goes with why")
    if args.day and args.day > datetime.now(UTC).date():
        p.error("that day has not happened yet")
    if args.example_config:
        print(config.example(), end="")
        return
    if args.tui:
        if args.json or args.what != "all":
            p.error("--tui cannot be combined with --json, scan, history, why, learn or guard")
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            p.error("--tui needs an interactive terminal")
    out, err = Console(highlight=False), Console(stderr=True, highlight=False)
    try:
        if args.tui:
            from .tui import run_tui  # slow to import, and only needed here

            code = run_tui(args)
        else:
            code = run(args, out, err)
    except (*AWS_ERRORS, config.ConfigError) as e:
        # A scheduler's log is often shared, and what AWS says can name the account.
        quiet = args.what == "guard" and not isinstance(e, config.ConfigError)
        reason = brief(e) if quiet else explain(e)
        err.print(f"Cannot run: {reason}", style="bold red", markup=False)
        code = FATAL
    except KeyboardInterrupt:
        code = 130
    sys.exit(code)
