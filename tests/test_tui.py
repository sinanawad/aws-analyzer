import asyncio
import io
from datetime import UTC, datetime

import pytest
from botocore.exceptions import NoCredentialsError
from rich.console import Console
from textual.widgets import DataTable, Static

from aws_analyzer import cli, tui
from aws_analyzer.checks import Result
from aws_analyzer.config import Config
from aws_analyzer.gather import Outcome


def app(*argv, profiles=(), **settings):
    args = cli.parser().parse_args(["--tui", *argv])
    return tui.AnalyzerApp(args, Config(command_profile="admin", **settings), list(profiles))


def body(a):
    return str(a.screen.query_one("#body", Static).render())


async def start(a, pilot):
    await pilot.pause()
    a.screen.query_one("#start").press()
    for _ in range(100):
        await pilot.pause(0.02)
        if not isinstance(a.screen, tui.ScanScreen):
            break
    await pilot.pause()


@pytest.mark.parametrize("size", [(80, 24), (140, 45)])
def test_walkthrough_of_every_step(size):
    async def go():
        a = app("--demo")
        async with a.run_test(size=size) as pilot:
            await start(a, pilot)
            assert isinstance(a.screen, tui.GuideScreen)
            seen = [body(a)]
            for _ in tui.STEPS[1:]:
                await pilot.press("n")
                await pilot.pause()
                seen.append(body(a))
            for text, expected in zip(
                seen,
                ["made-up data", "build-agent-17", "web-production", "peak 900 IOPS",
                 "integration-test", "ALERT: 2 limits reached", "more than usual",
                 "Top services",
                 "Every check finished", "makes an hour busy"],
                strict=True,
            ):  # fmt: skip
                assert expected in text
            await pilot.press("n")
            assert a.screen.step == len(tui.STEPS) - 1

    asyncio.run(go())


def test_copy_gives_the_selected_commands():
    async def go():
        a = app("--demo")
        async with a.run_test(size=(120, 40)) as pilot:
            await start(a, pilot)
            await pilot.press("c")  # not on the waste step yet
            assert a.clipboard == ""
            await pilot.press("n", "enter")
            assert isinstance(a.focused, DataTable)
            await pilot.press("c")
            first = a.clipboard
            assert first.startswith("aws ec2 terminate-instances")
            assert all(x.endswith("--profile admin") for x in first.splitlines())
            await pilot.press("down", "c")
            assert a.clipboard != first
            await pilot.press("n", "n", "enter", "c")  # quiet costs have a list too
            assert a.clipboard.startswith("aws ec2 modify-volume")
            assert len(a.clipboard.splitlines()) == 1

    asyncio.run(go())


def test_failed_scan_returns_to_setup_with_the_reason(monkeypatch):
    def fail(*_, **__):
        raise NoCredentialsError

    monkeypatch.setattr(tui, "gather", fail)

    async def go():
        a = app(profiles=["work"])
        async with a.run_test() as pilot:
            await start(a, pilot)
            assert isinstance(a.screen, tui.SetupScreen)
            error = a.screen.query_one("#error", Static)
            assert "Unable to locate credentials" in str(error.render())

    asyncio.run(go())


def test_chosen_profile_and_regions_reach_the_scan(monkeypatch):
    calls = []

    def record(cfg, profile, regions, **kw):
        calls.append((profile, regions, kw["use_demo"]))
        raise NoCredentialsError

    monkeypatch.setattr(tui, "gather", record)

    async def go():
        a = app("--profile", "two", "--region", "us-east-1", profiles=["one", "two"])
        async with a.run_test() as pilot:
            await start(a, pilot)

    asyncio.run(go())
    assert calls == [("two", ["us-east-1"], False)]


def test_prefers_the_configured_profile(monkeypatch):
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    both = ["admin", "reader"]
    assert app(profiles=both, profile="reader").source == "reader"
    assert app("--profile", "admin", profiles=both, profile="reader").source == "admin"
    assert app().source == tui.DEFAULT


def lines(a):
    return str(a.screen.query_one("#lines", Static).render())


def test_worth_a_look_is_a_chooser_with_advice_and_links():
    async def go():
        a = app("--demo")
        async with a.run_test(size=(120, 40)) as pilot:
            await start(a, pilot)
            await pilot.press("o")  # not on a list yet
            assert a.clipboard == ""
            await pilot.press("n", "n", "enter")
            assert isinstance(a.focused, DataTable)
            table = a.screen.query_one(DataTable)
            assert table.row_count == 3
            seen = {}
            for _ in range(table.row_count):
                await pilot.pause()
                seen[a.screen.current().first.kind] = (body(a), lines(a))
                await pilot.press("down")
            text, copyable = seen["Unattached volume"]
            assert "test-runner-scratch" in text
            assert "under a day old" in text and "Look again tomorrow" in text
            assert "100 GB io2 with 5,000 IOPS" in text
            assert "at most $" in text and "created-by=test-runner" in text
            assert "#VolumeDetails:volumeId=vol-0demo00000000b3" in copyable
            assert "describe-volumes" in copyable and "delete-volume" not in copyable
            assert "account 000000000000" in copyable
            assert "Monitoring tab" in seen["Running instance"][0]

    asyncio.run(go())


def test_keys_copy_the_link_and_the_checks(monkeypatch):
    opened = []
    monkeypatch.setattr(tui, "can_open_browser", lambda: bool(opened))

    async def go():
        a = app("--demo")
        monkeypatch.setattr(a, "open_url", lambda url, **_: opened.append(url))
        async with a.run_test(size=(120, 40)) as pilot:
            await start(a, pilot)
            await pilot.press("n", "enter", "l")
            link = a.clipboard
            assert link.startswith("https://eu-west-1.console.aws.amazon.com/ec2/home?region=")
            await pilot.press("k")
            assert a.clipboard.startswith("aws ec2 describe-instances")
            assert "--profile" not in a.clipboard  # the demo scans with no profile
            a.copy_to_clipboard("")
            await pilot.press("o")  # no desktop here: the link is copied instead
            assert a.clipboard == link and not opened
            opened.append("ready")
            await pilot.press("o")
            assert opened[-1] == link

    asyncio.run(go())


def test_details_scroll_to_the_end_by_keyboard():
    async def go():
        a = app("--demo")
        async with a.run_test(size=(80, 24)) as pilot:
            await start(a, pilot)
            await pilot.press("n", "enter", "tab")
            scroll = a.screen.query_one("#scroll")
            assert a.focused is scroll and scroll.max_scroll_y > 0
            await pilot.press("end")
            await pilot.pause()
            assert scroll.scroll_y == scroll.max_scroll_y

    asyncio.run(go())


def test_limits_step_says_when_none_are_set():
    out = io.StringIO()
    o = Outcome("1", datetime.now(UTC), [], [], Result([], [], {}))
    tui.paint_limits(tui.Report(Console(file=out, width=100)), o)
    assert "No limits are set" in out.getvalue()


def test_names_with_brackets_do_not_break_the_list(monkeypatch):
    real = tui.gather

    def odd(*args, **kw):
        o = real(*args, **kw)
        for f in o.result.findings:
            f.resource.name = "cache [/x] [reverse]y"
        return o

    monkeypatch.setattr(tui, "gather", odd)

    async def go():
        a = app("--demo")
        async with a.run_test(size=(120, 40)) as pilot:
            await start(a, pilot)
            await pilot.press("n", "enter")
            assert isinstance(a.screen, tui.GuideScreen)
            assert "cache [/x] [reverse]y" in body(a)

    asyncio.run(go())
