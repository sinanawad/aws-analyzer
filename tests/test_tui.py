import asyncio

import pytest
from botocore.exceptions import NoCredentialsError
from textual.widgets import DataTable, Static

from aws_analyzer import cli, tui
from aws_analyzer.config import Config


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
                 "integration-test", "more than usual", "Top services",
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
