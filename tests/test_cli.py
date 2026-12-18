import io
import json
from datetime import UTC, datetime

import pytest
from rich.console import Console

from aws_analyzer import cli, config, demo
from aws_analyzer.checks import Result
from aws_analyzer.gather import Outcome
from aws_analyzer.models import MEDIUM, Finding, RegionData, ScanError, Volume
from aws_analyzer.report import Report


def run(*argv, width=80):
    out = io.StringIO()
    args = cli.parser().parse_args([*argv])
    code = cli.run(args, Console(file=out, width=width), Console(file=io.StringIO()))
    return code, out.getvalue()


@pytest.fixture(autouse=True)
def no_user_config(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))


def test_demo_report_keeps_commands_on_one_line():
    code, text = run("--demo")
    assert code == 0
    assert "made-up data" in text
    cmd = "aws ec2 wait instance-terminated --region eu-west-1 --instance-ids i-0demo0000000000a1"
    assert cmd in text.splitlines()


def test_demo_json():
    code, text = run("scan", "--demo", "--json")
    data = json.loads(text)
    assert code == 0 and data["complete"]
    assert len(data["findings"]) == 12


def test_partial_scan_never_looks_clean(monkeypatch):
    errors = [ScanError("eu-west-1", "volumes", "AccessDenied: no")]
    monkeypatch.setattr(demo, "regions", lambda now: [RegionData("eu-west-1")])
    monkeypatch.setattr(demo.DemoPrices, "errors", errors)
    code, text = run("scan", "--demo")
    assert code == cli.INCOMPLETE
    assert "No likely waste found" not in text
    assert "Incomplete scan" in text and "AccessDenied" in text


def test_hostile_names_are_harmless():
    out = io.StringIO()
    v = Volume("vol-1", "r", name="[red]x[/nope]\x1b[2J\nfake line")
    report = Report(Console(file=out, width=100))
    result = Result([Finding(MEDIUM, "Unattached volume", v, ["e"])], [], {})
    report.scan(Outcome("1", datetime.now(UTC), ["r"], [], result))
    assert "\x1b" not in out.getvalue()
    assert "[red]x[/nope][2Jfake line" in out.getvalue()


def test_config_reads_rules(tmp_path):
    path = tmp_path / "c.yaml"
    path.write_text("""
max_age_hours: 48
machines:
  - {name: CI, match: "*ci*", disposable: true}
keep:
  - vol-1
  - {match: ["a", "b"], reason: shared}
""")
    cfg = config.load(path)
    assert cfg.max_age_hours == 48
    assert cfg.machines == [config.MachineRule("CI", ["*ci*"], disposable=True)]
    assert [k.match for k in cfg.keep] == [["vol-1"], ["a", "b"]]
    assert config.load() == config.Config()


@pytest.mark.parametrize(
    "bad",
    [
        "max_age: 1",
        "max_age_hours: x",
        "max_age_hours: true",
        "regions: us-east-1",
        "metric_days: 0",
        "command_after_hours: 24",
        "idle_after_hours: 9999",
        "machines: {name: x}",
        "machines: [{name: x}]",
        "machines: [{match: x}]",
        "machines: [{name: x, match: [1]}]",
        "machines: [{name: x, match: y, disposable: maybe}]",
        "keep: [{match: x, why: y}]",
        "keep: [*x]",
        "- a list",
    ],
)
def test_config_rejects_mistakes(tmp_path, bad):
    path = tmp_path / "c.yaml"
    path.write_text(bad)
    with pytest.raises(config.ConfigError):
        config.load(path)


def test_example_config_is_valid_and_shows_the_defaults(tmp_path):
    path = tmp_path / "c.yaml"
    path.write_text(config.example())
    assert config.load(path) == config.Config()
    path.write_text(
        config.example()
        .replace("machines: []", "machines:")
        .replace("keep: []", "keep:")
        .replace("\n#  ", "\n  ")
        .replace("\n# profile", "\nprofile")
        .replace("\n# regions", "\nregions")
    )
    cfg = config.load(path)
    assert len(cfg.machines) == 2 and len(cfg.keep) == 2 and len(cfg.regions) == 2


def test_profile_order(monkeypatch):
    cfg = config.Config(profile="file")
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    assert (cfg.scan_profile("flag"), cfg.scan_profile(None)) == ("flag", "file")
    monkeypatch.setenv("AWS_PROFILE", "env")
    assert (cfg.scan_profile("flag"), cfg.scan_profile(None)) == ("flag", None)


def test_demo_never_shows_real_settings(tmp_path):
    path = tmp_path / "c.yaml"
    path.write_text('keep: [{match: "build-*", reason: SECRET}]')
    _, text = run("scan", "--demo", "--config", str(path))
    assert "build-agent-17" in text and "SECRET" not in text


def test_months_cover_demo():
    assert len(demo.history(datetime.now(UTC)).visible()) == 38


def test_command_profile_is_added_at_the_end():
    _, text = run("scan", "--demo", "--command-profile", "admin")
    commands = [x for x in text.splitlines() if x.startswith("aws ")]
    assert commands and all(x.endswith(" --profile admin") for x in commands)


def test_tui_needs_a_terminal(monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["aws-analyzer", "--tui", "--demo"])
    with pytest.raises(SystemExit):
        cli.main()
    assert "interactive terminal" in capsys.readouterr().err


@pytest.mark.parametrize(
    "bad", [["why", "soon"], ["scan", "2026-01-01"], ["why", "2999-01-01"], ["why", "--json"]]
)
def test_bad_dates_are_refused(monkeypatch, bad):
    monkeypatch.setattr("sys.argv", ["aws-analyzer", *bad])
    with pytest.raises(SystemExit) as e:
        cli.main()
    assert e.value.code == 2


def test_demo_explains_a_spike():
    code, text = run("why", "--demo")
    assert code == 0
    assert "build-server" in text and "24 not seen ending" in text


def test_version(capsys):
    with pytest.raises(SystemExit) as e:
        cli.parser().parse_args(["--version"])
    assert e.value.code == 0
    assert capsys.readouterr().out.startswith("aws-analyzer 0.")
