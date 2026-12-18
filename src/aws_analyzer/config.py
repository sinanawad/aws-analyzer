"""Settings. Anything specific to one account belongs in a YAML file, never in the code."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from importlib.resources import files
from pathlib import Path

import yaml

from .models import Instance, Resource

SAFE_HOURS = 168  # no removal command for a machine idle or stopped for less than a week


class ConfigError(Exception):
    pass


def _xdg(var: str, default: str) -> Path:
    return Path(os.environ.get(var) or Path.home() / default) / "aws-analyzer"


def config_path() -> Path:
    return _xdg("XDG_CONFIG_HOME", ".config") / "config.yaml"


def cache_dir() -> Path:
    return _xdg("XDG_CACHE_HOME", ".cache")


def data_dir() -> Path:
    return _xdg("XDG_DATA_HOME", ".local/share")


def example() -> str:
    return files(__package__).joinpath("example.yaml").read_text()


def matched(patterns: list[str], r: Resource) -> str:
    """What a pattern matched, such as "key pair ci-key", or nothing. Globs, ignoring case."""
    texts = [("ID", r.id), ("name", r.name), ("address", getattr(r, "address", ""))]
    if isinstance(r, Instance):
        texts += [("key pair", r.key_pair), ("instance profile", r.profile)]
        texts += [("security group", g) for g in r.security_groups]
    texts += [("tag", f"{k}={v}") for k, v in r.tags.items()]
    for kind, text in texts:
        if text and any(fnmatchcase(text.lower(), p.lower()) for p in patterns):
            return f"{kind} {text}"
    return ""


def matches(patterns: list[str], r: Resource) -> bool:
    return bool(matched(patterns, r))


@dataclass
class Alert:
    """A limit for `guard`, on the machines that have been running for `after_hours` or more."""

    after_hours: float = 0
    count: int | None = None  # this many of them
    usd_per_hour: float | None = None  # or costing this much together

    def __str__(self) -> str:
        limit = f"${self.usd_per_hour:,.2f}/hour" if self.count is None else f"{self.count}"
        return f"{limit} running" + (
            f" {self.after_hours:g} hours or more" if self.after_hours else ""
        )


@dataclass
class MachineRule:
    """A kind of instance, with its own age limit."""

    name: str
    match: list[str]
    max_age_hours: float | None = None
    # Nine in ten are gone by then. Well past it, one is reported even if it is not old yet.
    usual_hours: float | None = None
    # Safe to lose: the only running instances that get a terminate command.
    disposable: bool = False
    alerts: list[Alert] = field(default_factory=list)

    @property
    def overdue_after(self) -> float | None:
        if self.usual_hours is None:
            return None
        return max(self.usual_hours * 5, self.usual_hours + 2)


@dataclass
class Keep:
    match: list[str]
    reason: str = "no reason given"


@dataclass
class Config:
    profile: str = ""
    # Added to printed commands as --profile, since the scanning profile should be read-only.
    command_profile: str = ""
    regions: list[str] = field(default_factory=list)  # empty: every enabled region
    machines: list[MachineRule] = field(default_factory=list)  # the first match wins
    keep: list[Keep] = field(default_factory=list)
    alerts: list[Alert] = field(default_factory=list)  # for every running machine together
    max_age_hours: float = 7 * 24
    idle_after_hours: float = 24
    # Print removal commands only after being idle, or stopped, for this long.
    command_after_hours: float = 7 * 24
    busy_cpu_percent: float = 10
    busy_network_mb: float = 100
    metric_days: int = 14
    large_storage_gb: float = 100
    snapshot_age_days: float = 90
    # A day is a spike when it is this far above the usual day, by both measures.
    spike_percent: float = 50
    spike_min_dollars: float = 20

    def rule_for(self, i: Instance) -> MachineRule | None:
        return next((m for m in self.machines if matches(m.match, i)), None)

    def kept(self, r: Resource) -> Keep | None:
        return next((k for k in self.keep if matches(k.match, r)), None)

    def scan_profile(self, flag: str | None) -> str | None:
        """The flag, then AWS_PROFILE (which boto3 reads itself), then this file."""
        return flag or (None if os.environ.get("AWS_PROFILE") else self.profile or None)


def _number(v) -> bool:
    return isinstance(v, int | float) and not isinstance(v, bool) and 0 <= v < float("inf")


def _texts(v) -> bool:
    return isinstance(v, list) and all(isinstance(x, str) and x for x in v)


def _build(cls, raw: object, where: str):
    """Make a dataclass from a mapping, naming exactly what is wrong if it does not fit."""
    if not isinstance(raw, dict):
        raise ConfigError(f"{where}: expected settings, got {raw!r}")
    made = {}
    for key, value in raw.items():
        spot = f"{where}: '{key}'"
        if key not in cls.__dataclass_fields__:
            raise ConfigError(f"{spot} is not a setting")
        if key in ("machines", "keep", "alerts"):
            if not isinstance(value, list):
                raise ConfigError(f"{spot} must be a list")
            kind = {"machines": MachineRule, "keep": Keep, "alerts": Alert}[key]
            # In the keep list, a bare pattern is enough.
            items = [{"match": v} if key == "keep" and isinstance(v, str) else v for v in value]
            made[key] = [
                _build(kind, v, f"{where}: {key} entry {n}") for n, v in enumerate(items, 1)
            ]
            continue
        if key == "match" and isinstance(value, str):
            value = [value]
        if key in ("match", "regions"):
            ok, want = _texts(value), "a list of texts"
        elif key == "disposable":
            ok, want = isinstance(value, bool), "true or false"
        elif key == "count":
            ok, want = (
                isinstance(value, int) and not isinstance(value, bool) and value > 0,
                ("a whole number, one or more"),
            )
        elif key == "usd_per_hour":
            ok, want = _number(value) and value > 0, "a number above zero"
        elif key in ("name", "reason", "profile", "command_profile"):
            ok, want = isinstance(value, str), "text"
        else:
            ok, want = _number(value), "a number, zero or more"
        if not ok:
            raise ConfigError(f"{spot} must be {want}")
        made[key] = value
    for key in {"match", "name"} & set(cls.__dataclass_fields__):
        if not made.get(key):
            raise ConfigError(f"{where}: '{key}' is missing")
    if cls is Alert and ("count" in made) == ("usd_per_hour" in made):
        raise ConfigError(f"{where}: give either 'count' or 'usd_per_hour'")
    return cls(**made)


def load(path: Path | None = None) -> Config:
    explicit = path is not None
    path = path or config_path()
    if not path.exists():
        if explicit:
            raise ConfigError(f"config file not found: {path}")
        return Config()
    try:
        raw = yaml.safe_load(path.read_text())
    except yaml.YAMLError as e:
        hint = "Patterns that start with * need quotes."
        raise ConfigError(f"cannot read {path}: {e}\n{hint}") from e
    except (OSError, ValueError) as e:
        raise ConfigError(f"cannot read {path}: {e}") from e
    cfg = _build(Config, raw or {}, str(path))
    if not 1 <= cfg.metric_days <= 59 or cfg.metric_days != int(cfg.metric_days):
        raise ConfigError(f"{path}: 'metric_days' must be a whole number from 1 to 59")
    if cfg.idle_after_hours > cfg.metric_days * 24:
        raise ConfigError(f"{path}: 'idle_after_hours' is longer than metric_days")
    if cfg.command_after_hours < SAFE_HOURS:
        raise ConfigError(f"{path}: 'command_after_hours' cannot be under {SAFE_HOURS}")
    return cfg
