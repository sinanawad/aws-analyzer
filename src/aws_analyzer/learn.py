"""Studies the instances in an account and drafts rules for them.

Machines started by the same tool carry the same tag keys, even when their names are random.
How long each kind lives comes from a day of CloudTrail launches and terminations when that can
be read, and from instances that ended recently, which AWS keeps listing for about an hour.
"""

from __future__ import annotations

import argparse
import json
import math
import re
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from boto3.session import Session

from .checks import span
from .collect import AWS_ERRORS, Aws, enabled_regions, explain, stopped_since, tags_of
from .config import Config, matches
from .models import Resource, ScanError
from .trail import ended_at, events, items, when

ENOUGH = 3  # instances before something counts as a kind of machine
ENOUGH_ENDED = 10  # ended instances before calling a kind disposable
SHORT_LIFE = 24
LONG_LIFE = 30 * 24
REGION = (
    r"(?<![a-z0-9])(?:us|eu|ap|sa|ca|af|me|il|mx|cn)(?:-gov)?"
    r"-(?:north|south|east|west|central)+-\d(?!\d)"
)
TELLING = re.compile(r"app|role|service|component|type|template|created.?by|managed.?by", re.I)
WORDY = re.compile(r"[^\W\d_]{3}")
EMPTY_VALUES = {"", "true", "false", "yes", "no", "0", "1"}
TRAIL_HOURS = 24


@dataclass
class Seen:
    id: str
    region: str
    name: str
    tags: dict[str, str]
    hours: float  # how long it lived, or has lived so far
    ended: bool
    running: bool = True


@dataclass
class Kind:
    pattern: str
    members: list[Seen]

    @property
    def lives(self) -> list[float]:
        return sorted(s.hours for s in self.members if s.ended)

    @property
    def typical(self) -> float | None:
        """Nine in ten ended within this many hours. The rest may be leftovers."""
        return self.lives[math.ceil(len(self.lives) * 0.9) - 1] if self.lives else None

    @property
    def mixed(self) -> list[Seen]:
        """Living members so far past the usual life that this is probably not one kind."""
        if not self.lives:
            return []
        old = [s for s in self.members if not s.ended and s.hours > max(24, self.typical * 10)]
        return old if len(old) >= max(ENOUGH, len(self.members) // 10) else []

    @property
    def short_lived(self) -> bool:
        return not self.mixed and len(self.lives) >= ENOUGH_ENDED and self.typical <= SHORT_LIFE / 2

    @property
    def limit(self) -> int | None:
        """Generous: several times the usual life, and never under 12 hours."""
        if not self.short_lived:
            return None
        return next(h for h in (12, 24, 48) if h >= min(self.typical * 4, 48))

    @property
    def overdue(self) -> list[Seen]:
        return [s for s in self.members if not s.ended and self.limit and s.hours > self.limit]


def name_pattern(name: str) -> str:
    """The fixed part of a name: 'web-3f9a1c-2' -> 'web-*', 'cache.eu-west-1.x' -> 'cache.*.x'."""
    text = re.sub(REGION, "*", name.replace("*", "?"))
    parts = re.split(r"([-_.])", text)
    parts = [
        "*" if re.fullmatch(r"\d+|(?=.*\d)[0-9a-f]{5,}|(?=.*\d)(?=.*[a-z])[0-9a-z]{10,}", p) else p
        for p in parts
    ]
    text = re.sub(r"\*(?:[-_.]\*)+", "*", "".join(parts))
    return re.sub(r"[\[\]?]", "?", text)


def _cohesion(members: list[Seen]) -> float:
    """1 when all members carry the same tag keys, near 0 when the key is just a common label."""
    keys = [set(s.tags) - {"Name"} for s in members]
    return len(set.intersection(*keys)) / (sum(map(len, keys)) / len(keys))


def _just_a_label(key: str, members: list[Seen]) -> bool:
    """Tags such as a cost centre are on every machine, and say nothing about what one is."""
    if TELLING.search(key):
        return False
    shapes = Counter(name_pattern(s.name) for s in members if s.name)
    kinds = [n for n in shapes.values() if n >= ENOUGH]
    named = len(kinds) > 1 and sum(kinds) >= 0.8 * len(members)
    return named or bool(Kind(key, members).mixed)


def _tag_pattern(key: str, members: list[Seen]) -> str:
    values = {s.tags[key] for s in members}
    value = values.pop() if len(values) == 1 else "*"
    text = f"{key}={value}" if len(value) <= 60 else f"{key}=*"
    return re.sub(r"[\[\]?]", "?", text)


def _clarity(key: str, members: list[Seen]) -> tuple[bool, bool, int]:
    """Among equally good tags, prefer one whose key says what the machine is."""
    values = {s.tags[key] for s in members}
    constant = len(values) == 1 and not values & EMPTY_VALUES
    flag = values <= EMPTY_VALUES
    return bool(TELLING.search(key)) and not flag, constant, -len(key)


def _named(s: Seen) -> Resource:
    return Resource(s.id, s.region, s.name)


def find_kinds(seen: list[Seen]) -> tuple[list[Kind], list[Seen]]:
    """Repeatedly take the tag key or name pattern that explains the most remaining instances."""
    left, kinds = list(seen), []
    labels = set()
    for key in {k for s in seen for k in s.tags}:
        if _just_a_label(key, [s for s in seen if key in s.tags]):
            labels.add(key)
    while True:
        options: list[tuple[float, bool, tuple, str, list[Seen]]] = []
        for key in {k for s in left for k in s.tags if k != "Name" and not k.startswith("aws:")}:
            members = [s for s in left if key in s.tags]
            if len(members) >= ENOUGH and key not in labels:
                score = round(len(members) * _cohesion(members), 3)
                options.append((score, False, _clarity(key, members), key, members))
        shapes = Counter(name_pattern(s.name) for s in left if s.name)
        for shape, count in shapes.items():
            if count >= ENOUGH and WORDY.search(shape):
                members = [s for s in left if s.name and name_pattern(s.name) == shape]
                # On a tie the name wins: people recognise names.
                options.append((count, True, (), shape, members))
        if not options:
            return sorted(kinds, key=lambda k: -len(k.members)), left
        _, is_name, _, found, members = max(options, key=lambda o: o[:4])
        kinds.append(Kind(found if is_name else _tag_pattern(found, members), members))
        if is_name:  # also take names whose random part did not look random, like app-facade-0
            members += [s for s in left if s not in members and matches([found], _named(s))]
        taken = {s.id for s in members}
        left = [s for s in left if s.id not in taken]


def title(kind: Kind) -> str:
    """What the names have in common, or else what the tag says."""
    names = [re.findall(r"[A-Za-z]+", s.name) for s in kind.members if s.name]
    shared = []
    for words in zip(*names, strict=False):
        if len(set(words)) > 1:
            break
        shared.append(words[0])
    if len(names) == len(kind.members) and len("".join(shared)) >= 4:
        return " ".join(shared[:4]).capitalize()
    key, _, value = kind.pattern.partition("=")
    text = value if value and value != "*" and value not in EMPTY_VALUES else key
    words = re.findall(r"[A-Za-z0-9]+", text)
    return " ".join(words[-3:]).capitalize() or kind.pattern


def quoted(text: str) -> str:
    """A double-quoted YAML text. JSON writes emoji in a way that YAML reads differently."""
    return re.sub(
        r"(?:\\ud[89ab][0-9a-f]{2}\\ud[c-f][0-9a-f]{2})",
        lambda m: f"\\U{ord(json.loads(chr(34) + m[0] + chr(34))):08x}",
        json.dumps(text),
    )


def _comment(text: str) -> str:
    return "  # " + re.sub(r"[^\x20-\x7e]", "?", text)


def draft(seen: list[Seen], errors: list[ScanError], notes: list[str] | None = None) -> str:
    """A settings file to review. Quoting uses JSON strings, which are also valid YAML."""
    kinds, left = find_kinds(seen)
    out = [
        "# Drafted by `aws-analyzer learn`. These are guesses: check them, then save as",
        "# ~/.config/aws-analyzer/config.yaml",
        "# Keep it private: it names real resources.",
        f"# Based on {len(seen)} instances, including ones that have ended.",
    ]
    out += [f"# {_comment(n)[4:]}" for n in notes or []]
    out += [f"# NOT READ: {e.region}: {_comment(e.reason)[4:]}" for e in errors]
    where = sorted({s.region for s in seen})
    if where:
        out += ["", f"# Instances were seen in: {', '.join(where)}", "# regions: []"]
    out += ["", "machines:" if kinds else "machines: []"]
    for k in kinds:
        live = [s for s in k.members if not s.ended]
        facts = f"{len(k.members)} seen, {len(live)} still here"
        if k.lives:
            facts += f". Of {len(k.lives)} seen ending, 9 in 10 lasted under {span(k.typical)}"
        out.append(_comment(facts))
        names = sorted({s.name for s in k.members if s.name})[:3]
        if names:
            out.append(_comment(f"For example: {', '.join(names)}"))
        if k.mixed:
            oldest = max(s.hours for s in k.mixed)
            out.append(_comment(f"MIXED: {len(k.mixed)} are still here, up to {span(oldest)} old."))
            out.append(_comment("Probably not one kind of machine, so no limits are suggested."))
        if k.overdue:
            oldest = sorted(k.overdue, key=lambda s: -s.hours)
            who = ", ".join(f"{s.name or s.id} ({span(s.hours)})" for s in oldest[:5])
            out.append(_comment(f"LOOK: {len(oldest)} still here after that: {who}"))
            out.append(_comment("Leftovers, or something this rule should not cover?"))
        out.append(f"  - name: {quoted(title(k))}")
        out.append(f"    match: [{quoted(k.pattern)}]")
        if k.short_lived:
            out.append(f"    max_age_hours: {k.limit}")
            out.append(f"    usual_hours: {math.ceil(max(k.typical, 0.1) * 10) / 10}")
            out.append("    disposable: false  # true allows terminate commands: is nothing lost?")
    old = sorted((s for s in left if not s.ended and s.hours > LONG_LIFE), key=lambda s: -s.hours)
    groups: dict[str, list[Seen]] = {}
    for s in old:
        pattern = name_pattern(s.name)
        # A pattern with hardly any letters, such as "*", would hide everything.
        groups.setdefault(pattern if WORDY.search(pattern) else s.id, []).append(s)
    out += ["", "# Long-lived machines. Remove the # from the ones you want to keep.", "keep: []"]
    for pattern, members in groups.items():
        ages = f"{len(members)} here, up to {span(members[0].hours)} old"
        out.append(f"#  - match: {quoted(pattern)}")
        out.append(f"#    reason: {quoted(ages)}")
    return "\n".join(out) + "\n"


def observe(aws: Aws, region: str, now: datetime) -> list[Seen]:
    seen = []
    for r in aws.pages("ec2", region, "describe_instances", "Reservations"):
        for i in r["Instances"]:
            state, tags = i["State"]["Name"], tags_of(i)
            ended = state in ("terminated", "shutting-down")
            end = stopped_since(i.get("StateTransitionReason", "")) if ended else now
            if end is None:
                continue
            first = [
                n["Attachment"]["AttachTime"]
                for n in i.get("NetworkInterfaces", [])
                if n.get("Attachment", {}).get("DeviceIndex") == 0
            ]
            hours = (end - min([i["LaunchTime"], *first])).total_seconds() / 3600
            # One stopped long before it was terminated says nothing about normal lifetimes.
            if ended and (now - end).total_seconds() > 6 * 3600:
                continue
            seen.append(
                Seen(
                    i["InstanceId"], region, tags.get("Name", ""), tags, max(hours, 0), ended,
                    state == "running",
                )
            )  # fmt: skip
    return seen


def from_trail(launches: list[dict], ends: list[dict], region: str) -> list[Seen]:
    """Instances launched and terminated within the events given."""
    ended = ended_at(ends)
    seen = []
    for e in launches:
        tags = {
            t["key"]: t.get("value") or ""
            for spec in items(e, "requestParameters", "tagSpecificationSet")
            if spec.get("resourceType") == "instance"
            for t in spec.get("tags", [])
        }
        for i in items(e, "responseElements", "instancesSet"):
            end = ended.get(i["instanceId"])
            if end:
                hours = (end - when(e)).total_seconds() / 3600
                name = tags.get("Name", "")
                seen.append(Seen(i["instanceId"], region, name, tags, max(hours, 0), True))
    return seen


def observe_account(
    cfg: Config, args: argparse.Namespace
) -> tuple[list[Seen], list[ScanError], list[str]]:
    session = Session(profile_name=cfg.scan_profile(args.profile))
    aws = Aws(session)
    regions = args.region or cfg.regions
    regions = regions or enabled_regions(aws, session.region_name or "us-east-1")
    now = datetime.now(UTC)
    errors: list[ScanError] = []
    notes: list[str] = []

    def one(region: str) -> list[Seen]:
        try:
            seen = observe(aws, region, now)
        except AWS_ERRORS as e:
            errors.append(ScanError(region, "instances", explain(e)))
            return []
        if not seen:
            return []
        try:
            start = now - timedelta(hours=TRAIL_HOURS)
            launches, all_launches = events(aws, region, "RunInstances", start)
            ends, all_ends = events(aws, region, "TerminateInstances", start)
        except AWS_ERRORS as e:
            notes.append(f"{region}: no launch history, so lifetimes are a guess. {explain(e)}")
            return seen
        if not (all_launches and all_ends):
            notes.append(f"{region}: too many launches to read a full day, so this is a sample.")
        # The live listing has every tag; the trail has only those set at launch.
        listed = {s.id for s in seen}
        return seen + [s for s in from_trail(launches, ends, region) if s.id not in listed]

    with ThreadPoolExecutor(min(8, len(regions))) as pool:
        return [s for found in pool.map(one, regions) for s in found], errors, notes
