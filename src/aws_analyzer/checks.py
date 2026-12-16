"""Decides what looks wasteful. No AWS calls happen here."""

from __future__ import annotations

import math
import shlex
from collections import Counter
from dataclasses import dataclass, replace
from datetime import datetime, timedelta

from .collect import GIB
from .config import SAFE_HOURS, Config, MachineRule, matched
from .models import (
    HIGH,
    LOW,
    MEDIUM,
    SEVERITY_ORDER,
    ElasticIp,
    Finding,
    Instance,
    RegionData,
    ScanError,
    Volume,
)
from .pricing import Prices

MB = 1_000_000
HOUR = timedelta(hours=1)
KUBERNETES_TAGS = ("kubernetes.io/", "ebs.csi.aws.com/", "CSIVolumeName")


def duration(d: timedelta) -> str:
    hours = int(d.total_seconds() // 3600)
    if hours < 1:
        return "under an hour"
    if hours < 48:
        return f"{hours} hour{'s' if hours != 1 else ''}"
    return f"{hours // 24} days"


def span(hours: float) -> str:
    if hours < 1:
        n, unit = max(round(hours * 60), 1), "minute"
    elif hours < 48:
        n, unit = round(hours), "hour"
    else:
        n, unit = round(hours / 24), "day"
    return f"{n} {unit}{'s' if n != 1 else ''}"


def command(*parts: str) -> str:
    return shlex.join(["aws", *parts])


@dataclass
class Activity:
    """`idle` is None when there is not enough data to say."""

    idle: bool | None
    text: str
    hours: float = 0  # how long it has been idle


def activity(i: Instance, cfg: Config, now: datetime) -> Activity:
    if i.samples is None:
        return Activity(None, "activity unknown: metrics could not be read")

    def busy(s) -> bool:
        return (s.cpu or 0) >= cfg.busy_cpu_percent or (
            s.network_bytes or 0
        ) >= cfg.busy_network_mb * MB

    last = max((s for s in i.samples if busy(s)), key=lambda s: s.start, default=None)
    if last and now - (last.start + HOUR) < timedelta(hours=cfg.idle_after_hours):
        return Activity(False, f"busy within the last {duration(now - last.start)}")

    since = now - timedelta(hours=cfg.idle_after_hours)
    known = [s for s in i.samples if s.cpu is not None and s.network_bytes is not None]
    recent = [s for s in known if s.start >= since]
    if not recent or len(recent) < 0.75 * cfg.idle_after_hours:
        return Activity(None, "activity unknown: not enough recent metrics")

    cpu = sum(s.cpu for s in recent) / len(recent)
    # Hours without figures are not idle hours: it may have been stopped. Count back to a gap.
    run = known[-1].start
    for s in reversed(known):
        if run - s.start > 2 * HOUR:
            break
        run = s.start
    if i.created:
        run = max(run, i.created)
    quiet = now - max(last.start + HOUR, run) if last else now - run
    text = f"idle {duration(quiet)}"
    if not last:
        if i.created and i.created < known[0].start - HOUR:
            text = text.replace(" days", "+ days")
    hours = quiet.total_seconds() / 3600
    return Activity(True, f"{text}, recent CPU {cpu:.1f}%", hours)


class Checker:
    def __init__(self, data: RegionData, cfg: Config, prices: Prices, now: datetime):
        self.data, self.cfg, self.prices, self.now = data, cfg, prices, now
        self.region = data.region
        self.volumes = {v.id: v for v in data.volumes or []}
        self.errors: list[ScanError] = []
        self.safe_hours = max(SAFE_HOURS, cfg.command_after_hours)

    def run(self) -> list[Finding]:
        return [
            *self.instances(),
            *self.unattached_volumes(),
            *self.elastic_ips(),
            *self.load_balancers(),
            *self.nat_gateways(),
            *self.databases(),
            *self.snapshots(),
            *self.images(),
            *self.disk_speed(),
            *self.nat_traffic(),
            *self.log_groups(),
        ]

    def age(self, r) -> timedelta:
        return self.now - r.created if r.created else timedelta(0)

    def ec2(self, action: str, *args: str) -> str:
        return command("ec2", action, "--region", self.region, *args)

    def describe(self, v: Volume) -> str:
        return f"{v.id} · {v.size_gb:,} GB {v.type}"

    def release(self, ip: ElasticIp) -> str:
        flag = "--allocation-id" if ip.id.startswith("eipalloc-") else "--public-ip"
        return self.ec2("release-address", flag, ip.id)

    # --- instances -----------------------------------------------------------

    def instances(self) -> list[Finding]:
        found = []
        for i in self.data.instances or []:
            if i.state == "running":
                found.append(self._running(i))
            elif i.state in ("stopped", "stopping") and i.disks:
                found.append(self._stopped(i))
        return [f for f in found if f]

    def _running(self, i: Instance) -> Finding | None:
        rule = self.cfg.rule_for(i)
        limit = self.cfg.max_age_hours
        if rule and rule.max_age_hours is not None:
            limit = rule.max_age_hours
        age = self.age(i).total_seconds() / 3600
        overdue = bool(rule and rule.overdue_after is not None and age >= rule.overdue_after)
        if age < limit and not overdue:
            return None
        act = activity(i, self.cfg, self.now)
        if overdue and not act.idle:
            return self._overdue(i, rule, age)
        severity, note = LOW, ""
        long_idle = bool(act.idle) and act.hours >= self.safe_hours
        removable = long_idle and bool(rule and rule.disposable)
        if removable:
            severity = HIGH
        elif long_idle:
            severity = MEDIUM
            note = (
                "No rule marks it as disposable, so no removal command. Caches, bastions and "
                "VPNs are quiet too: ask its owner."
            )
        elif act.idle:
            severity = MEDIUM
            note = "Quiet only recently, so no removal command yet. Check whether it is still used."
        evidence = [f"launched {duration(self.age(i))} ago", act.text]
        if rule:
            evidence.append(f"matches '{rule.name}'")
        return self._instance_finding(severity, "Running instance", i, evidence, removable, note)

    def _overdue(self, i: Instance, rule: MachineRule, age: float) -> Finding:
        """Too young, or busy too recently, for the usual idle check to have an opinion."""
        cfg, samples = self.cfg, [s for s in i.samples or [] if s.cpu is not None]
        busy = [
            s
            for s in samples
            if s.cpu >= cfg.busy_cpu_percent or (s.network_bytes or 0) >= cfg.busy_network_mb * MB
        ]
        severity, doing = LOW, "activity unknown"
        if samples:
            since = busy[-1].start + HOUR if busy else samples[0].start
            since = max(since, i.created) if i.created else since
            quiet = (self.now - since).total_seconds() / 3600
            fresh = self.now - samples[-1].start < 3 * HOUR
            if quiet >= 2 and fresh:
                severity, doing = MEDIUM, f"quiet for the last {span(quiet)}"
            elif fresh:
                doing = "still busy"
        usual = f"9 in 10 '{rule.name}' machines are gone within {span(rule.usual_hours)}"
        finding = self._instance_finding(
            severity, "Outlived its kind", i, [usual], False,
            "Check why it was not cleaned up. Its job may have failed or never started.",
        )  # fmt: skip
        finding.varies = [f"up for {span(age)}", doing, *finding.varies]
        return finding

    def _stopped(self, i: Instance) -> Finding:
        size = sum(self.volumes[d].size_gb for d in i.disks if d in self.volumes)
        severity = HIGH if size >= self.cfg.large_storage_gb else MEDIUM
        removable, note = False, ""
        if i.stopped_since:
            stopped = self.now - i.stopped_since
            when = f"stopped for {duration(stopped)}"
            removable = stopped >= timedelta(hours=self.safe_hours)
            if not removable:
                severity = LOW
        else:
            when = "stopped, date unknown"
            note = "AWS did not say when it stopped, so no removal command is shown."
        evidence = [when, f"launched {duration(self.age(i))} ago", "disks still bill"]
        rule = self.cfg.rule_for(i)
        if rule:
            evidence.append(f"matches '{rule.name}'")
        return self._instance_finding(severity, "Stopped instance", i, evidence, removable, note)

    def _instance_finding(
        self, severity, kind, i: Instance, evidence, removable: bool, note: str
    ) -> Finding:
        disks = [self.volumes.get(d) for d in i.disks]
        eips = [ip for ip in self.data.ips or [] if ip.instance_id == i.id]
        costs = [self.prices.volume(v) if v else None for v in disks]
        if i.state == "running":
            costs.append(self.prices.instance(i))
            # Counts automatic public addresses too, which bill only while running.
            ip_count = i.public_ips
        else:
            ip_count = len(eips)
            if self.data.ips is None:
                costs.append(None)
        if ip_count:
            price = self.prices.public_ip(i.region, idle=i.state != "running")
            costs.append(None if price is None else price * ip_count)
        known = [c for c in costs if c is not None]

        survivors = [d for d, deleted in i.disks.items() if not deleted]
        details = []
        for d in i.disks:
            text = self.describe(self.volumes[d]) if d in self.volumes else f"{d} · size unknown"
            details.append(text + (" · SURVIVES termination" if d in survivors else ""))
        details += [f"Elastic IP {ip.address}" for ip in eips]

        finding = Finding(
            severity,
            kind,
            i,
            evidence,
            monthly_cost=sum(known) if known else None,
            partial_cost=len(known) < len(costs),
            details=details,
            note=note,
        )
        rule = self.cfg.rule_for(i)
        by = matched(rule.match, i) if rule else ""
        if by and by != f"name {i.name}":
            finding.varies.append(f"matched by {by}")
        if i.managed_by:
            finding.note = (
                f"Belongs to {i.managed_by}, which may replace it. Reduce or remove that instead."
            )
            return finding
        if not removable:
            return finding
        if i.spot:
            finding.note = f"{note} If its Spot request is persistent, cancel that first.".strip()
        finding.commands.append(self.ec2("terminate-instances", "--instance-ids", i.id))
        rule = self.cfg.rule_for(i)
        clear_disks = bool(survivors and rule and rule.disposable)
        if clear_disks or eips:
            wait = ("ec2", "wait", "instance-terminated", "--region", self.region)
            finding.commands.append(command(*wait, "--instance-ids", i.id))
        if clear_disks:
            finding.commands += [self.ec2("delete-volume", "--volume-id", d) for d in survivors]
        elif survivors:
            finding.note = (
                f"{finding.note} {', '.join(survivors)} was set to outlive this machine, so it "
                "stays and keeps billing. Delete it yourself if nothing needs it."
            ).strip()
        finding.commands += [self.release(ip) for ip in eips]
        return finding

    # --- storage and addresses -----------------------------------------------

    def unattached_volumes(self) -> list[Finding]:
        found = []
        for v in self.data.volumes or []:
            if v.state != "available":
                continue
            if self.age(v) < timedelta(hours=24):
                severity = LOW
            else:
                severity = HIGH if v.size_gb >= self.cfg.large_storage_gb else MEDIUM
            kubernetes = any(k.startswith(KUBERNETES_TAGS) for k in v.tags)
            found.append(
                Finding(
                    severity,
                    "Unattached volume",
                    v,
                    [f"{v.size_gb:,} GB {v.type}", f"created {duration(self.age(v))} ago"],
                    self.prices.volume(v),
                    commands=[]
                    if severity == LOW or kubernetes
                    else [self.ec2("delete-volume", "--volume-id", v.id)],
                    note="Created by Kubernetes, which may still need it. Check there first."
                    if kubernetes
                    else "",
                )
            )
        return found

    def elastic_ips(self) -> list[Finding]:
        return [
            Finding(
                MEDIUM,
                "Unused Elastic IP",
                ip,
                [ip.address, "not attached to anything"],
                self.prices.public_ip(ip.region, idle=True),
                commands=[self.release(ip)],
                note="A released address cannot normally be recovered.",
            )
            for ip in self.data.ips or []
            if not ip.associated
        ]

    def snapshots(self) -> list[Finding]:
        if not self.data.snapshots:
            return []
        if self.data.images is None:
            self.skipped("unused snapshots", "images could not be read")
            return []
        used = {s for image in self.data.images for s in image.snapshot_ids}
        return [
            Finding(
                LOW,
                "Old snapshot",
                s,
                [f"{s.size_gb:,.0f} GB", f"taken {duration(self.age(s))} ago", "no image uses it"],
                self.prices.snapshot(s),
                upper_bound=True,
            )
            for s in self.data.snapshots
            if s.id not in used and self.age(s) >= timedelta(days=self.cfg.snapshot_age_days)
        ]

    def images(self) -> list[Finding]:
        if not self.data.images:
            return []
        if self.data.instances is None:
            self.skipped("unused images", "instances could not be read")
            return []
        used = {i.image_id for i in self.data.instances}
        snapshots = {s.id: s for s in self.data.snapshots or []}
        found = []
        for image in self.data.images:
            old = self.age(image) >= timedelta(days=self.cfg.snapshot_age_days)
            if image.id in used or not old:
                continue
            costs = [
                self.prices.snapshot(snapshots[s]) if s in snapshots else None
                for s in image.snapshot_ids
            ]
            known = [c for c in costs if c is not None]
            found.append(
                Finding(
                    LOW,
                    "Unused image",
                    image,
                    [f"created {duration(self.age(image))} ago", "no current instance uses it"],
                    sum(known) if known else None,
                    partial_cost=len(known) < len(costs),
                    upper_bound=True,
                    note="Launch templates, build systems or other accounts may still use it.",
                )
            )
        return found

    # --- in use, but costing more than it needs to ---------------------------

    def disk_speed(self) -> list[Finding]:
        found = []
        for v in self.data.volumes or []:
            if v.peak_iops is None or v.peak_mib is None or v.multi_attach:
                continue
            # Half as much again as the busiest five minutes, and at least what gp3 includes.
            iops = max(3000, math.ceil(v.peak_iops * 1.5 / 100) * 100)
            speed = max(125, math.ceil(v.peak_mib * 1.5 / 25) * 25)
            iops = max(iops, speed * 4)  # the most throughput gp3 allows for its IOPS
            too_fast = iops > min(16000, max(3000, 500 * v.size_gb)) or speed > 1000
            if too_fast or v.size_gb > 16384:  # more than gp3 offers
                continue
            now = self.prices.volume(v)
            then = self.prices.volume(replace(v, type="gp3", iops=iops, throughput=speed))
            if now is None or then is None or now - then < max(5, now * 0.2):
                continue
            settled = v.watched_hours >= 72
            have = f"{v.type} with {v.iops:,} IOPS"
            enough = f"gp3 with {iops:,} IOPS and {speed} MiB/s would do"
            args = ["--volume-id", v.id, "--volume-type", "gp3"]
            args += ["--iops", str(iops), "--throughput", str(speed)]
            found.append(
                Finding(
                    LOW,
                    "Disk faster than it needs",
                    v,
                    [f"{v.size_gb:,} GB {have}", enough],
                    # A month of savings means nothing for a disk that may live for minutes.
                    now - then if settled else None,
                    saving=True,
                    quiet=True,
                    commands=[self.ec2("modify-volume", *args)] if settled else [],
                    varies=[
                        f"peak {v.peak_iops:,.0f} IOPS and {v.peak_mib:,.0f} MiB/s "
                        f"over {span(v.watched_hours)}"
                    ],
                    note=f"Based on five-minute averages over {span(v.watched_hours)}, so short "
                    "bursts and monthly peaks are missed. gp3 can respond more slowly and is less "
                    "durable than io2. After a change, AWS refuses another for about 6 hours."
                    if settled
                    else "Watched for under 3 days, so no command or monthly figure. If its "
                    "machine comes and goes, change the disk type in its launch settings.",
                )
            )
        return found

    def nat_traffic(self) -> list[Finding]:
        found = []
        for n in self.data.nat_gateways or []:
            if not n.processed or self.data.endpoints is None:
                continue
            have = {service for vpc, service in self.data.endpoints if vpc == n.vpc}
            missing = [x for x in ("s3", "dynamodb") if x not in have]
            watched = min(self.age(n), self.window) / timedelta(days=1)
            price = self.prices.nat_traffic(n.region)
            if "s3" not in missing or price is None or watched < 1:
                continue
            gb = n.processed / GIB / watched * 30
            if gb * price < 5:
                continue
            names = " or ".join({"s3": "S3", "dynamodb": "DynamoDB"}[x] for x in missing)
            found.append(
                Finding(
                    LOW,
                    "NAT traffic without a free shortcut",
                    n,
                    [f"about {gb:,.0f} GB a month", f"{n.vpc} has no {names} gateway endpoint"],
                    gb * price,
                    upper_bound=True,
                    quiet=True,
                    note="AWS does not say where the traffic goes. Any part that goes to "
                    f"{names} would be free through a gateway endpoint.",
                )
            )
        return found

    def log_groups(self) -> list[Finding]:
        return [
            Finding(
                LOW,
                "Logs kept forever",
                g,
                [f"{g.stored_bytes / GIB:,.0f} GB stored", "no expiry set"],
                self.prices.logs(g),
                upper_bound=True,
                quiet=True,
                commands=[
                    command(
                        "logs", "put-retention-policy", "--region", g.region,
                        "--log-group-name", g.id, "--retention-in-days", "90",
                    )
                ],
                note="This permanently deletes log entries older than 90 days. Change the number "
                "to suit, and check whether you must keep them longer.",
            )
            for g in self.data.log_groups or []
            if g.retention_days is None and g.log_class != "DELIVERY" and g.stored_bytes >= GIB
        ]  # fmt: skip

    # --- traffic-based -------------------------------------------------------

    @property
    def window(self) -> timedelta:
        return timedelta(days=self.cfg.metric_days)

    def load_balancers(self) -> list[Finding]:
        found = []
        for b in self.data.load_balancers or []:
            if b.traffic is None or b.traffic > 0:
                continue
            settled = self.age(b) >= self.window
            if not settled and (b.targets != 0 or self.age(b) < timedelta(hours=24)):
                continue
            evidence = [f"no traffic in {duration(min(self.age(b), self.window))}"]
            if b.targets == 0:
                evidence.append("nothing registered behind it")
            note = ""
            if any(k.startswith("kubernetes.io/cluster/") for k in b.tags):
                evidence.append("created by a Kubernetes cluster")
            elif any(k.startswith("elbv2.k8s.aws/") for k in b.tags):
                note = "A Kubernetes controller manages this and may recreate it. Remove it there."
            if b.kind == "classic":
                args = ("elb", "delete-load-balancer", "--region", b.region)
                cmd = command(*args, "--load-balancer-name", b.id)
            else:
                args = ("elbv2", "delete-load-balancer", "--region", b.region)
                cmd = command(*args, "--load-balancer-arn", b.id)
            found.append(
                Finding(
                    MEDIUM,
                    f"Idle {b.kind} load balancer",
                    b,
                    evidence,
                    self.prices.load_balancer(b),
                    commands=[] if note else [cmd],
                    note=note,
                )
            )
        return found

    def nat_gateways(self) -> list[Finding]:
        found = []
        for n in self.data.nat_gateways or []:
            if self.age(n) < self.window:
                continue
            if n.traffic is None:
                self.skipped(f"NAT gateway {n.id}", "no metrics available")
            elif n.traffic == 0:
                found.append(
                    Finding(
                        MEDIUM,
                        "Idle NAT gateway",
                        n,
                        [f"no outgoing traffic in {self.cfg.metric_days} days"],
                        self.prices.nat_gateway(n.region),
                        commands=[self.ec2("delete-nat-gateway", "--nat-gateway-id", n.id)],
                        note="Its Elastic IP keeps billing until you release it too.",
                    )
                )
        return found

    def databases(self) -> list[Finding]:
        found = []
        for d in self.data.databases or []:
            if d.state == "stopped":
                evidence = ["stopped", "storage still bills", "AWS restarts it after 7 days"]
            elif self.age(d) < self.window:
                continue
            elif d.max_connections is None:
                self.skipped(f"database {d.id}", "no metrics available")
                continue
            elif d.max_connections == 0:
                evidence = [f"no connections in {self.cfg.metric_days} days"]
            else:
                continue
            finding = Finding(
                MEDIUM,
                "Idle database",
                d,
                [f"{d.engine} {d.type}", *evidence],
                self.prices.database(d),
                partial_cost=d.engine.startswith("aurora"),  # cluster storage is extra
            )
            if d.cluster or d.engine.startswith(("aurora", "docdb")):
                finding.note = "Part of a cluster. Review the whole cluster before deleting."
            else:
                args = ["rds", "delete-db-instance", "--region", d.region]
                args += ["--db-instance-identifier", d.id]
                if d.replica:
                    args.append("--skip-final-snapshot")
                else:
                    args += ["--final-db-snapshot-identifier", f"{d.id}-final"]
                finding.commands.append(command(*args))
            found.append(finding)
        return found

    def skipped(self, check: str, reason: str) -> None:
        self.errors.append(ScanError(self.region, check, reason))


@dataclass
class Group:
    """Findings that differ only by ID, shown as one entry."""

    findings: list[Finding]
    evidence: list[str]

    @property
    def first(self) -> Finding:
        return self.findings[0]

    @property
    def commands(self) -> list[str]:
        each = [f.commands for f in self.findings]
        prefix = self.first.commands[0].rsplit(" ", 1)[0] if self.first.commands else ""
        if prefix.endswith("--instance-ids") and all(len(c) == 1 for c in each):
            return [" ".join([prefix, *(f.resource.id for f in self.findings)])]
        return [c for commands in each for c in commands]


def group(findings: list[Finding]) -> list[Group]:
    groups: dict[tuple, Group] = {}
    for f in findings:
        r = f.resource
        day = r.created.date() if r.created else None
        # The exact CPU figure and address differ between otherwise identical resources.
        same = [e.split(", recent CPU")[0] for e in f.evidence if e != getattr(r, "address", None)]
        key = (f.severity, f.kind, r.region, getattr(r, "type", ""), day, f.note, *same)
        key += (bool(f.commands),)
        groups.setdefault(key, Group([], same)).findings.append(f)
    for g in groups.values():
        if len(g.findings) == 1:
            g.evidence = [*g.first.varies, *g.first.evidence]
    return sorted(
        groups.values(),
        key=lambda g: (
            SEVERITY_ORDER[g.first.severity],
            -sum(f.monthly_cost or 0 for f in g.findings),
        ),
    )


@dataclass
class Result:
    findings: list[Finding]
    errors: list[ScanError]
    kept: dict[str, int]  # reason -> how many findings it hid


def check_all(regions: list[RegionData], cfg: Config, prices: Prices, now: datetime) -> Result:
    findings, errors = [], []
    for data in regions:
        checker = Checker(data, cfg, prices, now)
        findings += checker.run()
        errors += checker.errors
    shown, kept = [], Counter()
    for f in findings:
        keep = cfg.kept(f.resource)
        if keep:
            kept[keep.reason] += 1
        else:
            shown.append(f)
    shown.sort(key=lambda f: (SEVERITY_ORDER[f.severity], -(f.monthly_cost or 0)))
    return Result(shown, errors, dict(kept))
