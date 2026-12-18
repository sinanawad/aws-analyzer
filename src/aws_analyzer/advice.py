"""What to know and check before acting on a finding. No AWS calls happen here.

Everything is worked out from what the scan already read. The commands only read.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from urllib.parse import quote

from .checks import command, duration
from .models import (
    LOW,
    Database,
    ElasticIp,
    Finding,
    Image,
    Instance,
    LoadBalancer,
    LogGroup,
    NatGateway,
    Resource,
    Snapshot,
    Volume,
)

HOURS_A_MONTH = 730


def console_url(r: Resource) -> str | None:
    """The resource's own page in the AWS console, or a list filtered to it."""
    region = r.region
    host = "console.aws.amazon.com"
    if region.startswith("us-gov-"):
        host = "console.amazonaws-us-gov.com"
    elif region.startswith("cn-"):
        host = "console.amazonaws.cn"

    def page(service: str, fragment: str) -> str:
        return f"https://{region}.{host}/{service}/home?region={region}#{fragment}"

    name = quote(r.id, safe="")
    match r:
        case Instance():
            return page("ec2", f"InstanceDetails:instanceId={name}")
        case Volume():
            return page("ec2", f"VolumeDetails:volumeId={name}")
        case Snapshot():
            return page("ec2", f"SnapshotDetails:snapshotId={name}")
        case Image():
            return page("ec2", f"ImageDetails:imageId={name}")
        case ElasticIp():
            if r.id.startswith("eipalloc-"):
                return page("ec2", f"ElasticIpDetails:AllocationId={name}")
            return page("ec2", f"Addresses:PublicIp={name}")
        case LoadBalancer():
            if r.kind == "classic":
                return page("ec2", f"LoadBalancers:search={name}")
            return page("ec2", f"LoadBalancer:loadBalancerArn={quote(r.id, safe=':/')}")
        case NatGateway():
            return page("vpcconsole", f"NatGatewayDetails:natGatewayId={name}")
        case LogGroup():
            # The console escapes the name twice and writes $ for the second %.
            return page("cloudwatch", f"logsV2:log-groups/log-group/{name.replace('%', '$25')}")
        case Database():
            return page("rds", f"database:id={name};is-cluster=false")
    return None


@dataclass
class Advice:
    facts: list[tuple[str, str]] = field(default_factory=list)
    meaning: str = ""
    steps: list[str] = field(default_factory=list)
    checks: list[str] = field(default_factory=list)  # commands that only read


def when(t: datetime, now: datetime) -> str:
    return f"{t:%a %d %b %Y %H:%M} UTC, {duration(now - t)} ago"


def _dollars(x: float) -> str:
    return f"${x:,.0f}" if x >= 100 else f"${x:,.2f}"


def _facts(f: Finding, now: datetime) -> list[tuple[str, str]]:
    r, facts = f.resource, []
    if isinstance(r, Instance):
        if r.created:
            facts.append(("First launched", when(r.created, now)))
        if r.launched and r.created and (r.launched - r.created).total_seconds() > 3600:
            facts.append(("Last started", when(r.launched, now)))
        if r.stopped_since:
            facts.append(("Stopped", when(r.stopped_since, now)))
    elif r.created:
        facts.append(("Created", when(r.created, now)))
    if isinstance(r, Volume):
        speed = f" with {r.iops:,} IOPS" if r.iops else ""
        billed = ", billed on top of the space" if r.iops and r.type in ("io1", "io2") else ""
        facts.append(("Disk", f"{r.size_gb:,} GB {r.type}{speed}{billed}"))
    if isinstance(r, Instance) and (r.key_pair or r.security_groups):
        marks = [f"key {r.key_pair}"] if r.key_pair else []
        marks += [f"groups {', '.join(r.security_groups)}"] if r.security_groups else []
        facts.append(("Set up with", ", ".join(marks)))
    cost = f.monthly_cost
    if cost is not None and not f.saving and not f.quiet:
        day, hour = cost * 12 / 365, cost / HOURS_A_MONTH
        text = f"{_dollars(cost)} a month"
        if hour >= 0.01:
            text += f", which is {_dollars(day)} a day or {_dollars(hour)} an hour"
        elif day >= 0.01:
            text += f", which is {_dollars(day)} a day"
        facts.append(("Costs", text))
        facts += _so_far(f, cost, now)
    # The scan reads no tags for log groups, and a plain Resource is a line in the bill.
    if type(r) is not Resource and not isinstance(r, LogGroup):
        tags = [f"{k}={str(v)[:60]}" for k, v in r.tags.items() if k != "Name"]
        facts.append(("Tags", ", ".join(tags) if tags else "none, so nothing says who owns it"))
    return facts


def _so_far(f: Finding, cost: float, now: datetime) -> list[tuple[str, str]]:
    """The monthly figure times how long it has been like this, where the scan knows that."""
    r = f.resource
    since, lead, what = r.created, "about", "since it was created"
    if isinstance(r, Instance) and r.state != "running":
        since, what = r.stopped_since, "for its disks since it stopped"
    elif isinstance(r, Instance):
        since, what = r.launched or r.created, "since it last started"
    elif f.kind == "Unattached volume":
        # A disk bills the same attached or not, and AWS does not say when it was detached.
        lead, what = "at most", "since it was created. How long it has been unattached is unknown"
    elif f.upper_bound:
        lead = "at most"
    elif f.partial_cost:
        lead = "at least"
    if not since or since > now:
        return []
    spent = cost * (now - since).total_seconds() / 3600 / HOURS_A_MONTH
    return [("So far", f"{lead} {_dollars(spent)} {what}, at today's list price")]


def advise(f: Finding, now: datetime) -> Advice:
    r = f.resource
    a = Advice(_facts(f, now))
    region = ("--region", r.region)

    def trail() -> str:
        """Who created or changed it. CloudTrail keeps 90 days and the lookup is free."""
        return command(
            "cloudtrail", "lookup-events", *region, "--lookup-attributes",
            f"AttributeKey=ResourceName,AttributeValue={r.id}",
            "--query", "Events[].[EventTime,EventName,Username]", "--output", "table",
        )  # fmt: skip

    kind = "Idle load balancer" if "load balancer" in f.kind else f.kind
    match kind:
        case "Unattached volume":
            a.meaning = (
                "A disk that no machine is using. It bills for its size, and for any extra "
                "speed, whether attached or not. Its data is still on it."
            )
            if f.severity == LOW:
                a.meaning += (
                    " This one is under a day old, so it is probably between uses: systems that "
                    "start machines often create a disk moments before attaching it, or delete "
                    "it moments after detaching. Look again tomorrow. If it is still here it "
                    "moves to Likely waste and gets a delete command."
                )
            a.steps = [
                "Read its name and tags: they usually say which system made it.",
                "See who created it and who detached it, with the lookup below.",
                "See whether a snapshot of it exists. If not, deleting loses the data for good.",
                "Unsure? Take a snapshot first. It costs far less than the disk, and you can "
                "delete it later.",
            ]
            a.checks = [
                command(
                    "ec2", "describe-volumes", *region, "--volume-ids", r.id,
                    "--query", "Volumes[].[State,CreateTime,Attachments]",
                ),
                trail(),
                command(
                    "ec2", "describe-snapshots", *region, "--owner-ids", "self",
                    "--filters", f"Name=volume-id,Values={r.id}",
                    "--query", "Snapshots[].[SnapshotId,StartTime,Description]",
                ),
            ]  # fmt: skip
        case "Running instance" | "Outlived its kind":
            a.meaning = (
                "A machine that is running and billing by the hour. The scan sees only its CPU "
                "and network use, not what it is for."
            )
            a.steps = [
                "Open it in the console and look at the Monitoring tab for the last two weeks.",
                "Its key pair, security groups and tags point to who set it up. Ask them.",
                "See who launched it with the lookup below, if that was in the last 90 days.",
                "Terminating deletes its disks unless they are marked to survive. Stopping "
                "instead keeps the disks, which then bill on their own.",
            ]
            a.checks = [
                command(
                    "ec2", "describe-instances", *region, "--instance-ids", r.id,
                    "--query", "Reservations[].Instances[].[State.Name,LaunchTime,Tags]",
                ),
                trail(),
            ]  # fmt: skip
        case "Stopped instance":
            a.meaning = (
                "A machine that is switched off. The machine itself costs nothing while "
                "stopped, but its disks and any Elastic IP keep billing."
            )
            a.steps = [
                "Ask whether anyone means to start it again. Its tags and key pair say who.",
                "See who stopped it with the lookup below, if that was in the last 90 days.",
                "To keep the data cheaply, make an image or snapshots first, then terminate.",
            ]
            a.checks = [
                command(
                    "ec2", "describe-instances", *region, "--instance-ids", r.id,
                    "--query", "Reservations[].Instances[].[State.Name,StateTransitionReason]",
                ),
                trail(),
            ]  # fmt: skip
        case "Unused Elastic IP":
            a.meaning = (
                "A fixed public address that is reserved but not attached to anything. AWS "
                "bills every public address by the hour, in use or not."
            )
            a.steps = [
                "Search your DNS records and any firewall allow-lists for this address. If "
                "something still points at it, releasing hands the address to a stranger.",
                "Once released, the same address cannot normally be had again.",
            ]
            flag = "--allocation-ids" if r.id.startswith("eipalloc-") else "--public-ips"
            a.checks = [command("ec2", "describe-addresses", *region, flag, r.id)]
        case "Idle load balancer":
            a.meaning = (
                "A load balancer that has carried no traffic. It bills by the hour even with "
                "nothing behind it."
            )
            a.steps = [
                "Open it in the console and note its DNS name. Search your DNS records for it.",
                "Check what is registered behind it, on its page in the console. Nothing, or "
                "only stopped machines, supports removing it.",
                "If its tags mention Kubernetes, remove the service there, or it may come back.",
            ]
            classic = isinstance(r, LoadBalancer) and r.kind == "classic"
            a.checks = [
                command("elb", "describe-instance-health", *region, "--load-balancer-name", r.id)
                if classic
                else command(
                    "elbv2", "describe-target-groups", *region, "--load-balancer-arn", r.id
                )
            ]
        case "Idle NAT gateway":
            a.meaning = (
                "A gateway that lets private machines reach the internet. It bills by the hour "
                "even when nothing passes through it."
            )
            a.steps = [
                "See whether any route table still sends traffic to it, with the check below.",
                "If routes remain, machines in those subnets lose internet access when it goes.",
                "Deleting it does not release its Elastic IP. That keeps billing until released.",
            ]
            a.checks = [
                command(
                    "ec2", "describe-route-tables", *region,
                    "--filters", f"Name=route.nat-gateway-id,Values={r.id}",
                    "--query", "RouteTables[].[RouteTableId,Associations[].SubnetId]",
                )
            ]  # fmt: skip
        case "Idle database":
            a.meaning = (
                "A database nothing has connected to. It bills for the machine and for its "
                "storage. A stopped one still bills for storage, and AWS restarts it after "
                "7 days."
            )
            a.steps = [
                "Ask its owner. A database can sit unused for weeks and still matter.",
                "The delete command shown keeps a final snapshot, so the data can be restored.",
            ]
            a.checks = [
                command(
                    "rds", "describe-db-instances", *region, "--db-instance-identifier", r.id,
                    "--query",
                    "DBInstances[].[DBInstanceStatus,InstanceCreateTime,Endpoint.Address]",
                )
            ]  # fmt: skip
        case "Old snapshot":
            a.meaning = (
                "A saved copy of a disk that no image uses. Snapshots share unchanged data, so "
                "deleting one usually frees less than the figure shown."
            )
            a.steps = [
                "Read its description below: it often names the backup or image that made it.",
                "A snapshot is often the only copy left of a machine that is gone. Ask before "
                "deleting ones you do not recognise.",
            ]
            a.checks = [
                command(
                    "ec2", "describe-snapshots", *region, "--snapshot-ids", r.id,
                    "--query", "Snapshots[].[StartTime,VolumeId,VolumeSize,Description]",
                )
            ]  # fmt: skip
        case "Unused image":
            a.meaning = (
                "A machine image that no current instance was started from. The image is free: "
                "the cost is the snapshots behind it."
            )
            a.steps = [
                "See when it last started a machine, with the check below.",
                "Search your launch templates and build settings for its ID. Anything that "
                "still names it will fail to start machines once it is gone.",
                "Deregister the image first, then delete its snapshots.",
            ]
            a.checks = [
                command(
                    "ec2", "describe-image-attribute", *region, "--image-id", r.id,
                    "--attribute", "lastLaunchedTime",
                )
            ]  # fmt: skip
        case "Disk faster than it needs":
            a.meaning = (
                "A disk in use that pays for more speed than it has been seen using. Changing "
                "its type happens in place, with no downtime, and keeps the data."
            )
            a.steps = [
                "Ask whether it has rare busy times the scan could have missed, such as a "
                "monthly job or a restore.",
                "If the machine is recreated from a template, change the template too, or the "
                "next one comes back with the fast disk.",
            ]
        case "Logs kept forever":
            a.meaning = (
                "Logs with no expiry. Storage is billed every month for everything ever written."
            )
            a.steps = [
                "Ask how far back anyone has needed these logs, and whether a rule obliges you "
                "to keep them.",
                "Setting an expiry deletes older entries for good, within about three days.",
            ]
        case "NAT traffic without a free shortcut":
            a.meaning = (
                "Traffic through a NAT gateway is billed per GB. Traffic to S3 or DynamoDB can "
                "go through a gateway endpoint instead, which is free."
            )
            a.steps = [
                "Adding a gateway endpoint changes routing only. Check for bucket policies that "
                "allow access by public address: they stop matching once traffic uses it.",
            ]
        case "Paid disk speed":
            a.meaning = (
                "Found in the bill, not in the scan: the disks are probably on machines that "
                "come and go, so there is no single disk to open."
            )
            a.steps = [
                "Find where those machines are defined, such as a launch template, and look at "
                "the disk type and IOPS there.",
            ]
    return a
