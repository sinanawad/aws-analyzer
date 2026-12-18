"""Reads AWS. Every call here is read-only, and every failure is recorded, never swallowed."""

from __future__ import annotations

import re
import threading
from collections import defaultdict
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

from boto3.session import Session
from botocore.config import Config as BotoConfig
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    ConnectTimeoutError,
    EndpointConnectionError,
)

from .models import (
    Database,
    ElasticIp,
    HourSample,
    Image,
    Instance,
    LoadBalancer,
    LogGroup,
    NatGateway,
    RegionData,
    ScanError,
    Snapshot,
    Volume,
)

AWS_ERRORS = (ClientError, BotoCoreError)
BOTO = BotoConfig(
    connect_timeout=10,
    read_timeout=30,
    max_pool_connections=20,
    retries={"mode": "standard", "max_attempts": 5},
)
GIB = 1024**3


def explain(e: Exception) -> str:
    if isinstance(e, ClientError):
        err = e.response.get("Error", {})
        # AWS wraps the one useful part in a long text that differs for every request.
        denied = re.search(r"not authorized to perform: ?([\w-]+:\w+)", err.get("Message", ""))
        if denied:
            return f"missing permission {denied[1]}"
        return f"{err.get('Code', 'error')}: {err.get('Message', '')}"
    return str(e)


def brief(e: Exception) -> str:
    """Like `explain`, without the text AWS adds: it can name the account and the caller."""
    if isinstance(e, ClientError):
        err = e.response.get("Error", {})
        denied = re.search(r"not authorized to perform: ?([\w-]+:\w+)", err.get("Message", ""))
        return f"missing permission {denied[1]}" if denied else str(err.get("Code", "error"))
    return type(e).__name__


def tags_of(item: dict, key: str = "Tags") -> dict[str, str]:
    return {t["Key"]: t.get("Value", "") for t in item.get(key) or []}


def stopped_since(reason: str) -> datetime | None:
    """AWS puts the time in this text but does not document it, so a mismatch means unknown."""
    m = re.search(r"\((\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) (?:GMT|UTC)\)", reason or "")
    return datetime.strptime(m[1], "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC) if m else None


def manager(tags: dict[str, str]) -> str:
    """What would launch a replacement if this instance were terminated."""
    for key, kind in (
        ("aws:autoscaling:groupName", "Auto Scaling group"),
        ("aws:ec2:fleet-id", "EC2 Fleet"),
        ("aws:ec2spot:fleet-request-id", "Spot Fleet"),
        ("karpenter.sh/nodepool", "Karpenter node pool"),
    ):
        if key in tags:
            return f"{kind} {tags[key]}"
    return ""


def pays_for_speed(v: Volume) -> bool:
    return v.type in ("io1", "io2") or (v.type == "gp3" and (v.iops > 3000 or v.throughput > 125))


class Aws:
    """Creates clients safely from several threads."""

    def __init__(self, session: Session):
        self.session = session
        self._lock = threading.Lock()
        self._clients: dict = {}

    def client(self, service: str, region: str):
        with self._lock:
            key = (service, region)
            if key not in self._clients:
                self._clients[key] = self.session.client(service, region_name=region, config=BOTO)
            return self._clients[key]

    def pages(self, service: str, region: str, op: str, key: str, **kwargs) -> list[dict]:
        pager = self.client(service, region).get_paginator(op)
        return [x for page in pager.paginate(**kwargs) for x in page.get(key, [])]


class RegionScanner:
    def __init__(self, aws: Aws, region: str, now: datetime, metric_days: int = 14):
        self.aws, self.region, self.now = aws, region, now
        self.metric_days = metric_days
        self.errors: list[ScanError] = []

    def fail(self, check: str, reason: str) -> None:
        if not any(e.check == check for e in self.errors):
            self.errors.append(ScanError(self.region, check, reason))

    def attempt(self, check: str, fn: Callable):
        try:
            return fn()
        except AWS_ERRORS as e:
            self.fail(check, explain(e))
            return None

    def scan(self) -> RegionData:
        data = RegionData(self.region)
        try:  # an unreachable region would otherwise time out again for every check
            self.aws.client("ec2", self.region).describe_availability_zones()
        except (ConnectTimeoutError, EndpointConnectionError) as e:
            self.fail("everything", f"could not connect to this region: {e}")
            return data
        except AWS_ERRORS:
            pass  # reachable, which is all this asks; real failures are recorded below
        steps = {
            "instances": self.instances,
            "volumes": self.volumes,
            "snapshots": self.snapshots,
            "images": self.images,
            "ips": self.ips,
            "nat_gateways": self.nat_gateways,
            "databases": self.databases,
            "log_groups": self.log_groups,
            "endpoints": self.endpoints,
        }
        for name, fn in steps.items():
            setattr(data, name, self.attempt(name.replace("_", " "), fn))
        modern = self.attempt("load balancers", self.load_balancers)
        classic = self.attempt("classic load balancers", self.classic_load_balancers)
        if modern is not None or classic is not None:
            data.load_balancers = (modern or []) + (classic or [])
        return data

    # --- metrics -------------------------------------------------------------

    def points(self, namespace: str, metric: str, dims: dict, stat: str, period: int, days=None):
        return self.aws.client("cloudwatch", self.region).get_metric_statistics(
            Namespace=namespace,
            MetricName=metric,
            Dimensions=[{"Name": k, "Value": v} for k, v in dims.items()],
            StartTime=self.now - timedelta(days=days or self.metric_days),
            EndTime=self.now,
            Period=period,
            Statistics=[stat],
        )["Datapoints"]

    def total(self, check: str, namespace: str, metric: str, dims: dict, stat="Sum", empty=None):
        """Sum (or maximum) over the window; `empty` is what no data points means."""
        pts = self.attempt(check, lambda: self.points(namespace, metric, dims, stat, 86400))
        if pts is None:
            return None
        if not pts:
            return empty
        values = [p[stat] for p in pts]
        return max(values) if stat == "Maximum" else sum(values)

    def samples(self, instance_id: str) -> list[HourSample]:
        hours: dict[datetime, HourSample] = {}
        dims = {"InstanceId": instance_id}
        for p in self.points("AWS/EC2", "CPUUtilization", dims, "Average", 3600):
            hours.setdefault(p["Timestamp"], HourSample(p["Timestamp"])).cpu = p["Average"]
        for metric in ("NetworkIn", "NetworkOut"):
            for p in self.points("AWS/EC2", metric, dims, "Sum", 3600):
                h = hours.setdefault(p["Timestamp"], HourSample(p["Timestamp"]))
                h.network_bytes = (h.network_bytes or 0) + p["Sum"]
        return sorted(hours.values(), key=lambda h: h.start)

    # --- EC2 -----------------------------------------------------------------

    def instances(self) -> list[Instance]:
        found = []
        for res in self.aws.pages("ec2", self.region, "describe_instances", "Reservations"):
            for i in res["Instances"]:
                if i["State"]["Name"] not in ("terminated", "shutting-down"):
                    found.append(self._instance(i))
        running = [i for i in found if i.state == "running"]
        with ThreadPoolExecutor(8) as pool:
            jobs = [
                (i, pool.submit(self.attempt, "instance metrics", lambda i=i: self.samples(i.id)))
                for i in running
            ]
            for i, job in jobs:
                i.samples = job.result()
        return found

    def running(self) -> list[Instance]:
        """Only what is running now, without the metrics. One request for each page."""
        state = {"Name": "instance-state-name", "Values": ["running"]}
        pages = self.aws.pages(
            "ec2", self.region, "describe_instances", "Reservations", Filters=[state]
        )
        found = {i["InstanceId"]: self._instance(i) for res in pages for i in res["Instances"]}
        return list(found.values())

    def _instance(self, i: dict) -> Instance:
        tags = tags_of(i)
        nics = i.get("NetworkInterfaces", [])
        first = [
            n["Attachment"]["AttachTime"]
            for n in nics
            if n.get("Attachment", {}).get("DeviceIndex") == 0 and "AttachTime" in n["Attachment"]
        ]
        public = {
            a["Association"]["PublicIp"]
            for n in nics
            for a in n.get("PrivateIpAddresses", [])
            if a.get("Association", {}).get("PublicIp")
        }
        if i.get("PublicIpAddress"):
            public.add(i["PublicIpAddress"])
        return Instance(
            id=i["InstanceId"],
            region=self.region,
            name=tags.get("Name", ""),
            created=min([i["LaunchTime"], *first]),
            tags=tags,
            type=i["InstanceType"],
            state=i["State"]["Name"],
            launched=i["LaunchTime"],
            stopped_since=stopped_since(i.get("StateTransitionReason", "")),
            key_pair=i.get("KeyName", ""),
            security_groups=[g.get("GroupName", "") for g in i.get("SecurityGroups", [])],
            profile=i.get("IamInstanceProfile", {}).get("Arn", "").split("/")[-1],
            managed_by=manager(tags),
            spot=i.get("InstanceLifecycle") == "spot",
            zone=i.get("Placement", {}).get("AvailabilityZone", ""),
            platform=i.get("PlatformDetails", ""),
            operation=i.get("UsageOperation") or "RunInstances",
            tenancy=i.get("Placement", {}).get("Tenancy", "default"),
            image_id=i.get("ImageId", ""),
            public_ips=len(public),
            disks={
                d["Ebs"]["VolumeId"]: d["Ebs"].get("DeleteOnTermination", False)
                for d in i.get("BlockDeviceMappings", [])
                if "Ebs" in d
            },
        )

    def volumes(self) -> list[Volume]:
        found = [
            Volume(
                id=v["VolumeId"],
                region=self.region,
                name=tags_of(v).get("Name", ""),
                created=v["CreateTime"],
                tags=tags_of(v),
                size_gb=v["Size"],
                type=v.get("VolumeType", ""),
                iops=v.get("Iops") or 0,
                throughput=v.get("Throughput") or 0,
                state=v["State"],
                multi_attach=v.get("MultiAttachEnabled", False),
            )
            for v in self.aws.pages("ec2", self.region, "describe_volumes", "Volumes")
        ]
        fast = [v for v in found if v.state == "in-use" and pays_for_speed(v)]
        with ThreadPoolExecutor(8) as pool:
            for _ in pool.map(lambda v: self.attempt("disk metrics", lambda: self.disk(v)), fast):
                pass
        return found

    def disk(self, v: Volume) -> None:
        """Five-minute figures for five days, the most one request can return."""
        totals: dict[str, dict[datetime, float]] = {}
        for kind in ("Ops", "Bytes"):
            hours = totals.setdefault(kind, defaultdict(float))
            for way in ("Read", "Write"):
                metric, dims = f"Volume{way}{kind}", {"VolumeId": v.id}
                for p in self.points("AWS/EBS", metric, dims, "Sum", 300, days=5):
                    hours[p["Timestamp"]] += p["Sum"]
        if totals["Ops"] and totals["Bytes"]:
            v.peak_iops = max(totals["Ops"].values()) / 300
            v.peak_mib = max(totals["Bytes"].values()) / 300 / 1024**2
            v.watched_hours = len(totals["Ops"]) / 12

    def snapshots(self) -> list[Snapshot]:
        pages = self.aws.pages(
            "ec2", self.region, "describe_snapshots", "Snapshots", OwnerIds=["self"]
        )
        return [
            Snapshot(
                id=s["SnapshotId"],
                region=self.region,
                name=tags_of(s).get("Name", ""),
                created=s["StartTime"],
                tags=tags_of(s),
                size_gb=(s.get("FullSnapshotSizeInBytes") or 0) / GIB or s["VolumeSize"],
                archived=s.get("StorageTier") == "archive",
            )
            for s in pages
        ]

    def images(self) -> list[Image]:
        pages = self.aws.pages("ec2", self.region, "describe_images", "Images", Owners=["self"])
        return [
            Image(
                id=i["ImageId"],
                region=self.region,
                name=i.get("Name", ""),
                created=datetime.fromisoformat(i["CreationDate"]),
                tags=tags_of(i),
                snapshot_ids=[
                    d["Ebs"]["SnapshotId"]
                    for d in i.get("BlockDeviceMappings", [])
                    if d.get("Ebs", {}).get("SnapshotId")
                ],
            )
            for i in pages
        ]

    def ips(self) -> list[ElasticIp]:
        return [
            ElasticIp(
                id=a.get("AllocationId") or a["PublicIp"],
                region=self.region,
                name=tags_of(a).get("Name", ""),
                tags=tags_of(a),
                address=a["PublicIp"],
                associated=bool(a.get("AssociationId") or a.get("InstanceId")),
                instance_id=a.get("InstanceId", ""),
            )
            for a in self.aws.client("ec2", self.region).describe_addresses()["Addresses"]
        ]

    def nat_gateways(self) -> list[NatGateway]:
        found = []
        for n in self.aws.pages("ec2", self.region, "describe_nat_gateways", "NatGateways"):
            if n["State"] != "available":
                continue
            found.append(
                NatGateway(
                    id=n["NatGatewayId"],
                    region=self.region,
                    name=tags_of(n).get("Name", ""),
                    created=n["CreateTime"],
                    tags=tags_of(n),
                    traffic=self.total(
                        "NAT gateway metrics",
                        "AWS/NATGateway",
                        "BytesOutToDestination",
                        {"NatGatewayId": n["NatGatewayId"]},
                    ),
                )
            )
            gateway, dims = found[-1], {"NatGatewayId": n["NatGatewayId"]}
            gateway.vpc = n.get("VpcId", "")
            both = [
                self.total("NAT gateway metrics", "AWS/NATGateway", metric, dims)
                for metric in ("BytesInFromSource", "BytesInFromDestination")
            ]
            gateway.processed = None if None in both else sum(both)
        return found

    def endpoints(self) -> list[tuple[str, str]]:
        pages = self.aws.pages("ec2", self.region, "describe_vpc_endpoints", "VpcEndpoints")
        return [
            (e["VpcId"], e["ServiceName"].split(".")[-1])
            for e in pages
            if e.get("VpcEndpointType", "Gateway") == "Gateway"  # the default kind
        ]

    def log_groups(self) -> list[LogGroup]:
        return [
            LogGroup(
                id=g["logGroupName"],
                region=self.region,
                created=datetime.fromtimestamp(g["creationTime"] / 1000, UTC),
                retention_days=g.get("retentionInDays"),
                stored_bytes=g.get("storedBytes", 0),
                log_class=g.get("logGroupClass", "STANDARD"),
            )
            for g in self.aws.pages("logs", self.region, "describe_log_groups", "logGroups")
        ]

    # --- load balancers ------------------------------------------------------

    def load_balancers(self) -> list[LoadBalancer]:
        region, aws = self.region, self.aws
        raw = aws.pages("elbv2", region, "describe_load_balancers", "LoadBalancers")
        if not raw:
            return []
        client = aws.client("elbv2", region)
        tags = {}
        for n in range(0, len(raw), 20):
            arns = [b["LoadBalancerArn"] for b in raw[n : n + 20]]
            for d in client.describe_tags(ResourceArns=arns)["TagDescriptions"]:
                tags[d["ResourceArn"]] = tags_of(d)
        targets = self.attempt("load balancer targets", self._target_counts)
        # Not RequestCount for application ones: that misses redirects and fixed responses.
        metrics = {  # AWS publishes these only for non-zero values, so no data means no traffic.
            "application": ("AWS/ApplicationELB", "ProcessedBytes"),
            "network": ("AWS/NetworkELB", "ProcessedBytes"),
            "gateway": ("AWS/GatewayELB", "ProcessedBytes"),
        }
        found = []
        for b in raw:
            arn, kind = b["LoadBalancerArn"], b["Type"]
            namespace, metric = metrics[kind]
            dims = {"LoadBalancer": arn.split(":loadbalancer/")[-1]}
            found.append(
                LoadBalancer(
                    id=arn,
                    region=region,
                    name=b["LoadBalancerName"],
                    created=b["CreatedTime"],
                    tags=tags.get(arn, {}),
                    kind=kind,
                    targets=None if targets is None else targets[arn],
                    traffic=self.total("load balancer metrics", namespace, metric, dims, empty=0.0),
                )
            )
        return found

    def _target_counts(self) -> dict[str, int]:
        counts: dict[str, int] = defaultdict(int)
        client = self.aws.client("elbv2", self.region)
        for g in self.aws.pages("elbv2", self.region, "describe_target_groups", "TargetGroups"):
            if g.get("LoadBalancerArns"):
                health = client.describe_target_health(TargetGroupArn=g["TargetGroupArn"])
                for arn in g["LoadBalancerArns"]:
                    counts[arn] += len(health["TargetHealthDescriptions"])
        return counts

    def classic_load_balancers(self) -> list[LoadBalancer]:
        raw = self.aws.pages(
            "elb", self.region, "describe_load_balancers", "LoadBalancerDescriptions"
        )
        client = self.aws.client("elb", self.region)
        tags = {}
        for n in range(0, len(raw), 20):
            names = [b["LoadBalancerName"] for b in raw[n : n + 20]]
            for d in client.describe_tags(LoadBalancerNames=names)["TagDescriptions"]:
                tags[d["LoadBalancerName"]] = tags_of(d)
        return [
            LoadBalancer(
                id=b["LoadBalancerName"],
                region=self.region,
                name=b["LoadBalancerName"],
                created=b["CreatedTime"],
                tags=tags.get(b["LoadBalancerName"], {}),
                kind="classic",
                targets=len(b.get("Instances", [])),
                traffic=self.total(
                    "load balancer metrics",
                    "AWS/ELB",
                    "RequestCount",
                    {"LoadBalancerName": b["LoadBalancerName"]},
                    empty=0.0,
                ),
            )
            for b in raw
        ]

    # --- RDS -----------------------------------------------------------------

    def databases(self) -> list[Database]:
        found = []
        for d in self.aws.pages("rds", self.region, "describe_db_instances", "DBInstances"):
            engine = d["Engine"]
            if engine == "neptune":
                continue  # not covered; the report says what is
            namespace = "AWS/DocDB" if engine == "docdb" else "AWS/RDS"
            name = d["DBInstanceIdentifier"]
            state = d.get("DBInstanceStatus", "")
            found.append(
                Database(
                    id=name,
                    region=self.region,
                    created=d.get("InstanceCreateTime"),
                    tags=tags_of(d, "TagList"),
                    type=d["DBInstanceClass"],
                    engine=engine,
                    license=d.get("LicenseModel", ""),
                    state=state,
                    multi_az=d.get("MultiAZ", False),
                    replica=bool(d.get("ReadReplicaSourceDBInstanceIdentifier")),
                    cluster=d.get("DBClusterIdentifier", ""),
                    storage_gb=d.get("AllocatedStorage") or 0,
                    storage_type=d.get("StorageType", ""),
                    max_connections=None
                    if state == "stopped"
                    else self.total(
                        "database metrics",
                        namespace,
                        "DatabaseConnections",
                        {"DBInstanceIdentifier": name},
                        stat="Maximum",
                    ),
                )
            )
        return found


def account_id(aws: Aws, region: str) -> str:
    return aws.client("sts", region).get_caller_identity()["Account"]


def enabled_regions(aws: Aws, region: str) -> list[str]:
    regions = aws.client("ec2", region).describe_regions()["Regions"]
    return sorted(r["RegionName"] for r in regions)


def running_instances(
    aws: Aws, regions: list[str], now: datetime
) -> tuple[list[Instance], list[ScanError]]:
    """Everything running in these regions, and the regions that could not be read."""

    def one(region: str):
        try:
            return RegionScanner(aws, region, now).running(), []
        except AWS_ERRORS as e:
            return [], [ScanError(region, "running instances", brief(e))]

    with ThreadPoolExecutor(min(8, len(regions) or 1)) as pool:
        results = list(pool.map(one, regions))
    return [i for found, _ in results for i in found], [e for _, errs in results for e in errs]


def scan_regions(
    aws: Aws,
    regions: list[str],
    now: datetime,
    metric_days: int = 14,
    on_done: Callable[[str], None] = lambda _: None,
) -> tuple[list[RegionData], list[ScanError]]:
    def one(region: str):
        scanner = RegionScanner(aws, region, now, metric_days)
        data = scanner.scan()
        on_done(region)
        return data, scanner.errors

    with ThreadPoolExecutor(min(8, len(regions) or 1)) as pool:
        results = list(pool.map(one, regions))
    return [d for d, _ in results], [e for _, errs in results for e in errs]
