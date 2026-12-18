"""Plain records shared by every module. Nothing here talks to AWS."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

HIGH, MEDIUM, LOW = "HIGH", "MEDIUM", "LOW"
SEVERITY_ORDER = {HIGH: 0, MEDIUM: 1, LOW: 2}


@dataclass
class ScanError:
    region: str
    check: str
    reason: str


@dataclass
class Resource:
    id: str
    region: str
    name: str = ""
    created: datetime | None = None
    tags: dict[str, str] = field(default_factory=dict)


@dataclass
class HourSample:
    start: datetime
    cpu: float | None = None
    network_bytes: float | None = None


@dataclass
class Instance(Resource):
    """`created` is the first launch, not the most recent start."""

    type: str = ""
    state: str = ""
    launched: datetime | None = None  # the most recent start
    stopped_since: datetime | None = None
    key_pair: str = ""
    security_groups: list[str] = field(default_factory=list)
    profile: str = ""
    managed_by: str = ""  # whatever would replace it if it were terminated
    spot: bool = False
    zone: str = ""
    platform: str = ""
    operation: str = "RunInstances"
    tenancy: str = "default"
    image_id: str = ""
    public_ips: int = 0
    disks: dict[str, bool] = field(default_factory=dict)  # volume id -> DeleteOnTermination
    samples: list[HourSample] | None = None  # None: metrics could not be read


@dataclass
class Volume(Resource):
    size_gb: int = 0
    type: str = ""
    iops: int = 0
    throughput: int = 0
    state: str = ""
    multi_attach: bool = False
    # Busiest five minutes seen, only read for disks that pay for extra speed.
    peak_iops: float | None = None
    peak_mib: float | None = None
    watched_hours: float = 0


@dataclass
class Snapshot(Resource):
    size_gb: float = 0
    archived: bool = False


@dataclass
class Image(Resource):
    snapshot_ids: list[str] = field(default_factory=list)


@dataclass
class ElasticIp(Resource):
    address: str = ""
    associated: bool = False
    instance_id: str = ""


@dataclass
class LoadBalancer(Resource):
    """`id` is the ARN, or the name for classic load balancers."""

    kind: str = "application"
    targets: int | None = None
    traffic: float | None = None


@dataclass
class NatGateway(Resource):
    vpc: str = ""
    traffic: float | None = None  # bytes sent out
    processed: float | None = None  # bytes billed, in both directions


@dataclass
class LogGroup(Resource):
    """`id` is the log group's name."""

    retention_days: int | None = None  # None: kept forever
    stored_bytes: float = 0
    log_class: str = "STANDARD"


@dataclass
class Database(Resource):
    type: str = ""
    engine: str = ""
    license: str = ""
    state: str = ""
    multi_az: bool = False
    replica: bool = False
    cluster: str = ""
    storage_gb: int = 0
    storage_type: str = ""
    max_connections: float | None = None


@dataclass
class RegionData:
    """A list is None when it could not be read, which is different from empty."""

    region: str
    instances: list[Instance] | None = None
    volumes: list[Volume] | None = None
    snapshots: list[Snapshot] | None = None
    images: list[Image] | None = None
    ips: list[ElasticIp] | None = None
    load_balancers: list[LoadBalancer] | None = None
    nat_gateways: list[NatGateway] | None = None
    databases: list[Database] | None = None
    log_groups: list[LogGroup] | None = None
    endpoints: list[tuple[str, str]] | None = None  # (VPC, service) of free gateway endpoints


@dataclass
class Finding:
    severity: str
    kind: str
    resource: Resource
    evidence: list[str]
    monthly_cost: float | None = None  # None: price unknown
    partial_cost: bool = False  # some part of the cost could not be priced
    upper_bound: bool = False
    saving: bool = False  # the cost is what a change would save, not what it costs now
    quiet: bool = False  # in use, but costing more than it needs to
    varies: list[str] = field(default_factory=list)  # evidence that differs between lookalikes
    details: list[str] = field(default_factory=list)
    commands: list[str] = field(default_factory=list)
    note: str = ""
