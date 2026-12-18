"""Monthly list-price estimates from the AWS Price List API."""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

from .collect import AWS_ERRORS, GIB, Aws, explain
from .models import Database, Instance, LoadBalancer, LogGroup, ScanError, Snapshot, Volume

HOURS = 730
CACHE_SECONDS = 7 * 86400
PRICING_REGION = "us-east-1"  # where the API is served from, not what is being priced

Fetch = Callable[[str, dict[str, str]], list[dict]]

EBS_USAGE = {
    "gp2": "EBS:VolumeUsage.gp2",
    "gp3": "EBS:VolumeUsage.gp3",
    "io1": "EBS:VolumeUsage.piops",
    "io2": "EBS:VolumeUsage.io2",
    "st1": "EBS:VolumeUsage.st1",
    "sc1": "EBS:VolumeUsage.sc1",
    "standard": "EBS:VolumeUsage",
}
RDS_ENGINES = {
    "postgres": ("PostgreSQL", None),
    "mysql": ("MySQL", None),
    "mariadb": ("MariaDB", None),
    "aurora-postgresql": ("Aurora PostgreSQL", None),
    "aurora-mysql": ("Aurora MySQL", None),
    "oracle-ee": ("Oracle", "Enterprise"),
    "oracle-se2": ("Oracle", "Standard Two"),
    "sqlserver-ee": ("SQL Server", "Enterprise"),
    "sqlserver-se": ("SQL Server", "Standard"),
    "sqlserver-web": ("SQL Server", "Web"),
    "sqlserver-ex": ("SQL Server", "Express"),
}
RDS_LICENSES = {
    "license-included": "License included",
    "bring-your-own-license": "Bring your own license",
}
SPOT_PLATFORMS = {"Linux/UNIX", "Red Hat Enterprise Linux", "SUSE Linux", "Windows"}
RDS_STORAGE = {
    "gp2": "General Purpose",
    "gp3": "General Purpose-GP3",
    "io1": "Provisioned IOPS",
    "io2": "Provisioned IOPS-IO2",
    "standard": "Magnetic",
}


def usage_name(usagetype: str) -> str:
    """Drop the region prefix: 'APS9-BoxUsage:t3.micro' -> 'BoxUsage:t3.micro'."""
    return re.sub(r"^(?!TS-|Outposts-)[A-Z]{2,4}\d{0,2}-", "", usagetype)


def hourly(price: float | None) -> float | None:
    """An hourly price as dollars per month."""
    return None if price is None else price * HOURS


class Prices:
    """Dollars per month unless a method says otherwise. None: the price is not known."""

    def __init__(
        self,
        fetch: Fetch,
        spot: Callable[[Instance], float | None] = lambda _: None,
        cache: Path | None = None,
    ):
        self._fetch, self._spot, self._cache = fetch, spot, cache
        self._memo: dict[str, list[dict]] = {}
        self._spot_memo: dict[tuple, float | None] = {}
        self.errors: list[ScanError] = []
        self.spot_errors: list[ScanError] = []

    def _products(self, service: str, filters: dict[str, str]) -> list[dict]:
        key = json.dumps([service, filters], sort_keys=True)
        if key in self._memo:
            return self._memo[key]
        path = None
        if self._cache:
            path = self._cache / f"{hashlib.sha256(key.encode()).hexdigest()[:24]}.json"
            try:
                if time.time() - path.stat().st_mtime < CACHE_SECONDS:
                    self._memo[key] = json.loads(path.read_text())
                    return self._memo[key]
            except (OSError, ValueError):
                pass
        if self.errors:  # already failed once; do not repeat the same failure per resource
            return []
        try:
            found = self._fetch(service, filters)
        except AWS_ERRORS as e:
            self.errors.append(ScanError("all", "price lookup", explain(e)))
            return []
        self._memo[key] = found
        if path and found:
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(json.dumps(found))
            except OSError:
                pass
        return found

    def _price(
        self, service: str, filters: dict[str, str], usage: str, **attributes: str | None
    ) -> float | None:
        """The one matching price. No match, or several that disagree, means unknown."""
        prices = set()
        for item in self._products(service, filters):
            a = item["product"]["attributes"]
            if usage_name(a.get("usagetype", "")) != usage:
                continue
            if any(v is not None and a.get(k) != v for k, v in attributes.items()):
                continue
            for term in item.get("terms", {}).get("OnDemand", {}).values():
                for dim in term["priceDimensions"].values():
                    if "USD" in dim["pricePerUnit"]:
                        prices.add(float(dim["pricePerUnit"]["USD"]))
        return prices.pop() if len(prices) == 1 else None

    def instance(self, i: Instance) -> float | None:
        """Compute only; disks and addresses are priced separately."""
        return hourly(self.instance_rate(i))

    def instance_rate(self, i: Instance) -> float | None:
        """Dollars per hour, exactly as AWS lists it."""
        if i.spot:
            key = (i.zone, i.type, i.platform)
            if key not in self._spot_memo:
                self._spot_memo[key] = self._spot(i)
            return self._spot_memo[key]
        tenancy = {"default": ("Shared", "BoxUsage"), "dedicated": ("Dedicated", "DedicatedUsage")}
        if i.tenancy not in tenancy:
            return None
        label, usage = tenancy[i.tenancy]
        filters = {
            "regionCode": i.region,
            "instanceType": i.type,
            "operation": i.operation,
            "tenancy": label,
            "capacitystatus": "Used",
        }
        return self._price("AmazonEC2", filters, f"{usage}:{i.type}")

    def volume(self, v: Volume) -> float | None:
        if v.type not in EBS_USAGE:
            return None
        filters = {"regionCode": v.region, "volumeApiName": v.type}

        def price(usage: str) -> float | None:
            return self._price("AmazonEC2", filters, usage)

        parts = [(v.size_gb, price(EBS_USAGE[v.type]))]
        if v.type == "gp3":
            if v.iops > 3000:
                parts.append((v.iops - 3000, price("EBS:VolumeP-IOPS.gp3")))
            if v.throughput > 125:
                per_gibps = price("EBS:VolumeP-Throughput.gp3")
                parts.append(((v.throughput - 125) / 1024, per_gibps))
        elif v.type == "io1":
            parts.append((v.iops, price("EBS:VolumeP-IOPS.piops")))
        elif v.type == "io2":
            parts.append((min(v.iops, 32000), price("EBS:VolumeP-IOPS.io2")))
            if v.iops > 32000:
                parts.append((min(v.iops, 64000) - 32000, price("EBS:VolumeP-IOPS.io2.tier2")))
            if v.iops > 64000:
                parts.append((v.iops - 64000, price("EBS:VolumeP-IOPS.io2.tier3")))
        if any(p is None for _, p in parts):
            return None
        return sum(n * p for n, p in parts)

    def snapshot(self, s: Snapshot) -> float | None:
        filters = {"regionCode": s.region, "productFamily": "Storage Snapshot"}
        usage = "EBS:SnapshotArchiveStorage" if s.archived else "EBS:SnapshotUsage"
        price = self._price("AmazonEC2", filters, usage)
        return None if price is None else price * s.size_gb

    def public_ip(self, region: str, idle: bool = False) -> float | None:
        filters = {"regionCode": region, "group": "VPCPublicIPv4Address"}
        usage = "PublicIPv4:IdleAddress" if idle else "PublicIPv4:InUseAddress"
        return hourly(self._price("AmazonVPC", filters, usage))

    def load_balancer(self, b: LoadBalancer) -> float | None:
        family = {
            "application": "Load Balancer-Application",
            "network": "Load Balancer-Network",
            "gateway": "Load Balancer-Gateway",
            "classic": "Load Balancer",
        }[b.kind]
        filters = {"regionCode": b.region, "productFamily": family}
        return hourly(self._price("AWSELB", filters, "LoadBalancerUsage"))

    def nat_gateway(self, region: str) -> float | None:
        filters = {"regionCode": region, "productFamily": "NAT Gateway", "operation": "NatGateway"}
        return hourly(self._price("AmazonEC2", filters, "NatGateway-Hours"))

    def nat_traffic(self, region: str) -> float | None:
        """Per GB."""
        filters = {"regionCode": region, "productFamily": "NAT Gateway", "operation": "NatGateway"}
        return self._price("AmazonEC2", filters, "NatGateway-Bytes")

    def logs(self, g: LogGroup) -> float | None:
        usage = {
            "STANDARD": "TimedStorage-ByteHrs",
            "INFREQUENT_ACCESS": "TimedStorage-IA-ByteHrs",
        }.get(g.log_class)
        if not usage:
            return None
        filters = {"regionCode": g.region, "productFamily": "Storage Snapshot"}
        price = self._price("AmazonCloudWatch", filters, usage)
        return None if price is None else price * g.stored_bytes / GIB

    def database(self, d: Database) -> float | None:
        """Instance plus storage. Aurora storage belongs to the cluster, so it is left out."""
        if d.engine not in RDS_ENGINES:
            return None
        engine, edition = RDS_ENGINES[d.engine]
        if d.engine.startswith("aurora") and d.state == "stopped":
            return None  # only the cluster's storage bills, and that is not known here
        deployment = "Multi-AZ" if d.multi_az else "Single-AZ"
        total = 0.0
        if d.state != "stopped":
            filters = {
                "regionCode": d.region,
                "instanceType": d.type,
                "databaseEngine": engine,
                "deploymentOption": deployment,
            }
            compute = hourly(
                self._price(
                    "AmazonRDS",
                    filters,
                    # RDS shortens "xlarge" to "xl" in this field.
                    ("Multi-AZUsage:" if d.multi_az else "InstanceUsage:")
                    + d.type.replace("xlarge", "xl"),
                    databaseEdition=edition,
                    licenseModel=RDS_LICENSES.get(d.license, "No license required"),
                )
            )
            if compute is None:
                return None
            total += compute
        if not d.engine.startswith("aurora"):
            prefix = "Multi-AZ-" if d.multi_az else ""
            usage = {
                "gp2": f"RDS:{prefix}GP2-Storage",
                "gp3": f"RDS:{prefix}GP3-Storage",
                "io1": f"RDS:{prefix}PIOPS-Storage",
                "io2": f"RDS:{prefix}PIOPS-Storage-IO2",
                "standard": f"RDS:{prefix}StorageUsage",
            }.get(d.storage_type)
            if usage is None:
                return None
            filters = {
                "regionCode": d.region,
                "productFamily": "Database Storage",
                "volumeType": RDS_STORAGE[d.storage_type],
                "deploymentOption": deployment,
            }
            price = self._price("AmazonRDS", filters, usage)
            if price is None:
                return None
            total += price * d.storage_gb
        return total


def aws_prices(aws: Aws, cache: Path, now: datetime) -> Prices:
    def fetch(service: str, filters: dict[str, str]) -> list[dict]:
        pager = aws.client("pricing", PRICING_REGION).get_paginator("get_products")
        terms = [{"Type": "TERM_MATCH", "Field": k, "Value": v} for k, v in filters.items()]
        pages = pager.paginate(ServiceCode=service, Filters=terms)
        return [json.loads(x) for page in pages for x in page["PriceList"]]

    def spot(i: Instance) -> float | None:
        if (i.platform or "Linux/UNIX") not in SPOT_PLATFORMS:
            return None
        try:
            history = aws.client("ec2", i.region).describe_spot_price_history(
                InstanceTypes=[i.type],
                AvailabilityZone=i.zone,
                ProductDescriptions=[i.platform or "Linux/UNIX"],
                StartTime=now,
                MaxResults=1,
            )["SpotPriceHistory"]
        except AWS_ERRORS as e:
            if not any(x.region == i.region for x in prices.spot_errors):
                prices.spot_errors.append(ScanError(i.region, "Spot prices", explain(e)))
            return None
        return float(history[0]["SpotPrice"]) if history else None

    prices = Prices(fetch, spot, cache)
    return prices
