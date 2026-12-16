"""Reads launches and terminations from CloudTrail's free 90-day event history."""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from datetime import datetime

from .collect import Aws

PAGE = 50
PACE = 0.5  # AWS allows two requests a second in each region


def events(
    aws: Aws,
    region: str,
    name: str,
    start: datetime,
    end: datetime | None = None,
    max_pages: int = 40,
    on_page: Callable[[int], None] = lambda _: None,
) -> tuple[list[dict], bool]:
    """Successful events, newest first, and whether all of them were read."""
    client, found = aws.client("cloudtrail", region), []
    query = {
        "LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": name}],
        "StartTime": start,
        "MaxResults": PAGE,
    }
    if end:
        query["EndTime"] = end
    for n in range(1, max_pages + 1):
        began = time.monotonic()
        page = client.lookup_events(**query)
        parsed = [json.loads(e["CloudTrailEvent"]) for e in page["Events"]]
        found += [e for e in parsed if not e.get("errorCode")]
        on_page(n)
        if not page.get("NextToken"):
            return found, True
        query["NextToken"] = page["NextToken"]
        time.sleep(max(0.0, PACE - (time.monotonic() - began)))
    return found, False


def items(event: dict, part: str, key: str) -> list[dict]:
    return ((event.get(part) or {}).get(key) or {}).get("items") or []


def when(event: dict) -> datetime:
    return datetime.fromisoformat(event["eventTime"])


def ended_at(ends: list[dict]) -> dict[str, datetime]:
    """Instance ID -> when it was first told to terminate."""
    ended: dict[str, datetime] = {}
    for e in ends:
        for i in items(e, "responseElements", "instancesSet"):
            ended[i["instanceId"]] = min(when(e), ended.get(i["instanceId"], when(e)))
    return ended
