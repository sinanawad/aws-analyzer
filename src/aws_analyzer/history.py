"""Monthly costs from Cost Explorer. Each API page costs $0.01, so months are kept on disk."""

from __future__ import annotations

import json
import uuid
from collections import defaultdict
from dataclasses import dataclass
from datetime import date, timedelta
from pathlib import Path

from botocore.exceptions import ClientError

from .collect import AWS_ERRORS, explain

MAX_MONTHS = 38
DEFAULT_MONTHS = 14
REFRESH_MONTHS = 3  # the current month, and two that AWS may still adjust
REQUEST_COST = 0.01
CREDITS = {"Credit", "Refund"}

Months = dict[str, dict[str, dict[str, float]]]  # "2026-11" -> service -> record type -> amount


class HistoryError(Exception):
    pass


@dataclass
class History:
    months: Months
    today: date
    currency: str = "USD"
    requests: int = 0
    warning: str = ""

    def visible(self) -> list[str]:
        """Months in order, without the empty ones before the account had any cost."""
        ordered = sorted(self.months)
        while ordered and not any(abs(x) >= 0.005 for x in self._amounts(ordered[0])):
            ordered.pop(0)
        return ordered

    def _amounts(self, month: str) -> list[float]:
        return [v for kinds in self.months[month].values() for v in kinds.values()]

    def spend(self, month: str) -> float:
        return sum(self.services(month).values())

    def credits(self, month: str) -> float:
        return sum(
            v for kinds in self.months[month].values() for k, v in kinds.items() if k in CREDITS
        )

    def services(self, month: str) -> dict[str, float]:
        return {
            service: sum(v for k, v in kinds.items() if k not in CREDITS)
            for service, kinds in self.months[month].items()
        }


def month_start(today: date, back: int) -> date:
    n = today.year * 12 + today.month - 1 - back
    return date(n // 12, n % 12 + 1, 1)


def label(d: date) -> str:
    return f"{d:%Y-%m}"


class CostHistory:
    def __init__(self, client, store: Path, today: date):
        self.client, self.store, self.today = client, store, today
        self.requests = 0
        self.currency = "USD"

    def _load(self) -> dict:
        try:
            raw = json.loads(self.store.read_text())
        except FileNotFoundError:
            return {"months": {}, "refreshed": "", "currency": "USD"}
        except (OSError, ValueError, TypeError) as e:
            raise HistoryError(f"cannot read saved history {self.store}: {e}") from e
        if not isinstance(raw, dict) or not isinstance(raw.get("months"), dict):
            raise HistoryError(f"saved history {self.store} is damaged; move it aside and retry")
        return raw

    def _save(self, months: Months) -> None:
        """Write to one side first: these months may no longer be available from AWS."""
        self.store.parent.mkdir(parents=True, exist_ok=True)
        temp = self.store.with_suffix(f".{uuid.uuid4().hex}.tmp")
        content = {
            "months": months,
            "refreshed": self.today.isoformat(),
            "currency": self.currency,
        }
        temp.write_text(json.dumps(content, indent=1))
        temp.replace(self.store)

    def _fetch(self, count: int) -> Months:
        months: Months = {}
        kwargs = {
            "TimePeriod": {
                "Start": month_start(self.today, count - 1).isoformat(),
                "End": (self.today + timedelta(days=1)).isoformat(),
            },
            "Granularity": "MONTHLY",
            "Metrics": ["UnblendedCost"],
            "GroupBy": [
                {"Type": "DIMENSION", "Key": "SERVICE"},
                {"Type": "DIMENSION", "Key": "RECORD_TYPE"},
            ],
        }
        while True:
            self.requests += 1
            page = self.client.get_cost_and_usage(**kwargs)
            for period in page["ResultsByTime"]:
                month = months.setdefault(
                    period["TimePeriod"]["Start"][:7], defaultdict(lambda: defaultdict(float))
                )
                for g in period["Groups"]:
                    service, kind = g["Keys"]
                    cost = g["Metrics"]["UnblendedCost"]
                    month[service][kind] += float(cost["Amount"])
                    self.currency = cost.get("Unit") or self.currency
            if not page.get("NextPageToken"):
                break
            kwargs["NextPageToken"] = page["NextPageToken"]
        return json.loads(json.dumps(months))

    def _fetch_deepest(self, have: Months) -> Months:
        def missing(count: int) -> bool:
            return any(label(month_start(self.today, n)) not in have for n in range(count))

        if missing(MAX_MONTHS):
            try:
                return self._fetch(MAX_MONTHS)
            except ClientError as e:  # more than 14 months needs a setting in the console
                if e.response["Error"]["Code"] != "ValidationException":
                    raise
        older = any(
            label(month_start(self.today, n)) not in have
            for n in range(REFRESH_MONTHS, DEFAULT_MONTHS)
        )
        return self._fetch(DEFAULT_MONTHS if older else REFRESH_MONTHS)

    def get(self) -> History:
        saved = self._load()
        months, warning = saved["months"], ""
        self.currency = saved.get("currency", "USD")
        if saved.get("refreshed") != self.today.isoformat():
            try:
                months = {**months, **self._fetch_deepest(months)}
            except AWS_ERRORS as e:
                reason = self._explain(e)
                if not months:
                    raise HistoryError(reason) from e
                warning = f"showing saved data only: {reason}"
            else:
                try:
                    self._save(months)
                except OSError as e:
                    warning = f"could not save cost history, so it will be fetched again: {e}"
        return History(months, self.today, self.currency, self.requests, warning)

    @staticmethod
    def _explain(e: Exception) -> str:
        text = explain(e)
        if "not enabled for cost explorer" in text.lower() or "DataUnavailable" in text:
            text += (
                ". Open Cost Explorer once in the AWS console to turn it on; "
                "the first data takes about 24 hours."
            )
        return text
