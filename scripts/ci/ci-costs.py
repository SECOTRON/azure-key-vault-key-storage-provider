#!/usr/bin/env python3
"""What the Azure CI tests cost: month to date and last month, per resource group, service,
workflow and meter, plus the GitHub Actions job minutes per workflow.

The CI subscription runs on Microsoft partner credits (pricing model "Credit"): Cost Management
reports every cost as 0 there, while the credit is consumed at market price. So this script sums
the usage quantity per meter (Cost Management, one query per resource group, which needs only
Cost Management Reader on those groups) and prices it with the public Azure Retail Prices API
(pay-as-you-go list price, first tier). The billed cost Cost Management reports is shown too.

Writes:
  $OUT_DIR/ci-costs.json      machine-readable result
  $OUT_DIR/ci-cost-badge.json shields.io endpoint badge (last full month, else month to date)
  the job summary ($GITHUB_STEP_SUMMARY, or stdout when run locally)

Env: ARM_SUBSCRIPTION_ID, COST_RESOURCE_GROUPS (space-separated), CURRENCY (default EUR),
     OUT_DIR (default .), GITHUB_TOKEN + GITHUB_REPOSITORY (optional: workflow names and minutes)
Auth: the Azure CLI login (az account get-access-token).
"""

import datetime as dt
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict

API = "https://management.azure.com"
PRICES = "https://prices.azure.com/api/retail/prices"
SYMBOL = {"EUR": "€", "USD": "$", "GBP": "£"}


def http(url, data=None, headers=None, tries=6):
    """JSON request with backoff on 429/5xx (Cost Management allows few queries per minute)."""
    body = json.dumps(data).encode() if data is not None else None
    hdrs = {"Content-Type": "application/json", **(headers or {})}
    for attempt in range(tries):
        req = urllib.request.Request(url, data=body, headers=hdrs, method="POST" if body else "GET")
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                return json.load(resp)
        except urllib.error.HTTPError as err:
            if err.code not in (429, 500, 502, 503, 504) or attempt == tries - 1:
                detail = err.read().decode(errors="replace")[:500]
                raise RuntimeError(f"{err.code} from {url.split('?')[0]}: {detail}") from None
            wait = int(err.headers.get("Retry-After") or err.headers.get(
                "x-ms-ratelimit-microsoft.costmanagement-entity-retry-after") or 0)
            time.sleep(max(wait, 10 * (attempt + 1)))
    raise RuntimeError("unreachable")


def azure_token():
    return subprocess.run(
        ["az", "account", "get-access-token", "--resource", API, "--query", "accessToken", "-o", "tsv"],
        check=True, capture_output=True, text=True).stdout.strip()


def periods(today):
    first = today.replace(day=1)
    last_end = first - dt.timedelta(days=1)
    return {
        "last_month": (last_end.replace(day=1), last_end),
        "month_to_date": (first, today),
    }


def cost_query(token, sub, rg, start, end, kind, grouping, measure):
    url = (f"{API}/subscriptions/{sub}/resourceGroups/{rg}"
           "/providers/Microsoft.CostManagement/query?api-version=2023-11-01")
    body = {
        "type": kind,
        "timeframe": "Custom",
        "timePeriod": {"from": f"{start}T00:00:00Z", "to": f"{end}T23:59:59Z"},
        "dataset": {"granularity": "None",
                    "aggregation": {"total": {"name": measure, "function": "Sum"}},
                    "grouping": grouping},
    }
    rows, cols = [], None
    while url:
        res = http(url, body, {"Authorization": f"Bearer {token}"})
        cols = [c["name"] for c in res["properties"]["columns"]]
        rows += [dict(zip(cols, r)) for r in res["properties"]["rows"]]
        url = res["properties"].get("nextLink")
    return rows


def retail_prices(meter_ids, currency):
    """meterId -> (first-tier unit price, unit of measure), pay-as-you-go consumption price."""
    prices = {}
    ids = sorted(meter_ids)
    for i in range(0, len(ids), 10):
        flt = " or ".join(f"meterId eq '{m}'" for m in ids[i:i + 10])
        url = f"{PRICES}?currencyCode='{currency}'&$filter=" + urllib.parse.quote(
            f"isPrimaryMeterRegion eq true and ({flt})")
        while url:
            res = http(url)
            for item in res.get("Items", []):
                if item.get("type") != "Consumption":
                    continue
                key = item["meterId"]
                cur = prices.get(key)
                if cur is None or item["tierMinimumUnits"] < cur[2]:
                    prices[key] = (item["retailPrice"], item["unitOfMeasure"], item["tierMinimumUnits"])
            url = res.get("NextPageLink")
    return {k: (v[0], v[1]) for k, v in prices.items()}


def github(path, token):
    repo = os.environ["GITHUB_REPOSITORY"]
    return http(f"https://api.github.com/repos/{repo}/{path}",
                headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                         "X-GitHub-Api-Version": "2022-11-28"})


def actions_runs(token, start, end):
    """All workflow runs created in [start, end] with their job minutes (runner time)."""
    runs, page = [], 1
    while True:
        res = github(f"actions/runs?per_page=100&page={page}&created={start}..{end}", token)
        runs += res["workflow_runs"]
        if len(res["workflow_runs"]) < 100:
            break
        page += 1
    out = []
    for run in runs:
        minutes, jpage = 0.0, 1
        while True:
            res = github(f"actions/runs/{run['id']}/attempts/{run['run_attempt']}/jobs?per_page=100&page={jpage}", token)
            for job in res["jobs"]:
                if job.get("started_at") and job.get("completed_at"):
                    t0 = dt.datetime.fromisoformat(job["started_at"].replace("Z", "+00:00"))
                    t1 = dt.datetime.fromisoformat(job["completed_at"].replace("Z", "+00:00"))
                    minutes += max((t1 - t0).total_seconds(), 0) / 60
            if len(res["jobs"]) < 100:
                break
            jpage += 1
        # Dependabot runs are named after each update; count them as one workflow.
        name = "Dependabot" if run.get("path", "").startswith("dynamic/dependabot") else run["name"]
        out.append({"id": run["id"], "workflow": name, "minutes": minutes})
    return out


def workflow_of(run_id_tag, names):
    """run_id tag (gh<run id>-<attempt>-<suffix>) -> workflow name."""
    if not run_id_tag:
        return "persistent (no run)"
    m = re.match(r"^gh(\d+)-\d+-(.+)$", run_id_tag)
    if not m:
        return f"other ({run_id_tag})"
    if int(m.group(1)) in names:
        return names[int(m.group(1))]
    return {"soak": "VM soak", "ent": "VM tests (enterprise)"}.get(m.group(2), "VM tests")


def money(value, currency):
    return f"{SYMBOL.get(currency, currency + ' ')}{value:,.2f}"


def main():
    sub = os.environ["ARM_SUBSCRIPTION_ID"]
    groups = os.environ["COST_RESOURCE_GROUPS"].split()
    currency = os.environ.get("CURRENCY", "EUR")
    out_dir = os.environ.get("OUT_DIR", ".")
    gh_token = os.environ.get("GITHUB_TOKEN")
    today = dt.datetime.now(dt.timezone.utc).date()
    token = azure_token()

    result = {"generated": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
              "currency": currency, "resource_groups": groups,
              "pricing": "usage quantity x Azure Retail Prices (pay-as-you-go list price, first tier)",
              "periods": {}}
    usage, errors = {}, []
    for name, (start, end) in periods(today).items():
        usage[name] = []
        billed = 0.0
        for rg in groups:
            try:
                rows = cost_query(token, sub, rg, start, end, "Usage", [
                    {"type": "Dimension", "name": "ResourceGuid"},
                    {"type": "Dimension", "name": "Meter"},
                    {"type": "Dimension", "name": "ServiceName"},
                    {"type": "TagKey", "name": "run_id"}], "UsageQuantity")
                billed += sum(r["Cost"] for r in cost_query(
                    token, sub, rg, start, end, "ActualCost", [], "Cost"))
            except RuntimeError as err:
                errors.append(f"{rg} ({name}): {err}")
                continue
            for r in rows:
                usage[name].append({"rg": rg, "meter_id": r["ResourceGuid"], "meter": r["Meter"],
                                    "service": r["ServiceName"], "run_id": r.get("TagValue") or "",
                                    "quantity": r["UsageQuantity"]})
        result["periods"][name] = {"from": str(start), "to": str(end), "billed": round(billed, 2)}

    prices = retail_prices({u["meter_id"] for p in usage.values() for u in p}, currency)

    runs = {}
    if gh_token and os.environ.get("GITHUB_REPOSITORY"):
        for name, (start, end) in periods(today).items():
            try:
                runs[name] = actions_runs(gh_token, start, end)
            except RuntimeError as err:
                errors.append(f"GitHub Actions ({name}): {err}")
    names = {r["id"]: r["workflow"] for p in runs.values() for r in p}

    for name, rows in usage.items():
        p = result["periods"][name]
        by = {k: defaultdict(float) for k in ("resource_group", "service", "workflow")}
        meters = defaultdict(lambda: {"quantity": 0.0, "cost": 0.0})
        unpriced = set()
        for u in rows:
            price, unit = prices.get(u["meter_id"], (None, None))
            if price is None:
                unpriced.add(u["meter"])
                price = 0.0
            cost = u["quantity"] * price
            by["resource_group"][u["rg"]] += cost
            by["service"][u["service"]] += cost
            by["workflow"][workflow_of(u["run_id"], names)] += cost
            m = meters[(u["service"], u["meter"], unit)]
            m["quantity"] += u["quantity"]
            m["cost"] += cost
        p["list_price"] = round(sum(by["service"].values()), 2)
        for k, v in by.items():
            p[f"by_{k}"] = {n: round(c, 2) for n, c in sorted(v.items(), key=lambda x: -x[1])}
        p["meters"] = [{"service": s, "meter": m, "unit": u, "quantity": round(v["quantity"], 4),
                        "cost": round(v["cost"], 2)}
                       for (s, m, u), v in sorted(meters.items(), key=lambda x: -x[1]["cost"])]
        p["unpriced_meters"] = sorted(unpriced)
        if name in runs:
            wf = defaultdict(lambda: {"runs": 0, "job_minutes": 0.0})
            for r in runs[name]:
                wf[r["workflow"]]["runs"] += 1
                wf[r["workflow"]]["job_minutes"] += r["minutes"]
            p["actions"] = {n: {"runs": v["runs"], "job_minutes": round(v["job_minutes"])}
                            for n, v in sorted(wf.items(), key=lambda x: -x[1]["job_minutes"])}
    result["errors"] = errors

    # Badge: last full month once it has usage, else month to date.
    last, mtd = result["periods"]["last_month"], result["periods"]["month_to_date"]
    if last["meters"]:
        when = dt.date.fromisoformat(last["from"]).strftime("%b %Y")
        badge_value = last["list_price"]
    else:
        when = dt.date.fromisoformat(mtd["from"]).strftime("%b %Y") + " so far"
        badge_value = mtd["list_price"]
    badge = {"schemaVersion": 1, "label": "Azure CI cost",
             "message": f"{money(badge_value, currency)} · {when}",
             "color": "blue"}

    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "ci-costs.json"), "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)
    with open(os.path.join(out_dir, "ci-cost-badge.json"), "w", encoding="utf-8") as f:
        json.dump(badge, f)

    write_summary(result, currency)
    # Missing data is a failure: the numbers would silently be too low.
    return 1 if errors else 0


def write_summary(result, currency):
    out = ["## Azure CI cost", "",
           f"List price of the usage in {', '.join(f'`{g}`' for g in result['resource_groups'])} "
           "(pay-as-you-go retail price, first tier). The subscription runs on partner credits, "
           "so the billed amount is what Cost Management reports after credits.", "",
           "| Period | List price | Billed |", "| --- | ---: | ---: |"]
    for name, p in result["periods"].items():
        label = name.replace("_", " ").capitalize()
        out.append(f"| {label} ({p['from']} – {p['to']}) | **{money(p['list_price'], currency)}** "
                   f"| {money(p['billed'], currency)} |")
    for name, p in result["periods"].items():
        label = name.replace("_", " ").capitalize()
        out += ["", f"### {label}", ""]
        if not p["meters"]:
            out.append("No Azure usage in these resource groups.")
        for key, title in (("by_workflow", "Workflow"), ("by_resource_group", "Resource group"),
                           ("by_service", "Service")):
            if p[key]:
                out += [f"| {title} | Cost |", "| --- | ---: |"]
                out += [f"| {n} | {money(c, currency)} |" for n, c in p[key].items()]
                out.append("")
        if p.get("actions"):
            out += ["| GitHub Actions workflow | Runs | Job minutes |", "| --- | ---: | ---: |"]
            out += [f"| {n} | {v['runs']} | {v['job_minutes']:,} |" for n, v in p["actions"].items()]
            out += ["", "Public repository: GitHub-hosted runner minutes are free.", ""]
        if p["meters"]:
            out += ["<details><summary>Meters</summary>", "",
                    "| Service | Meter | Quantity | Unit | Cost |", "| --- | --- | ---: | --- | ---: |"]
            out += [f"| {m['service']} | {m['meter']} | {m['quantity']:g} | {m['unit'] or '?'} "
                    f"| {money(m['cost'], currency)} |" for m in p["meters"] if m["cost"] >= 0.005]
            out += ["", "</details>"]
        if p["unpriced_meters"]:
            out += ["", "No retail price for: " + ", ".join(p["unpriced_meters"])]
    if result["errors"]:
        out += ["", "### Errors", ""] + [f"- {e}" for e in result["errors"]]
    text = "\n".join(out) + "\n"
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as f:
            f.write(text)
    else:
        sys.stdout.write(text)


if __name__ == "__main__":
    sys.exit(main())
