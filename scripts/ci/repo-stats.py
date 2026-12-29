#!/usr/bin/env python3
"""Daily repository statistics, kept as CSV history in the private SECOTRON/repo-stats repository.

GitHub keeps traffic (views, clones, referrers, popular paths) for 14 days only, and release
downloads as a running total without history. This script merges today's numbers into the
CSV files in STATS_DIR and writes the result to OUT_DIR:

  views.csv        date,count,uniques                  (per day, upserted)
  clones.csv       date,count,uniques                  (per day, upserted)
  referrers.csv    date,referrer,count,uniques         (14-day totals as seen on date)
  paths.csv        date,path,count,uniques             (14-day totals as seen on date)
  downloads.csv    date,tag,asset,downloads            (running totals on date)
  chocolatey.csv   date,version,version_downloads,package_downloads

Environment:
  REPO            owner/name
  GITHUB_TOKEN    reads releases (the workflow token is enough)
  TRAFFIC_TOKEN   fine-grained token with "Administration: read" on the repo; without it the
                  traffic files are left unchanged and a warning is printed
  CHOCO_PACKAGE   Chocolatey package id (optional)
  STATS_DIR       existing CSV files (may be empty or missing)
  OUT_DIR         where the merged CSV files and summary.md go
  GA_MEASUREMENT_ID, GA_API_SECRET
                  optional: also send the daily numbers to Google Analytics 4
                  (Measurement Protocol) as events
"""

import csv
import datetime as dt
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

API = "https://api.github.com"
TODAY = dt.datetime.now(dt.timezone.utc).date().isoformat()


def warn(msg):
    print(f"::warning::{msg}")


def get_json(url, token=None, accept="application/vnd.github+json"):
    req = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": "repo-stats"})
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def read_csv(path):
    if not os.path.exists(path):
        return []
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def write_csv(path, fields, rows):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, lineterminator="\n")
        w.writeheader()
        for row in rows:
            w.writerow({k: row.get(k, "") for k in fields})


def upsert_daily(old, new, key="date"):
    """Merge per-day rows; the API's latest value for a day wins."""
    merged = {r[key]: r for r in old}
    for r in new:
        merged[r[key]] = r
    return [merged[k] for k in sorted(merged)]


def replace_snapshot(old, new):
    """Replace today's snapshot rows (re-runs on the same day stay idempotent)."""
    return [r for r in old if r["date"] != TODAY] + new


def main():
    repo = os.environ["REPO"]
    gh_token = os.environ.get("GITHUB_TOKEN") or None
    traffic_token = os.environ.get("TRAFFIC_TOKEN") or None
    choco_id = os.environ.get("CHOCO_PACKAGE", "")
    src = os.environ.get("STATS_DIR", "stats")
    out = os.environ.get("OUT_DIR", "out")
    os.makedirs(out, exist_ok=True)
    summary = [f"## Repository statistics ({TODAY})", ""]
    events = []

    def carry(name):
        """Copy a file unchanged when this run could not refresh it."""
        rows = read_csv(os.path.join(src, name))
        if rows:
            write_csv(os.path.join(out, name), list(rows[0].keys()), rows)

    # Traffic: needs a token with Administration read on the repository.
    if traffic_token:
        base = f"{API}/repos/{repo}/traffic"
        for kind in ("views", "clones"):
            data = get_json(f"{base}/{kind}?per=day", traffic_token)
            new = [
                {"date": d["timestamp"][:10], "count": d["count"], "uniques": d["uniques"]}
                for d in data.get(kind, [])
            ]
            rows = upsert_daily(read_csv(os.path.join(src, f"{kind}.csv")), new)
            write_csv(os.path.join(out, f"{kind}.csv"), ["date", "count", "uniques"], rows)
            summary.append(f"- {kind.capitalize()}, last 14 days: {data.get('count', 0)} ({data.get('uniques', 0)} unique)")
            events.append({"name": f"github_{kind}", "params": {"value": data.get("count", 0), "uniques": data.get("uniques", 0)}})

        refs = get_json(f"{base}/popular/referrers", traffic_token)
        new = [{"date": TODAY, "referrer": r["referrer"], "count": r["count"], "uniques": r["uniques"]} for r in refs]
        rows = replace_snapshot(read_csv(os.path.join(src, "referrers.csv")), new)
        write_csv(os.path.join(out, "referrers.csv"), ["date", "referrer", "count", "uniques"], rows)
        if refs:
            summary.append("- Top referrers: " + ", ".join(f"{r['referrer']} ({r['count']})" for r in refs[:5]))

        paths = get_json(f"{base}/popular/paths", traffic_token)
        new = [{"date": TODAY, "path": p["path"], "count": p["count"], "uniques": p["uniques"]} for p in paths]
        rows = replace_snapshot(read_csv(os.path.join(src, "paths.csv")), new)
        write_csv(os.path.join(out, "paths.csv"), ["date", "path", "count", "uniques"], rows)
    else:
        warn("TRAFFIC_TOKEN is not set: views, clones, referrers and paths were not refreshed")
        for name in ("views.csv", "clones.csv", "referrers.csv", "paths.csv"):
            carry(name)

    # Release downloads: running totals per asset.
    releases = get_json(f"{API}/repos/{repo}/releases?per_page=100", gh_token)
    new, total = [], 0
    for rel in releases:
        for a in rel.get("assets", []):
            new.append({"date": TODAY, "tag": rel["tag_name"], "asset": a["name"], "downloads": a["download_count"]})
            if a["name"].endswith((".msi", ".zip")):
                total += a["download_count"]
    rows = replace_snapshot(read_csv(os.path.join(src, "downloads.csv")), new)
    write_csv(os.path.join(out, "downloads.csv"), ["date", "tag", "asset", "downloads"], rows)
    summary.append(f"- Release downloads (MSI and ZIP, all releases): {total}")
    events.append({"name": "github_release_downloads", "params": {"value": total}})

    # Chocolatey: per-version and package totals from the community feed (OData).
    if choco_id:
        q = urllib.parse.quote(f"'{choco_id}'")
        url = f"https://community.chocolatey.org/api/v2/FindPackagesById()?id={q}"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "repo-stats"})
            with urllib.request.urlopen(req, timeout=30) as r:
                xml = r.read().decode("utf-8", "replace")
            new = []
            for entry in re.findall(r"<entry>(.*?)</entry>", xml, re.S):
                ver = re.search(r"<d:Version>([^<]+)", entry)
                vdl = re.search(r"<d:VersionDownloadCount[^>]*>(\d+)", entry)
                pdl = re.search(r"<d:DownloadCount[^>]*>(\d+)", entry)
                if ver:
                    new.append({
                        "date": TODAY,
                        "version": ver.group(1),
                        "version_downloads": vdl.group(1) if vdl else "",
                        "package_downloads": pdl.group(1) if pdl else "",
                    })
            rows = replace_snapshot(read_csv(os.path.join(src, "chocolatey.csv")), new)
            write_csv(os.path.join(out, "chocolatey.csv"), ["date", "version", "version_downloads", "package_downloads"], rows)
            if new:
                pkg = new[0]["package_downloads"] or "0"
                summary.append(f"- Chocolatey downloads ({choco_id}): {pkg}")
                events.append({"name": "chocolatey_downloads", "params": {"value": int(pkg)}})
        except urllib.error.URLError as e:
            warn(f"Chocolatey feed not reachable: {e}")
            carry("chocolatey.csv")

    # Optional: the same numbers as Google Analytics 4 events.
    ga_id, ga_secret = os.environ.get("GA_MEASUREMENT_ID"), os.environ.get("GA_API_SECRET")
    if ga_id and ga_secret and events:
        url = "https://www.google-analytics.com/mp/collect?" + urllib.parse.urlencode(
            {"measurement_id": ga_id, "api_secret": ga_secret}
        )
        body = json.dumps({"client_id": "github-repo-stats", "events": events}).encode()
        req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
        try:
            urllib.request.urlopen(req, timeout=30).close()
            summary.append(f"- Sent {len(events)} events to Google Analytics")
        except urllib.error.URLError as e:
            warn(f"Google Analytics Measurement Protocol failed: {e}")

    with open(os.path.join(out, "summary.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(summary) + "\n")
    print("\n".join(summary))
    return 0


if __name__ == "__main__":
    sys.exit(main())
