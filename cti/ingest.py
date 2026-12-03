"""Stage 1: collect feeds.

For each source in config/sources.yaml:
- offline (default): read the fixture snapshot shipped in data/fixtures/feeds/
- --live: fetch the public feed (only sources that support it)
Every good copy is also saved as the "last good cache".
If a feed fails, the cache is used. If the copy is older than max_age_hours,
the source is marked STALE. Nothing is ever invented.

Output: work/raw/<source>.json and work/feed_health.json
"""
import json
import os
import urllib.request

from .common import ROOT, PipelineError, iso, load_yaml, parse_time, read_json, write_json

OK, CACHED, STALE, MISSING = "OK", "CACHED", "STALE", "MISSING"


def load_sources() -> list:
    return load_yaml(ROOT / "config" / "sources.yaml")["sources"]


def fetch_live(source: dict) -> dict:
    """Fetch one public feed. Raises on any problem so the caller can fall back to cache."""
    url = source.get("live_url")
    if not url:
        raise PipelineError("no live fetch for this source in v1")
    headers = {"User-Agent": "cti-pipeline-lab/0.1"}
    body = None
    if source["kind"] == "threatfox":
        key = os.environ.get(source.get("live_needs_env", ""), "")
        if not key:
            raise PipelineError("live fetch needs ABUSECH_AUTH_KEY (free key from abuse.ch)")
        headers["Auth-Key"] = key
        body = json.dumps({"query": "get_iocs", "days": 1}).encode()
    request = urllib.request.Request(url, data=body, headers=headers)
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.loads(response.read().decode("utf-8"))


def collect_one(ctx, source: dict, snapshot: dict) -> dict:
    name = source["name"]
    cache_path = ctx.path("cache", f"{name}.json")
    note = ""
    try:
        if name in ctx.feeds_down:
            raise PipelineError("feed unreachable (simulated outage)")
        if ctx.live and source.get("live_url"):
            data, fetched_at = fetch_live(source), iso(ctx.as_of)
        else:
            data = read_json(ROOT / source["fixture"])
            fetched_at = snapshot[name]
            if ctx.live:
                note = "no live fetch for this source in v1, offline fixture used"
        copy = {"source": name, "fetched_at": fetched_at, "data": data}
        write_json(cache_path, copy)
        status = OK
    except Exception as error:  # any failure: fall back to the last good copy
        copy = read_json(cache_path)
        status = CACHED if copy else MISSING
        note = f"{error}; " + ("using last good cache" if copy else "no cache, nothing ingested")

    age_hours = None
    if copy:
        age_hours = round((ctx.as_of - parse_time(copy["fetched_at"])).total_seconds() / 3600, 1)
        if age_hours > source["max_age_hours"]:
            status = STALE
            note = (note + "; " if note else "") + f"older than {source['max_age_hours']} h"
        write_json(ctx.path("raw", f"{name}.json"), copy)
    else:
        ctx.path("raw", f"{name}.json").unlink(missing_ok=True)

    return {
        "source": name,
        "title": source["title"],
        "status": status,
        "fetched_at": copy["fetched_at"] if copy else None,
        "age_hours": age_hours,
        "max_age_hours": source["max_age_hours"],
        "licence_status": source["licence_status"],
        "note": note,
    }


def run(ctx) -> dict:
    snapshot = read_json(ROOT / "data" / "fixtures" / "feeds" / "snapshot.json")
    health = {s["name"]: collect_one(ctx, s, snapshot) for s in load_sources()}
    write_json(ctx.path("feed_health.json"), health)
    return health
