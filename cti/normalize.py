"""Stage 2: turn every raw feed into STIX 2.1 objects.

- KEV entries become Vulnerability objects.
- ThreatFox and MISP values become Indicator objects (with valid_until).
- MISP events and CERT-Bund advisories become Report objects.
Anything malformed or on the never-block list goes to quarantine and is not used later.

Output: work/stix/bundle.json, work/stix/bundle.sha256, work/quarantine.json
"""
import ipaddress
import json
import re

import stix2

from .common import (ROOT, days, iso, parse_time, read_json, sha256_file, settings,
                     stable_id, write_json, write_text)

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$")
ATTACK_TAG_RE = re.compile(r"(T\d{4}(?:\.\d{3})?)\"?$")


def load_never_block() -> list:
    lines = (ROOT / "config" / "never_block.txt").read_text(encoding="utf-8").splitlines()
    return [line.strip().lower() for line in lines if line.strip() and not line.startswith("#")]


def is_never_block(value: str, never_block: list) -> bool:
    value = value.lower()
    for entry in never_block:
        if "/" in entry:
            try:
                if ipaddress.ip_address(value) in ipaddress.ip_network(entry):
                    return True
            except ValueError:
                continue
        elif value == entry or value.endswith("." + entry):
            return True
    return False


def indicator_pattern(ioc_type: str, value: str) -> tuple:
    """Return (stix pattern, clean value) or raise ValueError with a plain reason."""
    if ioc_type in ("ip:port", "ip-dst", "ip"):
        ip = value.split(":")[0]
        ipaddress.ip_address(ip)  # raises ValueError for 999.x.x.x
        return f"[ipv4-addr:value = '{ip}']", ip
    if ioc_type in ("domain", "hostname"):
        if not DOMAIN_RE.match(value.lower()):
            raise ValueError(f"not a valid domain: {value}")
        return f"[domain-name:value = '{value.lower()}']", value.lower()
    if ioc_type in ("sha256_hash", "sha256"):
        if not re.fullmatch(r"[0-9a-fA-F]{64}", value):
            raise ValueError("not a SHA-256 hash")
        return f"[file:hashes.'SHA-256' = '{value.lower()}']", value.lower()
    raise ValueError(f"unsupported indicator type: {ioc_type}")


def platform_of(malware: str) -> str:
    """abuse.ch names malware like win.xxx / elf.xxx / osx.xxx."""
    prefix = (malware or "").split(".")[0]
    return {"win": "windows", "elf": "linux", "osx": "macos", "apk": "android"}.get(prefix, "unknown")


def make(cls, **kwargs):
    """Remember how to build a STIX object; it is built once, at the end of the stage."""
    return (cls, kwargs)


class Builder:
    """Collects STIX objects and quarantined items for one run."""

    def __init__(self, health):
        self.health = health
        self.objects = {}
        self.quarantine = []
        self.never_block = load_never_block()
        self.valid_days = settings()["indicator_valid_days"]

    def source_props(self, source, fetched_at, url=None):
        return {
            "x_source": source,
            "x_source_url": url,
            "x_fetched_at": fetched_at,
            "x_source_stale": self.health[source]["status"] == "STALE",
        }

    def reject(self, source, item_id, value, reason):
        self.quarantine.append({"source": source, "item": item_id, "value": value, "reason": reason})

    def add_indicator(self, source, item_id, ioc_type, value, first_seen, fetched_at, extra):
        try:
            pattern, clean = indicator_pattern(ioc_type, value)
        except ValueError as error:
            return self.reject(source, item_id, value, f"malformed: {error}")
        if is_never_block(clean, self.never_block):
            return self.reject(source, item_id, value, "matches never-block list (own asset or resolver)")
        sid = stable_id("indicator", pattern)
        if sid in self.objects:  # same value from a second source: keep one object
            kwargs = self.objects[sid][1]
            kwargs["x_also_seen_in"] = sorted(set(kwargs.get("x_also_seen_in", []) + [source]))
            for key, value in extra.items():  # e.g. ATT&CK ids from MISP
                kwargs.setdefault(key, value)
            return sid
        start = parse_time(first_seen)
        self.objects[sid] = make(stix2.Indicator,
            id=sid, created=iso(start), modified=iso(start), name=f"{ioc_type} {clean}",
            pattern=pattern, pattern_type="stix", valid_from=iso(start),
            valid_until=iso(start + days(self.valid_days)), indicator_types=["malicious-activity"],
            allow_custom=True, x_value=clean, **extra, **self.source_props(source, fetched_at))
        return sid


def from_kev(b, raw):
    fetched = raw["fetched_at"]
    for v in raw["data"].get("vulnerabilities", []):
        cve = v.get("cveID", "")
        if not CVE_RE.match(cve):
            b.reject("cisa_kev", cve, cve, "malformed CVE id")
            continue
        sid = stable_id("vulnerability", cve)
        b.objects[sid] = make(stix2.Vulnerability,
            id=sid, created=iso(parse_time(v["dateAdded"])), modified=iso(parse_time(v["dateAdded"])),
            name=cve, description=v.get("shortDescription", ""),
            external_references=[{"source_name": "cve", "external_id": cve}],
            allow_custom=True, x_vendor=v["vendorProject"], x_product=v["product"],
            x_vuln_name=v.get("vulnerabilityName", ""), x_kev_date_added=v["dateAdded"],
            x_kev_due_date=v.get("dueDate"), x_known_ransomware=v.get("knownRansomwareCampaignUse"),
            **b.source_props("cisa_kev", fetched,
                             "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"))


def from_threatfox(b, raw):
    for item in raw["data"].get("data", []) or []:
        b.add_indicator("threatfox", item.get("id"), item.get("ioc_type"), item.get("ioc", ""),
                        item.get("first_seen"), raw["fetched_at"], {
                            "x_threat_type": item.get("threat_type"),
                            "x_malware": item.get("malware_printable"),
                            "x_platform": platform_of(item.get("malware")),
                            "x_confidence": item.get("confidence_level"),
                        })


def from_misp(b, raw):
    for wrapper in raw["data"].get("events", []):
        event = wrapper["Event"]
        tags = [t["name"] for t in event.get("Tag", [])]
        attack_ids = [m.group(1) for t in tags if (m := ATTACK_TAG_RE.search(t))]
        refs = []
        for attr in event.get("Attribute", []):
            if not attr.get("to_ids"):
                continue
            sid = b.add_indicator("misp_open", attr["uuid"], attr["type"], attr["value"], event["date"],
                                  raw["fetched_at"], {"x_threat_type": "campaign", "x_platform": "windows",
                                                      "x_attack_ids": attack_ids, "x_campaign": event["info"]})
            if sid:
                refs.append(sid)
        if not refs:
            b.reject("misp_open", event["uuid"], event["info"], "event has no usable indicators")
            continue
        sid = stable_id("report", "misp", event["uuid"])
        b.objects[sid] = make(stix2.Report,
            id=sid, created=iso(parse_time(event["date"])), modified=iso(parse_time(event["date"])),
            name=event["info"], published=iso(parse_time(event["date"])), object_refs=refs,
            report_types=["campaign"], labels=[t for t in tags if t.startswith("tlp:")],
            allow_custom=True, x_attack_ids=attack_ids, **b.source_props("misp_open", raw["fetched_at"]))


def from_certbund(b, raw):
    for adv in raw["data"].get("advisories", []):
        refs = [stable_id("vulnerability", c) for c in adv.get("cves", []) if stable_id("vulnerability", c) in b.objects]
        if not refs:
            b.reject("certbund", adv["id"], adv["title"], "advisory names no CVE we hold; kept out of the bundle")
            continue
        sid = stable_id("report", "certbund", adv["id"])
        b.objects[sid] = make(stix2.Report,
            id=sid, created=iso(parse_time(adv["published"])), modified=iso(parse_time(adv["published"])),
            name=f"{adv['id']}: {adv['title']}", published=iso(parse_time(adv["published"])),
            object_refs=refs, report_types=["vulnerability"], allow_custom=True,
            x_advisory_id=adv["id"], x_risk=adv.get("risk"), x_synthetic=True,
            **b.source_props("certbund", raw["fetched_at"]))


PARSERS = {"cisa_kev": from_kev, "threatfox": from_threatfox, "misp_open": from_misp, "certbund": from_certbund}


def run(ctx) -> dict:
    health = read_json(ctx.path("feed_health.json"))
    b = Builder(health)
    for name in ["cisa_kev", "threatfox", "misp_open", "certbund"]:  # KEV first: CERT-Bund refers to it
        raw = read_json(ctx.path("raw", f"{name}.json"))
        if not raw:
            continue  # MISSING source: nothing to normalise, the report says so
        try:
            PARSERS[name](b, raw)
        except Exception as error:  # a broken feed format must not stop the other feeds
            b.reject(name, "*", "*", f"parser failed: {error}")
    # stix2 validates each object here. We write the JSON ourselves: the library's
    # pretty printer took minutes on the full live KEV catalog (about 1,800 objects).
    objects = [json.loads(cls(**kwargs).serialize()) for cls, kwargs in b.objects.values()]
    bundle = {"type": "bundle", "id": stable_id("bundle", ctx.as_of.isoformat()), "objects": objects}
    path = write_json(ctx.path("stix", "bundle.json"), bundle)
    write_text(ctx.path("stix", "bundle.sha256"), sha256_file(path) + "  bundle.json\n")
    write_json(ctx.path("quarantine.json"), b.quarantine)
    return {"objects": len(b.objects), "quarantined": len(b.quarantine)}
