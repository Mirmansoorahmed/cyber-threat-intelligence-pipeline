"""Stage 8: the weekly Lagebild (one exec page + a technical annex) in Markdown.

The report always ships. If inputs are stale or missing, it says DEGRADED at the
top and lists why. The optional LLM summary is added only after the citation
check; if too many sentences fail, the plain (deterministic) text ships alone.

Output: work/report/lagebild-<year>-W<week>.md (and .html with --html,
.pdf with --pdf; the PDF needs the optional WeasyPrint extra: pip install -e ".[pdf]")
"""
import html
import json
import re
from zoneinfo import ZoneInfo

from . import citations, llm
from .common import read_json, settings, write_json, write_text


def berlin(ctx):
    return ctx.as_of.astimezone(ZoneInfo(settings()["timezone"]))


def degraded_reasons(health, scored, drafts) -> list:
    reasons = [f"{h['title']}: {h['status']} ({h['note']})" for h in health.values() if h["status"] in ("STALE", "MISSING")]
    reasons += [f"{h['title']}: served from cache ({h['note']})" for h in health.values() if h["status"] == "CACHED"]
    if scored["status"] != "ok":
        reasons.append(f"relevance scoring failed: {scored['reason']}. Nothing is prioritised, no drafts were made")
    elif scored.get("cmdb_stale"):
        reasons.append(f"CMDB export is {scored['cmdb_age_days']} days old: scores have low confidence")
    if drafts.get("skipped_stale"):
        reasons.append(f"{len(drafts['skipped_stale'])} in-scope item(s) from stale sources got no new draft")
    return reasons


def llm_section(ctx, top, objects, scores) -> tuple:
    """Return (lines for the exec page, check result or None)."""
    if ctx.llm == "off":
        return [], None
    try:
        text = llm.summarise(ctx.llm, top)
    except Exception as error:
        result = {"mode": ctx.llm, "error": str(error), "kept": [], "dropped": [], "used": False}
        return ["", f"*LLM summary unavailable ({error}); plain report only.*"], result
    result = citations.check(text, objects, scores)
    total = len(result["kept"]) + len(result["dropped"])
    ratio = len(result["dropped"]) / total if total else 1
    result.update({"mode": ctx.llm, "used": bool(result["kept"]) and ratio <= settings()["llm_max_drop_ratio"]})
    label = "replay text, no model" if ctx.llm == "replay" else "local model via Ollama"
    if not result["used"]:
        return ["", f"*LLM summary rejected: {len(result['dropped'])} of {total} sentences failed the citation check.*"], result
    lines = ["", f"**Summary ({label}; every sentence passed the citation check)**", ""]
    lines += [f"- {s}" for s in result["kept"]]
    lines.append(f"\n*{len(result['dropped'])} sentence(s) dropped by the citation check, listed in annex A6.*")
    return lines, result


def build(ctx) -> str:
    health = read_json(ctx.path("feed_health.json"), {})
    scored = read_json(ctx.path("mapped.json")) or read_json(ctx.path("scored.json"), {"status": "failed", "reason": "not run", "items": []})
    if read_json(ctx.path("scored.json"), {}).get("status") == "failed":
        scored = read_json(ctx.path("scored.json"))
    drafts = read_json(ctx.path("drafts.json"), {"drafts": [], "skipped_stale": []})
    quarantine = read_json(ctx.path("quarantine.json"), [])
    bundle = json.loads(ctx.path("stix", "bundle.json").read_text(encoding="utf-8"))
    objects = {o["id"]: o for o in bundle.get("objects", [])}
    scores = {i["stix_id"]: {"score": i["score"], "title": i["title"]} for i in scored["items"]}

    local = berlin(ctx)
    year, week, _ = local.isocalendar()
    reasons = degraded_reasons(health, scored, drafts)
    in_scope = [i for i in scored["items"] if i["in_scope"]]
    top = in_scope[:5]
    by_status = {}
    for d in drafts["drafts"]:
        by_status.setdefault(d["status"], []).append(d)

    out = [f"# Lagebild KW {week}/{year}: Havelbogen Logistik GmbH (fictional lab)", "",
           f"As of {local:%d %b %Y, %H:%M} (Europe/Berlin). Audience: CISO, SOC lead, ISMS owner.", ""]
    out.append(f"**Status: {'DEGRADED' if reasons else 'OK'}**")
    out += [f"- {r}" for r in reasons]
    out += ["", "## What matters to us this week", ""]
    if scored["status"] != "ok":
        out.append("No prioritised list this week: scoring failed (fail-closed). See annex A3 for unscored items.")
    elif not top:
        out.append("No item reached the relevance cut-off.")
    for n, i in enumerate(top, 1):
        why = "; ".join(r["why"] for r in i["reasons"] if r["points"] > 0)
        out.append(f"{n}. **{i['title']}**, score {i['score']}"
                   f"{' (low confidence)' if i['confidence'] == 'low' else ''}: {why}.")
    lines, llm_result = llm_section(ctx, top, objects, scores)
    out += lines
    out += ["", "## Decisions and tickets", ""]
    for status in ("accepted", "awaiting-review", "needs-tune", "rejected", "blocked", "expired"):
        for d in by_status.get(status, []):
            extra = ""
            if status == "accepted":
                extra = f" by {d['decided_by']} ({d['role']}); ticket {d['ticket_id']}: {d['ticket_status']}"
                if d.get("siem_status"):
                    extra += f"; SIEM: {d['siem_status']}"
            elif status == "blocked":
                extra = f": {d['blocked_reason']}"
            elif status == "awaiting-review":
                extra = f", expires {d['expires_at'][:10]}"
            elif d.get("decided_by"):
                extra = f" by {d['decided_by']}" + (f": {d['note']}" if d.get("note") else "")
            out.append(f"- `{d['draft_id']}` **{status}**: {d['title']}{extra}")
    if not drafts["drafts"]:
        out.append("- no drafts")
    out += ["", "Nothing is enabled in the SIEM by this pipeline. Accepted rules ship disabled; the SOC enables them.", ""]

    # ---------- technical annex
    out += ["---", "", "## Technical annex", "", "### A1. Feed health", "",
            "| Source | Status | Age (h) | Max (h) | Licence status | Note |", "|---|---|---|---|---|---|"]
    for h in health.values():
        out.append(f"| {h['title']} | {h['status']} | {h['age_hours']} | {h['max_age_hours']} | {h['licence_status']} | {h['note'] or '-'} |")
    out += ["", f"### A2. STIX bundle", "", f"{len(objects)} objects in `stix/bundle.json` "
            f"({sum(o['type'] == 'vulnerability' for o in objects.values())} vulnerabilities, "
            f"{sum(o['type'] == 'indicator' for o in objects.values())} indicators, "
            f"{sum(o['type'] == 'report' for o in objects.values())} reports).", ""]
    out += ["### A3. Relevance scores (cut-off " + str(scored.get("cutoff", "-")) + ")", "",
            "| Score | In scope | Item | ATT&CK | STIX id |", "|---|---|---|---|---|"]
    if scored["status"] != "ok":
        for o in objects.values():
            if o["type"] in ("vulnerability", "indicator"):
                out.append(f"| unscored | - | {o['name']} | - | `{o['id']}` |")
    for i in scored["items"]:
        attack = ", ".join(t["id"] for t in i.get("techniques", [])) or i.get("mapping_basis", "-")
        out.append(f"| {i['score']} | {'yes' if i['in_scope'] else 'no'} | {i['title']} | {attack} | `{i['stix_id']}` |")
    out += ["", "### A4. Quarantine", ""]
    out += [f"- {q['source']} `{q['value']}`: {q['reason']}" for q in quarantine] or ["- empty"]
    out += ["", "### A5. Rule drafts", "", "| Draft | Kind | Status | Compiled (KQL+SPL) | Fixtures (pos/neg, missed, false hits) |",
            "|---|---|---|---|---|"]
    for d in drafts["drafts"]:
        fx = d.get("fixture")
        fixture = f"{fx['positives']}/{fx['negatives']}, {fx['missed']}, {fx['false_hits']}" if fx else "n/a"
        out.append(f"| `{d['draft_id']}` | {d['kind']} | {d['status']} | {'yes' if d['compiled'] else 'n/a'} | {fixture} |")
    if llm_result is not None:
        out += ["", "### A6. LLM citation check", "", f"Mode: {llm_result['mode']}. Used: {llm_result['used']}.", ""]
        out += [f"- dropped: \"{x['sentence']}\" ({x['reason']})" for x in llm_result["dropped"]] or ["- nothing dropped"]
        write_json(ctx.path("report", "llm_check.json"), llm_result)
    out += ["", "*Sources: CISA KEV (CC0). abuse.ch, MISP and CERT-Bund items in offline mode are hand-made lab "
            "fixtures. MITRE ATT&CK® is a trademark of The MITRE Corporation.*", ""]
    return "\n".join(out), f"lagebild-{year}-W{week:02d}"


def inline(text: str) -> str:
    text = html.escape(text)
    text = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", text)
    text = re.sub(r"`(.+?)`", r"<code>\1</code>", text)
    return re.sub(r"(?<!\*)\*([^*]+)\*(?!\*)", r"<i>\1</i>", text)


def to_html(markdown_text: str, title: str) -> str:
    """Plain HTML for a browser or "print to PDF". Handles only what build() writes."""
    body, table = [], []
    for line in markdown_text.splitlines() + [""]:
        if line.startswith("|"):
            if not set(line) <= set("|-"):
                tag = "th" if not table else "td"
                cells = [c.strip() for c in line.strip("|").split("|")]
                table.append("<tr>" + "".join(f"<{tag}>{inline(c)}</{tag}>" for c in cells) + "</tr>")
            continue
        if table:
            body.append("<table>" + "".join(table) + "</table>")
            table = []
        for prefix, tag in (("### ", "h3"), ("## ", "h2"), ("# ", "h1")):
            if line.startswith(prefix):
                body.append(f"<{tag}>{inline(line[len(prefix):])}</{tag}>")
                break
        else:
            if line.startswith("- ") or re.match(r"^\d+\. ", line):
                body.append(f"<p class='item'>{inline(line)}</p>")
            elif line.strip() == "---":
                body.append("<hr>")
            elif line.strip():
                body.append(f"<p>{inline(line)}</p>")
    style = ("body{font-family:sans-serif;max-width:64rem;margin:2rem auto;line-height:1.45;color:#1b2a41}"
             "table{border-collapse:collapse;font-size:.85rem}td,th{border:1px solid #ccd;padding:.2rem .4rem}"
             "p{margin:.25rem 0}.item{margin-left:1rem}code{font-size:.8rem}")
    return (f"<!doctype html><meta charset='utf-8'><title>{html.escape(title)}</title>"
            f"<style>{style}</style>\n" + "\n".join(body) + "\n")


PRINT_CSS = """
@page { size: A4; margin: 18mm 16mm 18mm 16mm; font-family: "DejaVu Sans", sans-serif;
  @top-left { content: "Lagebild: Havelbogen Logistik GmbH (fictional lab)"; font-size: 8pt; color: #6b7a90; }
  @top-right { content: "TLP:CLEAR"; font-size: 8pt; color: #6b7a90; }
  @bottom-left { content: "MITRE ATT&CK is a registered trademark of The MITRE Corporation."; font-size: 7pt; color: #6b7a90; }
  @bottom-right { content: "Page " counter(page) " of " counter(pages); font-size: 8pt; color: #6b7a90; } }
body { font-family: "DejaVu Sans", sans-serif; font-size: 9.5pt; line-height: 1.4; color: #1b2a41; max-width: none; margin: 0; }
h1 { font-size: 17pt; color: #0b2545; border-bottom: 2.5pt solid #e0a100; padding-bottom: 4pt; }
h2 { font-size: 12.5pt; color: #0b2545; margin-top: 14pt; break-after: avoid; }
h2:nth-of-type(2) { break-before: page; }
h3 { font-size: 10.5pt; color: #13315c; break-after: avoid; }
table { border-collapse: collapse; width: 100%; font-size: 7.8pt; margin: 4pt 0 8pt; }
th { background: #0b2545; color: #fff; text-align: left; }
td, th { border: 0.5pt solid #c9d1dc; padding: 2pt 4pt; vertical-align: top; overflow-wrap: break-word; }
td:first-child, th:first-child { white-space: nowrap; }
tr { break-inside: avoid; }
code { font-size: 7.5pt; overflow-wrap: anywhere; }
"""


def to_pdf(html_text: str, path):
    """Render the HTML Lagebild to PDF with WeasyPrint (a real layout engine, optional extra)."""
    try:
        from weasyprint import CSS, HTML
    except Exception as error:  # ImportError, or missing system libraries (Pango)
        raise RuntimeError(f"PDF needs WeasyPrint (pip install -e \".[pdf]\"): {error}") from error
    path.parent.mkdir(parents=True, exist_ok=True)
    HTML(string=html_text).write_pdf(str(path), stylesheets=[CSS(string=PRINT_CSS)])
    return path


def run(ctx, make_html=False, make_pdf=False) -> dict:
    text, name = build(ctx)
    path = write_text(ctx.path("report", f"{name}.md"), text)
    result = {"markdown": str(path.relative_to(ctx.work)), "degraded": "**Status: DEGRADED**" in text}
    if make_html or make_pdf:
        page = to_html(text, name)
    if make_html:
        result["html"] = str(write_text(ctx.path("report", f"{name}.html"), page).relative_to(ctx.work))
    if make_pdf:  # the Markdown report always ships; a PDF problem is reported, never fatal
        try:
            result["pdf"] = str(to_pdf(page, ctx.path("report", f"{name}.pdf")).relative_to(ctx.work))
        except RuntimeError as error:
            result["pdf_error"] = str(error)
    return result
