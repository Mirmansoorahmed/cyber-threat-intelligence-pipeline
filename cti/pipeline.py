"""Runs the stages in order and decides what happens when one fails.

  1 ingest -> 2 normalize -> 3 relevance -> 4 attack -> 5 detections
  -> (6 human gate and 7 ITSM happen through `cti review`) -> expiry -> 8 report

Fail-closed: if relevance scoring fails (scorer error or no CMDB), stages 4 and 5
are skipped, so nothing new can be drafted or accepted. The report still ships,
marked DEGRADED. A heartbeat file shows when the last run finished.
"""
from . import attack, detections, gate, ingest, normalize, relevance, report
from .common import PipelineError, iso, write_json


def run(ctx, make_html=False, make_pdf=False) -> dict:
    summary = {"as_of": iso(ctx.as_of)}
    summary["health"] = ingest.run(ctx)
    summary["normalize"] = normalize.run(ctx)
    try:
        scored = relevance.run(ctx)
        summary["scoring"] = "ok"
    except PipelineError as error:
        scored = relevance.write_failure(ctx, str(error))
        ctx.path("mapped.json").unlink(missing_ok=True)
        summary["scoring"] = f"failed: {error}"
    if scored["status"] == "ok":
        attack.run(ctx)
        summary["drafts"] = detections.run(ctx)
    else:
        summary["drafts"] = {"new": [], "skipped_stale": [], "note": "skipped: scoring failed (fail-closed)"}
    summary["expired"] = gate.expire(ctx)
    summary["report"] = report.run(ctx, make_html=make_html, make_pdf=make_pdf)
    write_json(ctx.path("heartbeat.json"), {"last_run_finished": iso(ctx.as_of), "scoring": summary["scoring"]})
    return summary
