"""Citation check for the optional LLM summary.

A sentence survives only if:
1. it cites at least one STIX id in square brackets, e.g. [vulnerability--...]
2. every cited id exists in this week's bundle
3. every CVE id and every number in the sentence appears in the cited
   object or its score record (so "score of 40" fails if the score is 95)
Sentences that fail are dropped and listed with the reason.
"""
import json
import re

ID_RE = re.compile(r"\[((?:vulnerability|indicator|report)--[0-9a-f-]{36})\]")
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")
NUMBER_RE = re.compile(r"(?<![\w-])\d+(?:\.\d+)?(?![\w-])")


def split_sentences(text: str) -> list:
    return [s.strip() for s in re.split(r"(?<=[.!?])\s+|\n+", text) if s.strip()]


def check(text: str, objects: dict, scores: dict) -> dict:
    kept, dropped = [], []
    for sentence in split_sentences(text):
        ids = ID_RE.findall(sentence)
        if not ids:
            dropped.append({"sentence": sentence, "reason": "no citation"})
            continue
        missing = [i for i in ids if i not in objects]
        if missing:
            dropped.append({"sentence": sentence, "reason": f"cites unknown id {missing[0]}"})
            continue
        evidence = " ".join(json.dumps(objects[i]) + " " + json.dumps(scores.get(i, {})) for i in ids)
        body = ID_RE.sub("", sentence)
        facts = CVE_RE.findall(body) + NUMBER_RE.findall(CVE_RE.sub("", body))
        known = set(CVE_RE.findall(evidence)) | set(NUMBER_RE.findall(evidence))
        unsupported = [f for f in facts if f not in known]
        if unsupported:
            dropped.append({"sentence": sentence, "reason": f"'{unsupported[0]}' is not in the cited object"})
            continue
        kept.append(sentence)
    return {"kept": kept, "dropped": dropped}
