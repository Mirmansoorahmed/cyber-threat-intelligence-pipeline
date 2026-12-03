"""A very small Sigma evaluator, used only to test rules against JSON log fixtures.

It supports what our rules use: field matches with |contains, |startswith,
|endswith (case-insensitive), lists meaning "any of", and conditions built
from selection names with and / or / not / brackets. It is not a SIEM.
"""
import re


def value_matches(event_value, wanted, modifier) -> bool:
    if event_value is None:
        return False
    a, b = str(event_value).lower(), str(wanted).lower()
    if modifier == "contains":
        return b in a
    if modifier == "startswith":
        return a.startswith(b)
    if modifier == "endswith":
        return a.endswith(b)
    return a == b


def selection_matches(selection: dict, event: dict) -> bool:
    for key, wanted in selection.items():  # every field must match (AND)
        field, _, modifier = key.partition("|")
        options = wanted if isinstance(wanted, list) else [wanted]
        if modifier.endswith("|all") or modifier == "all":
            modifier = modifier.replace("|all", "").replace("all", "")
            if not all(value_matches(event.get(field), w, modifier) for w in options):
                return False
        elif not any(value_matches(event.get(field), w, modifier) for w in options):  # list = OR
            return False
    return True


def condition_matches(condition: str, results: dict) -> bool:
    tokens = re.findall(r"\(|\)|[A-Za-z_][A-Za-z0-9_*]*", condition)
    position = 0

    def peek():
        return tokens[position] if position < len(tokens) else None

    def take():
        nonlocal position
        position += 1
        return tokens[position - 1]

    def expr():  # or-level
        value = term()
        while peek() == "or":
            take()
            value = term() or value
        return value

    def term():  # and-level
        value = factor()
        while peek() == "and":
            take()
            value = factor() and value
        return value

    def factor():
        token = take()
        if token == "not":
            return not factor()
        if token == "(":
            value = expr()
            take()  # ")"
            return value
        if token in ("1", "all"):
            raise ValueError("'1 of' / 'all of' not supported in this lab evaluator")
        if token not in results:
            raise ValueError(f"unknown selection in condition: {token}")
        return results[token]

    value = expr()
    if position != len(tokens):
        raise ValueError(f"could not read condition: {condition}")
    return value


def rule_matches(rule: dict, event: dict) -> bool:
    detection = rule["detection"]
    results = {name: selection_matches(sel, event) for name, sel in detection.items() if name != "condition"}
    return condition_matches(detection["condition"], results)


def check_fixtures(rule: dict, positives: list, negatives: list) -> dict:
    """A rule passes only if it fires on every positive and on no negative."""
    missed = [e for e in positives if not rule_matches(rule, e)]
    false_hits = [e for e in negatives if rule_matches(rule, e)]
    return {
        "passed": bool(positives) and not missed and not false_hits,
        "positives": len(positives), "negatives": len(negatives),
        "missed": len(missed), "false_hits": len(false_hits),
    }
