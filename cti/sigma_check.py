"""A very small Sigma evaluator, used only to test rules against JSON log fixtures.

It supports what our rules and the imported SigmaHQ rules use: field matches
with |contains, |startswith, |endswith and |all (case-insensitive), lists
meaning "any of", a selection written as a list of maps (any map may match),
and conditions built from selection names with and / or / not / brackets and
"1 of name_*" / "all of name_*". It is not a SIEM.
"""
import fnmatch
import re


SUPPORTED = {"", "contains", "startswith", "endswith"}


def value_matches(event_value, wanted, modifier) -> bool:
    if modifier not in SUPPORTED:
        raise ValueError(f"modifier '{modifier}' is not supported by this lab evaluator")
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


def selection_matches(selection, event: dict) -> bool:
    if isinstance(selection, list):  # a list of maps: any one of them may match
        return any(selection_matches(s, event) for s in selection)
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
    tokens = re.findall(r"\(|\)|[0-9]+|[A-Za-z_][A-Za-z0-9_*]*", condition)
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
        if token in ("1", "all") and peek() == "of":
            take()  # "of"
            pattern = take()
            names = [n for n in results if fnmatch.fnmatchcase(n, pattern)]
            if not names:
                raise ValueError(f"no selection matches '{pattern}'")
            values = [results[n] for n in names]
            return any(values) if token == "1" else all(values)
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
