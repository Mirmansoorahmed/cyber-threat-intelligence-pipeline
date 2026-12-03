# Replay text for the citation check

`replay_summary.txt` is a fixed, hand-written text. No model produced it. It stands in
for an LLM answer so the citation check can be shown and tested offline. Two of its
five sentences are wrong on purpose: one has no citation, one states a score that is
not in the cited object. The check must drop both.
