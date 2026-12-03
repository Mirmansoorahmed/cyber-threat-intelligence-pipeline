from datetime import timedelta

import pytest

from cti import gate, pipeline
from cti.common import Context, parse_time, settings

T0 = parse_time(settings()["demo_as_of"])


@pytest.fixture
def make_ctx(tmp_path):
    def _make(hours=0, **kwargs):
        return Context(work=tmp_path / "work", as_of=T0 + timedelta(hours=hours), **kwargs)
    return _make


@pytest.fixture
def first_run(make_ctx):
    """A normal offline run at the demo time."""
    ctx = make_ctx()
    summary = pipeline.run(ctx)
    return ctx, summary


def draft_by(ctx, **match):
    for d in gate.load(ctx)["drafts"]:
        if all(d.get(k) == v for k, v in match.items()):
            return d
    raise AssertionError(f"no draft matching {match}")
