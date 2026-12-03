"""Small helpers every stage uses: paths, time, reading and writing files.

Nothing clever lives here on purpose. Each stage reads files and writes files.
"""
import hashlib
import json
import os
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

ROOT = Path(os.environ.get("CTI_ROOT") or Path(__file__).resolve().parent.parent)
if not (ROOT / "config").exists():  # installed without -e: use the repo folder you run from
    ROOT = Path.cwd()
NAMESPACE = uuid.UUID("2b0f6a52-1c8e-4c1a-9d1e-6c7f3a2b9e10")  # makes STIX ids repeatable


class PipelineError(Exception):
    """A stage could not do its job. The caller decides how to fail closed."""


@dataclass
class Context:
    """Everything one run needs to know. Passed to every stage."""

    work: Path
    as_of: datetime
    live: bool = False
    feeds_down: set = field(default_factory=set)   # simulated feed outages
    faults: set = field(default_factory=set)       # scorer, cmdb-missing, itsm-down, siem-down
    llm: str = "off"                                # off | ollama | replay
    root: Path = ROOT

    def path(self, *parts) -> Path:
        p = self.work.joinpath(*parts)
        p.parent.mkdir(parents=True, exist_ok=True)
        return p


def settings() -> dict:
    return load_yaml(ROOT / "config" / "settings.yaml")


def load_yaml(path) -> dict:
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def read_json(path, default=None):
    path = Path(path)
    if not path.exists():
        return default
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def write_json(path, data) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False, sort_keys=False)
        f.write("\n")
    return path


def write_text(path, text) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def parse_time(value) -> datetime:
    """Accept ISO times and the 'YYYY-MM-DD HH:MM:SS UTC' style of abuse.ch."""
    text = str(value).strip()
    if text.endswith(" UTC"):
        text = text[:-4].replace(" ", "T") + "+00:00"
    if len(text) == 10:  # a plain date
        text += "T00:00:00+00:00"
    text = text.replace("Z", "+00:00")
    t = datetime.fromisoformat(text)
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone.utc)
    return t


def iso(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def days(n) -> timedelta:
    return timedelta(days=n)


def stable_id(stix_type: str, *key) -> str:
    """Same input, same STIX id. Keeps decisions and tickets stable across runs."""
    return f"{stix_type}--{uuid.uuid5(NAMESPACE, '|'.join(str(k) for k in key))}"


def short_hash(*parts, length=8) -> str:
    return hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()[:length]


def sha256_file(path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()
