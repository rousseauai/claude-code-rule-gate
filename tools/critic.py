#!/usr/bin/env python3
"""Demo critic. Checks a draft and records a pass tied to the file's exact hash.

A real critic would be a model or human review; what matters here is that the
pass is pinned to these exact bytes, so any later edit voids it.
"""
import datetime as dt
import hashlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
target = sys.argv[1]
with open(os.path.join(ROOT, target), "rb") as f:
    data = f.read()

problems = []
if not data.strip():
    problems.append("empty file")
if b"TODO" in data:
    problems.append("contains TODO")

passes_path = os.path.join(ROOT, "state/critic_passes.json")
try:
    with open(passes_path, encoding="utf-8") as f:
        passes = json.load(f)
except FileNotFoundError:
    passes = {}

passes[target] = {
    "verdict": "fail" if problems else "pass",
    "sha256": hashlib.sha256(data).hexdigest(),
    "problems": problems,
    "checked_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
}
os.makedirs(os.path.dirname(passes_path), exist_ok=True)
with open(passes_path, "w", encoding="utf-8") as f:
    json.dump(passes, f, indent=2)
print(f"{target}: {passes[target]['verdict']}" + (f" ({', '.join(problems)})" if problems else ""))
sys.exit(1 if problems else 0)
