#!/usr/bin/env python3
"""Re-sign the rules after a person changes them. Not on the agent's step list."""
import hashlib
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILES = ["policy/approved_steps.json", "policy/locked_rules.json", "run/run.json"]

lock = {}
for rel in FILES:
    with open(os.path.join(ROOT, rel), "rb") as f:
        lock[rel] = hashlib.sha256(f.read()).hexdigest()
with open(os.path.join(ROOT, "policy/rules.lock"), "w", encoding="utf-8") as f:
    json.dump(lock, f, indent=2)
    f.write("\n")
print("Locked:", ", ".join(FILES))
