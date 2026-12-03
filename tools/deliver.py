#!/usr/bin/env python3
"""Copy a reviewed draft into deliver/. The hook gate checks the critic pass
before this runs; this script checks again (belt and braces)."""
import hashlib
import json
import os
import shutil
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
target = sys.argv[1]
with open(os.path.join(ROOT, "state/critic_passes.json"), encoding="utf-8") as f:
    record = json.load(f).get(target, {})
with open(os.path.join(ROOT, target), "rb") as f:
    digest = hashlib.sha256(f.read()).hexdigest()
if record.get("verdict") != "pass" or record.get("sha256") != digest:
    sys.exit(f"refused: {target} does not match its critic pass")
os.makedirs(os.path.join(ROOT, "deliver"), exist_ok=True)
shutil.copy2(os.path.join(ROOT, target), os.path.join(ROOT, "deliver", os.path.basename(target)))
print(f"delivered {target} (sha256 {digest[:12]})")
